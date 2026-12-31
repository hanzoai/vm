//! Hardened stateless Git execution inside a per-invocation RAII scratch directory.
//!
//! Security & isolation invariants:
//! - Every invocation runs in a fresh `/tmp/git-worker-<pid>-<seq>` directory (`0o700`),
//!   removed unconditionally on `Drop`.
//! - Child process starts with `Command::env_clear()` and only minimal deterministic
//!   Git env (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
//!   `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=none`, `LC_ALL=C`).
//! - Arguments are passed as a strict argv slice — never invoked through a shell.
//! - Stderr is drained concurrently and bounded to 8 KiB (`MAX_STDERR_BYTES`).
//! - Stdin and stdout stream concurrently in 64 KiB `0x84` ZAP v2 `StreamFrame`s
//!   with zero full-pack RAM buffering and zero pipe deadlock.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::protocol::{
    decode_headers_binary, decode_op_request, decode_pack_manifest, decode_stream_frame,
    encode_op_response, encode_stream_frame, read_zap_frame, write_zap_frame, GitOp,
    GitWorkerRequest, GitWorkerResponse, PackArtifact, UpdatedRef, EDGE_FLAG_STREAMING,
    MAX_STDERR_BYTES, PACK_KIND_ARCHIVE_SPEC, PACK_KIND_BITMAP, PACK_KIND_IDX, PACK_KIND_LOOSE,
    PACK_KIND_PACK, STREAM_CHUNK_SIZE, STREAM_FLAG_ARTIFACT, STREAM_FLAG_CANCEL, STREAM_FLAG_DATA,
    STREAM_FLAG_END,
};

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for the guest `git-worker` execution loop.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Path or program name of the `git` binary (default `"git"`).
    pub git_bin: PathBuf,
    /// Parent directory for ephemeral per-invocation scratch dirs (default `"/tmp"`).
    pub scratch_root: PathBuf,
    /// When `true`, serve at most one request on a connection then return.
    pub single_shot: bool,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            git_bin: PathBuf::from("git"),
            scratch_root: PathBuf::from("/tmp"),
            single_shot: false,
        }
    }
}

/// Ephemeral per-invocation scratch directory removed automatically on `Drop`.
pub struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    pub fn create_in(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = root.join(format!("git-worker-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                    }
                    return Ok(Self { path: candidate });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "git-worker: exhausted scratch directory attempts",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Serve one or more ZAP v2 (`0x82`/`0x83`/`0x84`) Git operations on a duplex stream pair.
pub fn serve_connection<R: Read + Send, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    config: &WorkerConfig,
) -> io::Result<()> {
    let mut rbuf = Vec::with_capacity(64 * 1024);
    let mut wbuf = Vec::with_capacity(64 * 1024);

    loop {
        if !read_zap_frame(reader, &mut rbuf)? {
            return Ok(());
        }

        let op_req = match decode_op_request(&rbuf) {
            Ok(v) => v,
            Err(e) => {
                send_error_response(writer, &mut wbuf, 400, &e.to_string())?;
                return Ok(());
            }
        };

        let stream_id = op_req.stream_id.to_string();
        let outer_streaming = op_req.edge_flags & EDGE_FLAG_STREAMING != 0;
        let git_protocol = extract_git_protocol_header(op_req.headers_raw);

        let req = match GitWorkerRequest::decode(op_req.payload) {
            Ok(r) => r,
            Err(e) => {
                if outer_streaming {
                    let _ = drain_stdin_frames(reader, &mut rbuf);
                }
                send_error_response(writer, &mut wbuf, 400, &e.to_string())?;
                if config.single_shot {
                    return Ok(());
                }
                continue;
            }
        };

        let expect_stdin = req.has_stdin() || outer_streaming;
        let single_shot = config.single_shot || req.single_shot();

        match execute_request(
            reader,
            writer,
            &mut wbuf,
            &stream_id,
            &req,
            git_protocol.as_deref(),
            expect_stdin,
            config,
        ) {
            Ok(()) => {}
            Err((status, msg)) => {
                send_error_response(writer, &mut wbuf, status, &msg)?;
            }
        }

        if single_shot {
            return Ok(());
        }
    }
}

fn send_error_response<W: Write>(
    writer: &mut W,
    wbuf: &mut Vec<u8>,
    status: u32,
    msg: &str,
) -> io::Result<()> {
    let err_bytes = msg.as_bytes();
    let bounded = &err_bytes[..err_bytes.len().min(MAX_STDERR_BYTES)];
    let resp = GitWorkerResponse {
        exit_code: -1,
        stderr: bounded.to_vec(),
        updated_refs: Vec::new(),
        pack_artifacts: Vec::new(),
    };
    let payload = resp.encode()?;
    let frame = encode_op_response(status, 0, &[], &payload);
    write_zap_frame(writer, wbuf, &frame)
}

fn drain_stdin_frames<R: Read>(reader: &mut R, rbuf: &mut Vec<u8>) -> io::Result<()> {
    loop {
        if !read_zap_frame(reader, rbuf)? {
            return Ok(());
        }
        let sf = decode_stream_frame(rbuf)?;
        if sf.flags & (STREAM_FLAG_END | STREAM_FLAG_CANCEL) != 0 {
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_request<R: Read + Send, W: Write + Send>(
    reader: &mut R,
    writer: &mut W,
    wbuf: &mut Vec<u8>,
    stream_id: &str,
    req: &GitWorkerRequest,
    git_protocol: Option<&str>,
    expect_stdin: bool,
    config: &WorkerConfig,
) -> Result<(), (u32, String)> {
    let drain_on_err = |r: &mut R| {
        if expect_stdin {
            let mut tmp = Vec::new();
            let _ = drain_stdin_frames(r, &mut tmp);
        }
    };

    if let Err(msg) = validate_repo_key(&req.repo_key) {
        drain_on_err(reader);
        return Err((400, msg.to_string()));
    }

    let scratch = ScratchDir::create_in(&config.scratch_root).map_err(|e| {
        drain_on_err(reader);
        (500, format!("failed to create scratch dir: {e}"))
    })?;

    let repo_dir = scratch.path().join("repo.git");
    let setup = match prepare_bare_repo(&repo_dir, &req.refs_blob, &req.pack_manifest) {
        Ok(s) => s,
        Err(e) => {
            drain_on_err(reader);
            return Err((400, format!("failed to prepare bare repo: {e}")));
        }
    };

    let args = match build_git_args(req, &repo_dir, setup.archive_spec.as_ref()) {
        Ok(a) => a,
        Err(e) => {
            drain_on_err(reader);
            return Err((400, e));
        }
    };

    let mut cmd = Command::new(&config.git_bin);
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", scratch.path())
        .env("TMPDIR", scratch.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("LC_ALL", "C");
    if let Some(proto) = git_protocol {
        cmd.env("GIT_PROTOCOL", proto);
    }
    cmd.current_dir(scratch.path())
        .args(args)
        .stdin(if expect_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            drain_on_err(reader);
            return Err((500, format!("failed to spawn git: {e}")));
        }
    };

    let child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take().ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        (500, "git child stdout unavailable".to_string())
    })?;
    let child_stderr = child.stderr.take().ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        (500, "git child stderr unavailable".to_string())
    })?;

    let mut stream_err: Option<io::Error> = None;
    let mut stderr_buf = Vec::new();

    std::thread::scope(|scope| {
        let stdin_task = if expect_stdin {
            Some(scope.spawn(move || pump_stdin_to_child(reader, child_stdin)))
        } else {
            drop(child_stdin);
            None
        };

        let stderr_task = scope.spawn(move || read_bounded_stderr(child_stderr));

        // Pump stdout concurrently in 64 KiB `0x84` StreamFrames.
        let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
        let mut seq: u64 = 0;
        loop {
            match child_stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let sf = encode_stream_frame(stream_id, seq, STREAM_FLAG_DATA, &chunk[..n]);
                    seq += 1;
                    if let Err(e) = write_zap_frame(writer, wbuf, &sf) {
                        stream_err = Some(e);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    stream_err = Some(e);
                    break;
                }
            }
        }

        if stream_err.is_none() {
            let eof_frame = encode_stream_frame(stream_id, seq, STREAM_FLAG_END, &[]);
            if let Err(e) = write_zap_frame(writer, wbuf, &eof_frame) {
                stream_err = Some(e);
            }
        }

        if let Some(handle) = stdin_task {
            if let Ok(Err(e)) = handle.join() {
                stream_err.get_or_insert(e);
            }
        }
        if let Ok(bytes) = stderr_task.join() {
            stderr_buf = bytes;
        }
    });

    let exit_status = child
        .wait()
        .map_err(|e| (500, format!("failed to wait on git child: {e}")))?;

    if let Some(e) = stream_err {
        return Err((500, format!("stream I/O error: {e}")));
    }

    let exit_code = exit_status.code().unwrap_or(-1);

    let new_packs = scan_new_packs(&repo_dir, &setup.seeded_packs)
        .map_err(|e| (500, format!("failed to scan output packs: {e}")))?;

    if req.inline_packs() {
        for (art, path) in &new_packs {
            stream_artifact_file(writer, wbuf, stream_id, &art.name, path).map_err(|e| {
                (
                    500,
                    format!("failed to stream pack artifact {}: {e}", art.name),
                )
            })?;
        }
    }

    let final_refs = read_repo_refs(&repo_dir)
        .map_err(|e| (500, format!("failed to read updated refs: {e}")))?;
    let updated_refs = diff_refs(&setup.initial_refs, &final_refs);

    let pack_artifacts: Vec<PackArtifact> = new_packs.into_iter().map(|(a, _)| a).collect();

    let resp = GitWorkerResponse {
        exit_code,
        stderr: stderr_buf,
        updated_refs,
        pack_artifacts,
    };
    let payload = resp
        .encode()
        .map_err(|e| (500, format!("failed to encode response: {e}")))?;
    let frame = encode_op_response(200, EDGE_FLAG_STREAMING, &[], &payload);
    write_zap_frame(writer, wbuf, &frame)
        .map_err(|e| (500, format!("failed to write OpResponse: {e}")))?;

    Ok(())
}

fn pump_stdin_to_child<R: Read>(
    reader: &mut R,
    mut child_stdin: Option<std::process::ChildStdin>,
) -> io::Result<()> {
    let mut rbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
    loop {
        if !read_zap_frame(reader, &mut rbuf)? {
            break;
        }
        let sf = decode_stream_frame(&rbuf)?;
        if sf.flags & STREAM_FLAG_CANCEL != 0 {
            break;
        }
        if !sf.data.is_empty() {
            if let Some(stdin) = child_stdin.as_mut() {
                if let Err(e) = stdin.write_all(sf.data) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        // Child closed stdin early; keep draining remaining client frames
                        // until STREAM_FLAG_END so pooled connections stay synchronized.
                        child_stdin = None;
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        if sf.flags & STREAM_FLAG_END != 0 {
            break;
        }
    }
    drop(child_stdin);
    Ok(())
}

fn read_bounded_stderr(mut stderr: std::process::ChildStderr) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let rem = MAX_STDERR_BYTES.saturating_sub(out.len());
                if rem > 0 {
                    out.extend_from_slice(&buf[..n.min(rem)]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

fn stream_artifact_file<W: Write>(
    writer: &mut W,
    wbuf: &mut Vec<u8>,
    req_stream_id: &str,
    name: &str,
    path: &Path,
) -> io::Result<()> {
    let mut file = File::open(path)?;
    let art_stream_id = format!("{req_stream_id}:{name}");
    let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
    let mut seq: u64 = 0;
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let sf = encode_stream_frame(
            &art_stream_id,
            seq,
            STREAM_FLAG_DATA | STREAM_FLAG_ARTIFACT,
            &chunk[..n],
        );
        seq += 1;
        write_zap_frame(writer, wbuf, &sf)?;
    }
    let eof = encode_stream_frame(
        &art_stream_id,
        seq,
        STREAM_FLAG_END | STREAM_FLAG_ARTIFACT,
        &[],
    );
    write_zap_frame(writer, wbuf, &eof)
}

fn extract_git_protocol_header(headers_raw: &[u8]) -> Option<String> {
    let pairs = decode_headers_binary(headers_raw).ok()?;
    for (k, v) in pairs {
        if k.eq_ignore_ascii_case("git-protocol")
            && !v.is_empty()
            && v.len() <= 128
            && v.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'=' | b':' | b',' | b'.' | b'_' | b'-')
            })
        {
            return Some(v.to_string());
        }
    }
    None
}

fn build_git_args(
    req: &GitWorkerRequest,
    repo_dir: &Path,
    archive_spec: Option<&(String, String)>,
) -> Result<Vec<String>, String> {
    let repo_str = repo_dir
        .to_str()
        .ok_or_else(|| "non-utf8 scratch repo path".to_string())?
        .to_string();

    match req.op {
        GitOp::UploadPack => {
            let mut args = vec![
                "-c".to_string(),
                "protocol.version=2".to_string(),
                "-c".to_string(),
                "uploadpack.allowFilter=true".to_string(),
                "-c".to_string(),
                "uploadpack.allowAnySHA1InWant=true".to_string(),
                "-c".to_string(),
                "uploadpack.allowRefInWant=true".to_string(),
                "upload-pack".to_string(),
            ];
            if req.stateless_rpc() || req.advertise_refs() {
                args.push("--stateless-rpc".to_string());
            }
            if req.advertise_refs() {
                args.push("--advertise-refs".to_string());
            }
            args.push(repo_str);
            Ok(args)
        }
        GitOp::ReceivePack => {
            let mut args = vec!["receive-pack".to_string()];
            if req.stateless_rpc() || req.advertise_refs() {
                args.push("--stateless-rpc".to_string());
            }
            if req.advertise_refs() {
                args.push("--advertise-refs".to_string());
            }
            args.push(repo_str);
            Ok(args)
        }
        GitOp::Repack => Ok(vec![
            "-C".to_string(),
            repo_str,
            "repack".to_string(),
            "-ad".to_string(),
            "--write-bitmap-index".to_string(),
        ]),
        GitOp::Archive => {
            let (fmt, treeish) = match archive_spec {
                Some((f, t)) => (f.as_str(), t.as_str()),
                None => ("tar.gz", "HEAD"),
            };
            validate_archive_format(fmt)?;
            validate_treeish(treeish)?;
            Ok(vec![
                "-C".to_string(),
                repo_str,
                "archive".to_string(),
                format!("--format={fmt}"),
                "--".to_string(),
                treeish.to_string(),
            ])
        }
    }
}

struct RepoSetup {
    initial_refs: BTreeMap<String, String>,
    seeded_packs: BTreeMap<String, ([u8; 32], u64)>,
    archive_spec: Option<(String, String)>,
}

fn prepare_bare_repo(
    repo_dir: &Path,
    refs_blob: &[u8],
    pack_manifest: &[u8],
) -> io::Result<RepoSetup> {
    fs::create_dir_all(repo_dir.join("objects").join("pack"))?;
    fs::create_dir_all(repo_dir.join("objects").join("info"))?;
    fs::create_dir_all(repo_dir.join("refs").join("heads"))?;
    fs::create_dir_all(repo_dir.join("refs").join("tags"))?;

    let config_body = "[core]\n\
\trepositoryformatversion = 0\n\
\tfilemode = true\n\
\tbare = true\n\
[transfer]\n\
\tfsckObjects = true\n\
\tunpackLimit = 1\n\
[receive]\n\
\tfsckObjects = true\n\
\tunpackLimit = 1\n";
    fs::write(repo_dir.join("config"), config_body)?;

    let (head_value, initial_refs) = parse_refs_blob(refs_blob)?;
    fs::write(repo_dir.join("HEAD"), format!("{head_value}\n"))?;

    if !initial_refs.is_empty() {
        let mut packed = String::from("# pack-refs with: peeled fully-peeled sorted\n");
        for (refname, sha) in &initial_refs {
            packed.push_str(sha);
            packed.push(' ');
            packed.push_str(refname);
            packed.push('\n');
        }
        fs::write(repo_dir.join("packed-refs"), packed)?;
    }

    let entries = decode_pack_manifest(pack_manifest)?;
    let mut seeded_packs = BTreeMap::new();
    let mut archive_spec = None;

    for entry in entries {
        match entry.kind {
            PACK_KIND_PACK | PACK_KIND_IDX => {
                validate_single_filename(&entry.name)?;
                let digest = sha256_bytes(&entry.data);
                if entry.sha256 != [0u8; 32] && entry.sha256 != digest {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "git-worker: seeded pack sha256 mismatch",
                    ));
                }
                let dest = repo_dir.join("objects").join("pack").join(&entry.name);
                fs::write(dest, &entry.data)?;
                seeded_packs.insert(entry.name, (digest, entry.data.len() as u64));
            }
            PACK_KIND_LOOSE => {
                validate_loose_object_relpath(&entry.name)?;
                let digest = sha256_bytes(&entry.data);
                if entry.sha256 != [0u8; 32] && entry.sha256 != digest {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "git-worker: seeded loose object sha256 mismatch",
                    ));
                }
                let dest = repo_dir.join("objects").join(&entry.name);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(dest, &entry.data)?;
            }
            PACK_KIND_ARCHIVE_SPEC => {
                let treeish = std::str::from_utf8(&entry.data)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8 archive treeish")
                    })?
                    .trim()
                    .to_string();
                archive_spec = Some((entry.name, treeish));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "git-worker: unknown pack_manifest entry kind",
                ));
            }
        }
    }

    Ok(RepoSetup {
        initial_refs,
        seeded_packs,
        archive_spec,
    })
}

fn parse_refs_blob(refs_blob: &[u8]) -> io::Result<(String, BTreeMap<String, String>)> {
    let mut head = "ref: refs/heads/main".to_string();
    let mut refs = BTreeMap::new();
    if refs_blob.is_empty() {
        return Ok((head, refs));
    }
    let text = std::str::from_utf8(refs_blob)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "refs_blob is not valid utf-8"))?;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("HEAD ") {
            let target = rest.trim();
            if let Some(sym) = target.strip_prefix("ref:") {
                let sym = sym.trim();
                validate_refname(sym)?;
                head = format!("ref: {sym}");
            } else if target.starts_with("refs/") {
                validate_refname(target)?;
                head = format!("ref: {target}");
            } else if validate_hex_sha(target) {
                head = target.to_ascii_lowercase();
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid HEAD target in refs_blob",
                ));
            }
            continue;
        }

        let Some((sha, refname)) = line.split_once(char::is_whitespace) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed ref line in refs_blob",
            ));
        };
        let sha = sha.trim();
        let refname = refname.trim();
        if !validate_hex_sha(sha) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid object SHA in refs_blob",
            ));
        }
        validate_refname(refname)?;
        refs.insert(refname.to_string(), sha.to_ascii_lowercase());
    }

    Ok((head, refs))
}

fn read_repo_refs(repo_dir: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut refs = BTreeMap::new();

    let packed_path = repo_dir.join("packed-refs");
    if packed_path.is_file() {
        let content = fs::read_to_string(packed_path)?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, refname)) = line.split_once(' ') {
                let sha = sha.trim();
                let refname = refname.trim();
                if validate_hex_sha(sha) && validate_refname(refname).is_ok() {
                    refs.insert(refname.to_string(), sha.to_ascii_lowercase());
                }
            }
        }
    }

    let refs_root = repo_dir.join("refs");
    if refs_root.is_dir() {
        walk_loose_refs(&refs_root, "refs", &mut refs)?;
    }

    Ok(refs)
}

fn walk_loose_refs(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let path = entry.path();
        let full_ref = format!("{prefix}/{name}");
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk_loose_refs(&path, &full_ref, out)?;
        } else if ft.is_file() {
            let raw = fs::read_to_string(path)?;
            let val = raw.trim();
            if validate_hex_sha(val) {
                out.insert(full_ref, val.to_ascii_lowercase());
            }
        }
    }
    Ok(())
}

/// Diff initial vs post-execution refs into deterministic `(old_sha, new_sha, refname)` records.
pub fn diff_refs(
    initial: &BTreeMap<String, String>,
    final_refs: &BTreeMap<String, String>,
) -> Vec<UpdatedRef> {
    let mut all_keys: Vec<&str> = initial
        .keys()
        .chain(final_refs.keys())
        .map(String::as_str)
        .collect();
    all_keys.sort_unstable();
    all_keys.dedup();

    let mut updates = Vec::new();
    for refname in all_keys {
        let old = initial.get(refname).map(String::as_str);
        let new = final_refs.get(refname).map(String::as_str);
        if old == new {
            continue;
        }
        let sha_len = old.or(new).map_or(40, str::len);
        let zero = "0".repeat(sha_len);
        updates.push(UpdatedRef {
            old_sha: old.unwrap_or(&zero).to_string(),
            new_sha: new.unwrap_or(&zero).to_string(),
            refname: refname.to_string(),
        });
    }
    updates
}

fn scan_new_packs(
    repo_dir: &Path,
    seeded: &BTreeMap<String, ([u8; 32], u64)>,
) -> io::Result<Vec<(PackArtifact, PathBuf)>> {
    let pack_dir = repo_dir.join("objects").join("pack");
    if !pack_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<_> = fs::read_dir(pack_dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    let mut out = Vec::new();
    for entry in entries {
        if !entry.file_type()?.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let kind = if name.ends_with(".pack") {
            PACK_KIND_PACK
        } else if name.ends_with(".idx") {
            PACK_KIND_IDX
        } else if name.ends_with(".bitmap") {
            PACK_KIND_BITMAP
        } else {
            continue;
        };
        let path = entry.path();
        let (sha256, size_bytes) = sha256_file(&path)?;
        if seeded.get(name) == Some(&(sha256, size_bytes)) {
            continue;
        }
        out.push((
            PackArtifact {
                kind,
                name: name.to_string(),
                sha256,
                size_bytes,
            },
            path,
        ));
    }
    Ok(out)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn sha256_file(path: &Path) -> io::Result<([u8; 32], u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok((out, total))
}

fn validate_repo_key(key: &str) -> Result<(), &'static str> {
    if key.is_empty() || key.len() > 512 {
        return Err("repo_key must be 1..=512 bytes");
    }
    if key.starts_with('/') || key.starts_with('-') || key.contains("..") || key.contains('\\') {
        return Err("repo_key contains forbidden path characters");
    }
    if key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("repo_key contains control characters");
    }
    Ok(())
}

fn validate_single_filename(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git-worker: invalid pack filename",
        ));
    }
    Ok(())
}

fn validate_loose_object_relpath(rel: &str) -> io::Result<()> {
    let Some((dir, file)) = rel.split_once('/') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git-worker: loose object path must be xx/yyyy",
        ));
    };
    if dir.len() == 2
        && (file.len() == 38 || file.len() == 62)
        && dir.bytes().all(|b| b.is_ascii_hexdigit())
        && file.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git-worker: invalid loose object hash path",
        ))
    }
}

fn validate_refname(name: &str) -> io::Result<()> {
    if !name.starts_with("refs/")
        || name.ends_with('/')
        || name.contains("..")
        || name.contains("//")
        || name.contains('\\')
        || name
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git-worker: invalid git refname",
        ));
    }
    Ok(())
}

fn validate_hex_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_archive_format(fmt: &str) -> Result<(), String> {
    match fmt {
        "tar" | "tar.gz" | "tgz" | "zip" => Ok(()),
        _ => Err(format!("unsupported archive format: {fmt}")),
    }
}

fn validate_treeish(treeish: &str) -> Result<(), String> {
    if treeish.is_empty()
        || treeish.len() > 256
        || treeish.starts_with('-')
        || treeish.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid archive treeish".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_dir_cleans_up_on_drop() {
        let root = std::env::temp_dir();
        let path = {
            let s = ScratchDir::create_in(&root).unwrap();
            assert!(s.path().is_dir());
            fs::write(s.path().join("probe"), b"1").unwrap();
            s.path().to_path_buf()
        };
        assert!(!path.exists());
    }

    #[test]
    fn ref_diff_detects_create_update_delete() {
        let mut before = BTreeMap::new();
        before.insert(
            "refs/heads/main".into(),
            "1111111111111111111111111111111111111111".into(),
        );
        before.insert(
            "refs/heads/old".into(),
            "2222222222222222222222222222222222222222".into(),
        );
        before.insert(
            "refs/heads/same".into(),
            "3333333333333333333333333333333333333333".into(),
        );

        let mut after = BTreeMap::new();
        after.insert(
            "refs/heads/main".into(),
            "4444444444444444444444444444444444444444".into(),
        );
        after.insert(
            "refs/heads/same".into(),
            "3333333333333333333333333333333333333333".into(),
        );
        after.insert(
            "refs/heads/feat".into(),
            "5555555555555555555555555555555555555555".into(),
        );

        let diff = diff_refs(&before, &after);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].refname, "refs/heads/feat");
        assert_eq!(diff[0].old_sha, "0000000000000000000000000000000000000000");
        assert_eq!(diff[1].refname, "refs/heads/main");
        assert_eq!(diff[1].new_sha, "4444444444444444444444444444444444444444");
        assert_eq!(diff[2].refname, "refs/heads/old");
        assert_eq!(diff[2].new_sha, "0000000000000000000000000000000000000000");
    }

    #[test]
    fn validation_blocks_traversal_and_flag_injection() {
        assert!(validate_repo_key("hanzoai/vm").is_ok());
        assert!(validate_repo_key("../etc/passwd").is_err());
        assert!(validate_repo_key("-evil").is_err());
        assert!(validate_single_filename("pack-abc.pack").is_ok());
        assert!(validate_single_filename("../pack-abc.pack").is_err());
        assert!(validate_archive_format("tar.gz").is_ok());
        assert!(validate_archive_format("--exec=sh").is_err());
        assert!(validate_treeish("HEAD").is_ok());
        assert!(validate_treeish("--output=/tmp/pwn").is_err());
    }

    #[test]
    fn build_git_args_honors_stateless_rpc_flag_for_ssh_vs_http() {
        let dir = Path::new("/tmp/repo.git");
        let ssh_upload = GitWorkerRequest {
            op: GitOp::UploadPack,
            flags: crate::protocol::REQ_FLAG_HAS_STDIN | crate::protocol::REQ_FLAG_SINGLE_SHOT,
            repo_key: "acme/_/app".into(),
            refs_blob: Vec::new(),
            s3_endpoint: String::new(),
            pack_manifest: Vec::new(),
        };
        let args = build_git_args(&ssh_upload, dir, None).unwrap();
        assert!(!args.iter().any(|a| a == "--stateless-rpc"));

        let http_upload = GitWorkerRequest {
            flags: crate::protocol::REQ_FLAG_STATELESS_RPC,
            ..ssh_upload
        };
        let http_args = build_git_args(&http_upload, dir, None).unwrap();
        assert!(http_args.iter().any(|a| a == "--stateless-rpc"));

        let ssh_receive = GitWorkerRequest {
            op: GitOp::ReceivePack,
            flags: crate::protocol::REQ_FLAG_HAS_STDIN | crate::protocol::REQ_FLAG_SINGLE_SHOT,
            repo_key: "acme/_/app".into(),
            refs_blob: Vec::new(),
            s3_endpoint: String::new(),
            pack_manifest: Vec::new(),
        };
        let rargs = build_git_args(&ssh_receive, dir, None).unwrap();
        assert!(!rargs.iter().any(|a| a == "--stateless-rpc"));
    }
}
