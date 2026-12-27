//! Portable, encrypted, verified native S3 suspend and fenced second-host restore.
//!
//! Security & durability invariants:
//! - Sealed manifests are AES-256-GCM encrypted and bind `(owner, workload_id,
//!   generation, round, image_digest, compat, lineage, disk_root, kind)` in AAD.
//! - Chunks are content-addressed with BLAKE3, uploaded with bounded concurrency,
//!   and verified on every read. All-zero 64KB chunks are stored sparsely as `ZERO`.
//! - The sealed manifest is published LAST, only after all chunks are acknowledged,
//!   and only then certified through the shared Quasar authority.
//! - Restoring on a second host claims `round + 1` in Quasar first (fencing any
//!   prior writer), verifies all manifest bindings and parent lineage, hydrates
//!   chunks with local-cache-first fallback to S3, rebinds host-local paths, and
//!   re-verifies fencing before returning.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::cas::{
    compute_disk_root, validate_hash, ChunkStore, LocalChunkStore, CHUNK_SIZE,
    MAX_UPLOAD_CONCURRENCY,
};
use crate::quasar::{
    validate_id_segment, CertifiedGeneration, FencingToken, QuasarAuthority, SuspendKind,
};
use crate::s3::S3ChunkStore;

const BASE64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
pub const PORTABLE_FORMAT_VERSION: u32 = 1;
const ZERO_CHUNK_HASH: &str = "ZERO";
const PORTABLE_DISK_PLACEHOLDER: &str = "__HANZO_VM_PORTABLE_DISK__";
const PORTABLE_VSOCK_PLACEHOLDER: &str = "__HANZO_VM_PORTABLE_VSOCK__";

/// 256-bit AES-GCM sealing key for portable manifests. Zeroized on drop.
#[derive(Clone)]
pub struct SealingKey([u8; 32]);

impl Drop for SealingKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SealingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derive a 256-bit sealing key from a passphrase or decode a 64-char hex key.
    pub fn from_passphrase_or_hex(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        anyhow::ensure!(!trimmed.is_empty(), "sealing key must not be empty");
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = [0u8; 32];
            for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let s = std::str::from_utf8(chunk)?;
                out[i] = u8::from_str_radix(s, 16)?;
            }
            return Ok(Self(out));
        }
        let derived = blake3::derive_key("hanzo-vm-portable-manifest-seal-v1", trimmed.as_bytes());
        Ok(Self(derived))
    }

    pub fn from_env() -> Result<Self> {
        let raw = std::env::var("HANZO_VM_SEAL_KEY")
            .context("HANZO_VM_SEAL_KEY must be set for encrypted portable manifests")?;
        Self::from_passphrase_or_hex(&raw)
    }

    fn less_safe_key(&self) -> Result<LessSafeKey> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| anyhow::anyhow!("failed to initialize AES-256-GCM key"))?;
        Ok(LessSafeKey::new(unbound))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatSpec {
    pub format_version: u32,
    pub arch: String,
    pub vmm: String,
    pub vcpus: usize,
    pub memory_bytes: u64,
}

impl CompatSpec {
    pub fn current_host(vcpus: usize, memory_bytes: u64) -> Self {
        let arch = std::env::consts::ARCH.to_string();
        let vmm = if cfg!(target_os = "macos") {
            "vz".to_string()
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            "kvm-x86_64".to_string()
        } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
            "kvm-aarch64".to_string()
        } else {
            "unknown".to_string()
        };
        Self {
            format_version: PORTABLE_FORMAT_VERSION,
            arch,
            vmm,
            vcpus,
            memory_bytes,
        }
    }
}

/// Authenticated bindings cryptographically bound to the sealed manifest via AAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBindings {
    pub owner: String,
    pub workload_id: String,
    pub generation: u64,
    pub round: u64,
    pub image_digest: String,
    pub compat: CompatSpec,
    pub parent_manifest_digest: Option<String>,
    pub disk_root: String,
    pub kind: SuspendKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskArtifact {
    pub disk_size: u64,
    pub chunk_size: usize,
    pub chunk_hashes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkedFile {
    pub name: String,
    pub size: u64,
    pub chunk_size: usize,
    pub chunk_hashes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStateArtifact {
    pub files: Vec<ChunkedFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableManifest {
    pub bindings: ManifestBindings,
    pub disk: DiskArtifact,
    pub memory_state: Option<MemoryStateArtifact>,
    pub created_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedManifestEnvelope {
    pub version: u32,
    pub manifest_digest: String,
    pub nonce_b64: String,
    pub bindings: ManifestBindings,
    pub ciphertext_b64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortableStats {
    pub kind: SuspendKind,
    pub generation: u64,
    pub round: u64,
    pub manifest_digest: String,
    pub disk_root: String,
    pub chunks_total: usize,
    pub chunks_transferred: usize,
    pub chunks_skipped_zero: usize,
    pub chunks_skipped_dedup: usize,
    pub chunks_cache_hit: usize,
    pub bytes_transferred: u64,
    pub duration_ms: u64,
}

#[derive(Clone, Debug)]
pub struct PublishRequest {
    pub owner: String,
    pub workload_id: String,
    pub holder_id: String,
    pub credential_epoch: u64,
    pub image_digest: String,
    pub compat: CompatSpec,
    pub disk_path: PathBuf,
    /// Optional paused Cloud Hypervisor snapshot directory for `FullSuspend`.
    pub snapshot_dir: Option<PathBuf>,
    pub concurrency: usize,
}

#[derive(Clone, Debug)]
pub struct RestoreRequest {
    pub owner: String,
    pub workload_id: String,
    pub holder_id: String,
    pub credential_epoch: u64,
    /// If set, verify the manifest's `image_digest` matches this exact value.
    pub expected_image_digest: Option<String>,
    pub target_compat: CompatSpec,
    pub output_disk_path: PathBuf,
    /// Required when restoring a `FullSuspend` snapshot.
    pub output_snapshot_dir: Option<PathBuf>,
    pub concurrency: usize,
}

#[derive(Clone, Debug)]
pub struct RestoreResult {
    pub manifest: PortableManifest,
    pub fencing_token: FencingToken,
    pub certified: CertifiedGeneration,
    pub stats: PortableStats,
    pub restored_disk_path: PathBuf,
    pub restored_snapshot_dir: Option<PathBuf>,
}

fn manifest_s3_key(digest: &str) -> String {
    format!("manifests/{digest}.sealed")
}

fn compute_envelope_digest(aad_bytes: &[u8], nonce: &[u8], ciphertext: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hanzo-vm-sealed-manifest-v1\0");
    h.update(&(aad_bytes.len() as u64).to_le_bytes());
    h.update(aad_bytes);
    h.update(&(nonce.len() as u64).to_le_bytes());
    h.update(nonce);
    h.update(&(ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    h.finalize().to_hex().to_string()
}

pub fn seal_manifest(
    manifest: &PortableManifest,
    key: &SealingKey,
) -> Result<SealedManifestEnvelope> {
    let computed_root = compute_disk_root(manifest.disk.disk_size, &manifest.disk.chunk_hashes);
    anyhow::ensure!(
        computed_root == manifest.bindings.disk_root,
        "manifest disk_root does not match chunk hashes"
    );

    let aad_bytes = serde_json::to_vec(&manifest.bindings)?;
    let mut plaintext = Vec::with_capacity(aad_bytes.len() + manifest.disk.chunk_hashes.len() * 68 + 128);
    serde_json::to_writer(&mut plaintext, manifest)?;
    plaintext.reserve(AES_256_GCM.tag_len());
    let mut nonce_bytes = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("CSPRNG failure generating manifest nonce"))?;

    let aead_key = key.less_safe_key()?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut plaintext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM seal failed"))?;

    let manifest_digest = compute_envelope_digest(&aad_bytes, &nonce_bytes, &plaintext);
    let mut nonce_b64_buf = [0u8; 16];
    let nonce_b64_len = BASE64
        .encode_slice(nonce_bytes, &mut nonce_b64_buf)
        .expect("12 bytes encode to 16 base64 chars");
    let nonce_b64 = std::str::from_utf8(&nonce_b64_buf[..nonce_b64_len])
        .expect("base64 is valid UTF-8")
        .to_owned();
    Ok(SealedManifestEnvelope {
        version: PORTABLE_FORMAT_VERSION,
        manifest_digest,
        nonce_b64,
        bindings: manifest.bindings.clone(),
        ciphertext_b64: BASE64.encode(&plaintext),
    })
}

pub fn unseal_manifest(
    envelope: &SealedManifestEnvelope,
    key: &SealingKey,
    expected_owner: &str,
    expected_workload_id: &str,
    expected_image_digest: Option<&str>,
    target_compat: Option<&CompatSpec>,
) -> Result<PortableManifest> {
    anyhow::ensure!(
        envelope.version == PORTABLE_FORMAT_VERSION,
        "unsupported sealed manifest version {}",
        envelope.version
    );
    validate_hash(&envelope.manifest_digest)?;

    let aad_bytes = serde_json::to_vec(&envelope.bindings)?;
    // Standard base64 of a 12-byte nonce is always 16 ASCII bytes.
    let mut nonce_buf = [0u8; 16];
    let nonce_len = BASE64
        .decode_slice(&envelope.nonce_b64, &mut nonce_buf)
        .map_err(|_| anyhow::anyhow!("invalid manifest nonce base64 or length"))?;
    let nonce_arr: [u8; 12] = nonce_buf[..nonce_len]
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid manifest nonce length"))?;
    let mut ciphertext = BASE64
        .decode(&envelope.ciphertext_b64)
        .context("invalid manifest ciphertext base64")?;

    let recomputed_digest = compute_envelope_digest(&aad_bytes, &nonce_arr, &ciphertext);
    anyhow::ensure!(
        recomputed_digest == envelope.manifest_digest,
        "manifest digest mismatch (tampered envelope)"
    );

    // Verify outer bindings before decryption as fast-fail, then re-verify decrypted payload.
    anyhow::ensure!(
        envelope.bindings.owner == expected_owner,
        "manifest owner mismatch: expected {expected_owner}, got {}",
        envelope.bindings.owner
    );
    anyhow::ensure!(
        envelope.bindings.workload_id == expected_workload_id,
        "manifest workload_id mismatch: expected {expected_workload_id}, got {}",
        envelope.bindings.workload_id
    );
    if let Some(expected_img) = expected_image_digest {
        anyhow::ensure!(
            envelope.bindings.image_digest == expected_img,
            "manifest image_digest mismatch: expected {expected_img}, got {}",
            envelope.bindings.image_digest
        );
    }
    if let Some(compat) = target_compat {
        anyhow::ensure!(
            envelope.bindings.compat.format_version == compat.format_version,
            "incompatible manifest format_version {} != {}",
            envelope.bindings.compat.format_version,
            compat.format_version
        );
        if envelope.bindings.kind == SuspendKind::FullSuspend {
            anyhow::ensure!(
                envelope.bindings.compat.arch == compat.arch
                    && envelope.bindings.compat.vmm == compat.vmm,
                "incompatible host for FullSuspend restore: manifest ({}/{}) != host ({}/{})",
                envelope.bindings.compat.arch,
                envelope.bindings.compat.vmm,
                compat.arch,
                compat.vmm
            );
        }
    }

    let aead_key = key.less_safe_key()?;
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let plaintext = aead_key
        .open_in_place(nonce, Aad::from(&aad_bytes), &mut ciphertext)
        .map_err(|_| anyhow::anyhow!("manifest decryption/authentication failed"))?;

    let manifest: PortableManifest =
        serde_json::from_slice(plaintext).context("corrupt decrypted manifest JSON")?;
    anyhow::ensure!(
        manifest.bindings == envelope.bindings,
        "decrypted manifest bindings do not match authenticated header"
    );
    let computed_root = compute_disk_root(manifest.disk.disk_size, &manifest.disk.chunk_hashes);
    anyhow::ensure!(
        computed_root == manifest.bindings.disk_root,
        "manifest disk_root mismatch after decryption"
    );
    Ok(manifest)
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, aligned, suffix) = unsafe { buf.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && aligned.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

/// Strip host-local paths from a Cloud Hypervisor `config.json` snapshot so it
/// can be safely restored on a different host with fresh disk and vsock paths.
pub fn sanitize_ch_config(raw_json: &[u8]) -> Result<Vec<u8>> {
    let mut cfg: serde_json::Value =
        serde_json::from_slice(raw_json).context("parse snapshot config.json")?;
    if let Some(fs) = cfg.get("fs").and_then(|v| v.as_array()) {
        anyhow::ensure!(
            fs.is_empty(),
            "portable FullSuspend cannot capture VMs with host-local virtiofs mounts"
        );
    }
    if let Some(disks) = cfg.get_mut("disks").and_then(|v| v.as_array_mut()) {
        anyhow::ensure!(
            disks.len() <= 1,
            "portable FullSuspend supports at most one root disk"
        );
        if let Some(disk0) = disks.first_mut().and_then(|d| d.as_object_mut()) {
            disk0.insert(
                "path".into(),
                serde_json::Value::String(PORTABLE_DISK_PLACEHOLDER.into()),
            );
        }
    }
    if let Some(vsock) = cfg.get_mut("vsock").and_then(|v| v.as_object_mut()) {
        vsock.insert(
            "socket".into(),
            serde_json::Value::String(PORTABLE_VSOCK_PLACEHOLDER.into()),
        );
    }
    Ok(serde_json::to_vec(&cfg)?)
}

/// Rebind sanitized placeholders in Cloud Hypervisor `config.json` to target-host paths.
///
/// The disk and vsock paths must be the placeholders `sanitize_ch_config`
/// writes. Any other path would be opened (a disk) or removed (a vsock socket)
/// by the restore on the strength of whoever sealed the manifest, so it is an
/// error, as is more than one disk.
pub fn rebind_ch_config(
    raw_json: &[u8],
    target_disk: &Path,
    target_vsock: &Path,
) -> Result<Vec<u8>> {
    let mut cfg: serde_json::Value =
        serde_json::from_slice(raw_json).context("parse sanitized config.json")?;
    if let Some(disks) = cfg.get_mut("disks").and_then(|v| v.as_array_mut()) {
        anyhow::ensure!(
            disks.len() <= 1,
            "portable FullSuspend supports at most one root disk"
        );
        if let Some(disk0) = disks.first_mut().and_then(|d| d.as_object_mut()) {
            anyhow::ensure!(
                disk0.get("path").and_then(|v| v.as_str()) == Some(PORTABLE_DISK_PLACEHOLDER),
                "portable snapshot config.json names a disk path of its own"
            );
            disk0.insert(
                "path".into(),
                serde_json::Value::String(target_disk.to_string_lossy().into_owned()),
            );
        }
    }
    if let Some(vsock) = cfg.get_mut("vsock").and_then(|v| v.as_object_mut()) {
        anyhow::ensure!(
            vsock.get("socket").and_then(|v| v.as_str()) == Some(PORTABLE_VSOCK_PLACEHOLDER),
            "portable snapshot config.json names a vsock socket path of its own"
        );
        vsock.insert(
            "socket".into(),
            serde_json::Value::String(target_vsock.to_string_lossy().into_owned()),
        );
    }
    Ok(serde_json::to_vec(&cfg)?)
}

struct ChunkedScan {
    size: u64,
    hashes: Vec<String>,
    /// Unique non-zero chunks that still need to be uploaded: (hash, file_offset, len)
    to_upload: Vec<(String, u64, usize)>,
    skipped_zero: usize,
    skipped_dedup: usize,
}

fn scan_file_chunks(path: &Path, known_hashes: &mut HashSet<String>) -> Result<ChunkedScan> {
    let mut file =
        File::open(path).with_context(|| format!("open {} for chunking", path.display()))?;
    let size = file.metadata()?.len();
    let num_chunks = size.div_ceil(CHUNK_SIZE as u64) as usize;
    let mut hashes = Vec::with_capacity(num_chunks);
    let mut to_upload = Vec::new();
    let mut skipped_zero = 0usize;
    let mut skipped_dedup = 0usize;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut offset = 0u64;

    while offset < size {
        let to_read = ((size - offset) as usize).min(CHUNK_SIZE);
        file.read_exact(&mut buf[..to_read])?;
        let slice = &buf[..to_read];
        if is_all_zero(slice) {
            hashes.push(ZERO_CHUNK_HASH.to_string());
            skipped_zero += 1;
        } else {
            let hash = blake3::hash(slice).to_hex().to_string();
            if known_hashes.insert(hash.clone()) {
                to_upload.push((hash.clone(), offset, to_read));
            } else {
                skipped_dedup += 1;
            }
            hashes.push(hash);
        }
        offset += to_read as u64;
    }

    Ok(ChunkedScan {
        size,
        hashes,
        to_upload,
        skipped_zero,
        skipped_dedup,
    })
}

fn upload_file_chunks_concurrent(
    path: &Path,
    items: &[(String, u64, usize)],
    local: &LocalChunkStore,
    s3: &S3ChunkStore,
    concurrency: usize,
) -> Result<u64> {
    if items.is_empty() {
        return Ok(0);
    }
    let workers = concurrency
        .clamp(1, MAX_UPLOAD_CONCURRENCY)
        .min(items.len());
    let cursor = AtomicUsize::new(0);
    let bytes_sent = AtomicU64::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut file = match File::open(path) {
                    Ok(f) => f,
                    Err(e) => {
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("open {}: {e}", path.display()));
                        }
                        return;
                    }
                };
                let mut buf = vec![0u8; CHUNK_SIZE];
                loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= items.len() {
                        break;
                    }
                    let (ref expected_hash, offset, len) = items[idx];
                    let res: Result<()> = (|| {
                        file.seek(SeekFrom::Start(offset))?;
                        file.read_exact(&mut buf[..len])?;
                        let data = &buf[..len];
                        let actual = local.put(data)?;
                        anyhow::ensure!(
                            &actual == expected_hash,
                            "source file mutated during upload at offset {offset}"
                        );
                        let remote = s3.put(data)?;
                        anyhow::ensure!(
                            &remote == expected_hash,
                            "S3 returned mismatched hash for chunk {expected_hash}"
                        );
                        bytes_sent.fetch_add(len as u64, Ordering::Relaxed);
                        Ok(())
                    })();
                    if let Err(e) = res {
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("{e:#}"));
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        bail!("bounded chunk upload failed: {err}");
    }
    Ok(bytes_sent.load(Ordering::Relaxed))
}

fn upload_bytes_chunks(
    bytes: &[u8],
    known_hashes: &mut HashSet<String>,
    local: &LocalChunkStore,
    s3: &S3ChunkStore,
) -> Result<(Vec<String>, usize, usize, usize, u64)> {
    let mut hashes = Vec::new();
    let mut skipped_zero = 0usize;
    let mut skipped_dedup = 0usize;
    let mut uploaded = 0usize;
    let mut sent = 0u64;

    for slice in bytes.chunks(CHUNK_SIZE) {
        if is_all_zero(slice) {
            hashes.push(ZERO_CHUNK_HASH.to_string());
            skipped_zero += 1;
        } else {
            let hash = blake3::hash(slice).to_hex().to_string();
            if known_hashes.insert(hash.clone()) {
                local.put(slice)?;
                let remote = s3.put(slice)?;
                anyhow::ensure!(remote == hash, "S3 hash mismatch");
                uploaded += 1;
                sent += slice.len() as u64;
            } else {
                skipped_dedup += 1;
            }
            hashes.push(hash);
        }
    }
    Ok((hashes, uploaded, skipped_zero, skipped_dedup, sent))
}

fn hydrate_chunks_to_file(
    size: u64,
    chunk_hashes: &[String],
    dest: &Path,
    local: &LocalChunkStore,
    s3: &S3ChunkStore,
    concurrency: usize,
) -> Result<(usize, usize, u64)> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;

    // Gather unique non-zero chunks to fetch from local cache or S3.
    let mut unique: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for h in chunk_hashes {
        if h != ZERO_CHUNK_HASH && seen.insert(h.clone()) {
            validate_hash(h)?;
            unique.push(h.clone());
        }
    }

    let cache_hits = AtomicUsize::new(0);
    let remote_fetches = AtomicUsize::new(0);
    let remote_bytes = AtomicU64::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let workers = concurrency
        .clamp(1, MAX_UPLOAD_CONCURRENCY)
        .min(unique.len().max(1));
    let cursor = AtomicUsize::new(0);

    // Phase 1: Hydrate every unique chunk into local CAS cache concurrently.
    if !unique.is_empty() {
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let idx = cursor.fetch_add(1, Ordering::Relaxed);
                    if idx >= unique.len() {
                        break;
                    }
                    let hash = &unique[idx];
                    let res: Result<()> = (|| {
                        if local.get(hash)?.is_some() {
                            cache_hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(());
                        }
                        let data = s3
                            .get(hash)?
                            .ok_or_else(|| anyhow::anyhow!("missing chunk {hash} in S3"))?;
                        let len = data.len() as u64;
                        let stored = local.put(&data)?;
                        anyhow::ensure!(&stored == hash, "local cache hash mismatch");
                        remote_fetches.fetch_add(1, Ordering::Relaxed);
                        remote_bytes.fetch_add(len, Ordering::Relaxed);
                        Ok(())
                    })();
                    if let Err(e) = res {
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("{e:#}"));
                        }
                        break;
                    }
                });
            }
        });
    }
    if let Some(err) = first_err.into_inner().unwrap() {
        bail!("chunk hydration failed: {err}");
    }

    // Phase 2: Materialize sparse output file atomically via NamedTempFile + fsync + persist.
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file().set_len(size)?;
    for (idx, hash) in chunk_hashes.iter().enumerate() {
        if hash == ZERO_CHUNK_HASH {
            continue;
        }
        let data = local
            .get(hash)?
            .ok_or_else(|| anyhow::anyhow!("hydrated chunk {hash} missing from local cache"))?;
        let offset = idx as u64 * CHUNK_SIZE as u64;
        let expected_len = ((size - offset) as usize).min(CHUNK_SIZE);
        anyhow::ensure!(
            data.len() == expected_len,
            "chunk {hash} length {} != expected {expected_len}",
            data.len()
        );
        tmp.as_file_mut().seek(SeekFrom::Start(offset))?;
        tmp.as_file_mut().write_all(&data)?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(dest)
        .map_err(|e| anyhow::anyhow!("persist restored file {}: {}", dest.display(), e.error))?;
    fs::File::open(parent)?.sync_all()?;

    Ok((
        remote_fetches.load(Ordering::Relaxed),
        cache_hits.load(Ordering::Relaxed),
        remote_bytes.load(Ordering::Relaxed),
    ))
}

fn fetch_and_verify_manifest(
    s3: &S3ChunkStore,
    key: &SealingKey,
    digest: &str,
    expected_owner: &str,
    expected_workload_id: &str,
    expected_image_digest: Option<&str>,
    target_compat: Option<&CompatSpec>,
) -> Result<(PortableManifest, u64)> {
    validate_hash(digest)?;
    let raw = s3
        .get_object(&manifest_s3_key(digest))?
        .ok_or_else(|| anyhow::anyhow!("missing sealed manifest {digest} in S3"))?;
    let bytes_len = raw.len() as u64;
    let envelope: SealedManifestEnvelope =
        serde_json::from_slice(&raw).context("corrupt sealed manifest envelope JSON")?;
    anyhow::ensure!(
        envelope.manifest_digest == digest,
        "fetched manifest digest {} != requested {digest}",
        envelope.manifest_digest
    );
    let manifest = unseal_manifest(
        &envelope,
        key,
        expected_owner,
        expected_workload_id,
        expected_image_digest,
        target_compat,
    )?;
    Ok((manifest, bytes_len))
}

/// Publish a portable, verified, encrypted checkpoint or full memory+device suspend
/// to native S3 and certify the generation through the shared Quasar authority.
///
/// Ordering:
/// 1. Verify fencing token (or acquire initial round if none passed).
/// 2. Verify parent manifest in S3 (if lineage exists) and collect known parent chunk hashes.
/// 3. Upload all dirty/new disk + memory/device chunks with bounded concurrency.
/// 4. Re-verify fencing token before manifest publication.
/// 5. Seal encrypted manifest and publish it LAST to S3.
/// 6. Certify generation in Quasar authority.
pub fn publish_portable(
    req: &PublishRequest,
    token: &FencingToken,
    local: &LocalChunkStore,
    s3: &S3ChunkStore,
    quasar: &dyn QuasarAuthority,
    key: &SealingKey,
) -> Result<(CertifiedGeneration, PortableStats)> {
    let t0 = Instant::now();
    validate_id_segment("owner", &req.owner)?;
    validate_id_segment("workload_id", &req.workload_id)?;
    quasar.verify_fencing(token)?;

    // Check prior certified head and verify parent lineage integrity before uploading.
    let prev_head = quasar.head(&req.owner, &req.workload_id)?;
    let (generation, parent_digest, mut known_hashes) = match prev_head {
        Some(ref prev) => {
            let (parent_manifest, _) = fetch_and_verify_manifest(
                s3,
                key,
                &prev.manifest_digest,
                &req.owner,
                &req.workload_id,
                None,
                None,
            )
            .context("cannot publish child generation: parent manifest missing or corrupt")?;
            let mut known = HashSet::new();
            for h in &parent_manifest.disk.chunk_hashes {
                if h != ZERO_CHUNK_HASH {
                    known.insert(h.clone());
                }
            }
            if let Some(ref mem) = parent_manifest.memory_state {
                for f in &mem.files {
                    for h in &f.chunk_hashes {
                        if h != ZERO_CHUNK_HASH {
                            known.insert(h.clone());
                        }
                    }
                }
            }
            (
                prev.generation + 1,
                Some(prev.manifest_digest.clone()),
                known,
            )
        }
        None => (1, None, HashSet::new()),
    };

    // Scan and upload disk chunks with bounded concurrency.
    let disk_scan = scan_file_chunks(&req.disk_path, &mut known_hashes)?;
    let mut chunks_total = disk_scan.hashes.len();
    let mut chunks_transferred = disk_scan.to_upload.len();
    let mut chunks_skipped_zero = disk_scan.skipped_zero;
    let mut chunks_skipped_dedup = disk_scan.skipped_dedup;
    let mut bytes_transferred = upload_file_chunks_concurrent(
        &req.disk_path,
        &disk_scan.to_upload,
        local,
        s3,
        req.concurrency,
    )?;

    let disk_root = compute_disk_root(disk_scan.size, &disk_scan.hashes);
    let disk_artifact = DiskArtifact {
        disk_size: disk_scan.size,
        chunk_size: CHUNK_SIZE,
        chunk_hashes: disk_scan.hashes,
    };

    // Optional FullSuspend memory+device snapshot capture (host paths eliminated).
    let (kind, memory_state) = if let Some(ref snap_dir) = req.snapshot_dir {
        let mut entries: Vec<PathBuf> = fs::read_dir(snap_dir)
            .with_context(|| format!("read snapshot dir {}", snap_dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        entries.sort();
        anyhow::ensure!(
            entries
                .iter()
                .any(|p| p.file_name().and_then(|n| n.to_str()) == Some("config.json")),
            "snapshot dir {} missing config.json",
            snap_dir.display()
        );

        let mut files = Vec::with_capacity(entries.len());
        for path in entries {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow::anyhow!("non-utf8 snapshot filename"))?
                .to_string();
            if name == "config.json" {
                let raw = fs::read(&path)?;
                let sanitized = sanitize_ch_config(&raw)?;
                let (hashes, up, z, d, sent) =
                    upload_bytes_chunks(&sanitized, &mut known_hashes, local, s3)?;
                chunks_total += hashes.len();
                chunks_transferred += up;
                chunks_skipped_zero += z;
                chunks_skipped_dedup += d;
                bytes_transferred += sent;
                files.push(ChunkedFile {
                    name,
                    size: sanitized.len() as u64,
                    chunk_size: CHUNK_SIZE,
                    chunk_hashes: hashes,
                });
            } else {
                let scan = scan_file_chunks(&path, &mut known_hashes)?;
                let sent = upload_file_chunks_concurrent(
                    &path,
                    &scan.to_upload,
                    local,
                    s3,
                    req.concurrency,
                )?;
                chunks_total += scan.hashes.len();
                chunks_transferred += scan.to_upload.len();
                chunks_skipped_zero += scan.skipped_zero;
                chunks_skipped_dedup += scan.skipped_dedup;
                bytes_transferred += sent;
                files.push(ChunkedFile {
                    name,
                    size: scan.size,
                    chunk_size: CHUNK_SIZE,
                    chunk_hashes: scan.hashes,
                });
            }
        }
        (
            SuspendKind::FullSuspend,
            Some(MemoryStateArtifact { files }),
        )
    } else {
        (SuspendKind::DiskOnly, None)
    };

    // Re-check fencing before publishing the sealed manifest.
    quasar.verify_fencing(token)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = PortableManifest {
        bindings: ManifestBindings {
            owner: req.owner.clone(),
            workload_id: req.workload_id.clone(),
            generation,
            round: token.round,
            image_digest: req.image_digest.clone(),
            compat: req.compat.clone(),
            parent_manifest_digest: parent_digest.clone(),
            disk_root: disk_root.clone(),
            kind: kind.clone(),
        },
        disk: disk_artifact,
        memory_state,
        created_at_unix: now,
    };

    let envelope = seal_manifest(&manifest, key)?;
    let envelope_bytes = serde_json::to_vec(&envelope)?;

    // Publish sealed manifest LAST, after every chunk has been acknowledged.
    s3.put_object(&manifest_s3_key(&envelope.manifest_digest), &envelope_bytes)?;
    bytes_transferred += envelope_bytes.len() as u64;

    // Certify the new generation through the shared Quasar authority.
    let cert = quasar.certify_generation(
        token,
        CertifiedGeneration {
            owner: req.owner.clone(),
            workload_id: req.workload_id.clone(),
            generation,
            round: token.round,
            manifest_digest: envelope.manifest_digest.clone(),
            parent_manifest_digest: parent_digest,
            disk_root: disk_root.clone(),
            kind: kind.clone(),
            holder_id: token.holder_id.clone(),
            credential_epoch: token.credential_epoch,
            certified_at_unix: 0,
        },
    )?;

    let stats = PortableStats {
        kind,
        generation: cert.generation,
        round: cert.round,
        manifest_digest: cert.manifest_digest.clone(),
        disk_root,
        chunks_total,
        chunks_transferred,
        chunks_skipped_zero,
        chunks_skipped_dedup,
        chunks_cache_hit: 0,
        bytes_transferred,
        duration_ms: t0.elapsed().as_millis() as u64,
    };
    Ok((cert, stats))
}

/// Attach at a strictly higher Quasar fencing round (fencing the previous writer
/// before any guest execution), verify all manifest bindings and parent lineage,
/// hydrate verified chunks into `output_disk_path` (and optional `output_snapshot_dir`),
/// and re-verify fencing before returning.
pub fn restore_portable(
    req: &RestoreRequest,
    local: &LocalChunkStore,
    s3: &S3ChunkStore,
    quasar: &dyn QuasarAuthority,
    key: &SealingKey,
) -> Result<RestoreResult> {
    let t0 = Instant::now();
    validate_id_segment("owner", &req.owner)?;
    validate_id_segment("workload_id", &req.workload_id)?;

    // 1. Read certified head and atomically fence prior writer at round + 1.
    let certified = quasar.head(&req.owner, &req.workload_id)?.ok_or_else(|| {
        anyhow::anyhow!(
            "no certified portable checkpoint found for {}/{}",
            req.owner,
            req.workload_id
        )
    })?;
    let current_round = quasar.current_round(&req.owner, &req.workload_id)?;
    let target_round = current_round.max(certified.round) + 1;
    let fencing_token = quasar.acquire_round(
        &req.owner,
        &req.workload_id,
        target_round,
        &req.holder_id,
        req.credential_epoch,
    )?;

    // 2. Fetch, decrypt, and verify sealed manifest + certified bindings.
    let (manifest, mut bytes_transferred) = fetch_and_verify_manifest(
        s3,
        key,
        &certified.manifest_digest,
        &req.owner,
        &req.workload_id,
        req.expected_image_digest.as_deref(),
        Some(&req.target_compat),
    )?;
    anyhow::ensure!(
        manifest.bindings.generation == certified.generation
            && manifest.bindings.round == certified.round
            && manifest.bindings.disk_root == certified.disk_root
            && manifest.bindings.kind == certified.kind
            && manifest.bindings.parent_manifest_digest == certified.parent_manifest_digest,
        "sealed manifest bindings disagree with Quasar certification"
    );

    // 3. Verify parent lineage integrity (reject missing or corrupt parent).
    if let Some(ref parent_digest) = manifest.bindings.parent_manifest_digest {
        let (parent_manifest, parent_bytes) = fetch_and_verify_manifest(
            s3,
            key,
            parent_digest,
            &req.owner,
            &req.workload_id,
            None,
            None,
        )
        .context("parent manifest in lineage is missing or corrupt")?;
        anyhow::ensure!(
            parent_manifest.bindings.generation + 1 == manifest.bindings.generation,
            "broken lineage: parent generation {} != child {} - 1",
            parent_manifest.bindings.generation,
            manifest.bindings.generation
        );
        bytes_transferred += parent_bytes;
    }

    // 4. Hydrate verified disk image.
    let (mut chunks_transferred, mut chunks_cache_hit, disk_remote_bytes) = hydrate_chunks_to_file(
        manifest.disk.disk_size,
        &manifest.disk.chunk_hashes,
        &req.output_disk_path,
        local,
        s3,
        req.concurrency,
    )?;
    bytes_transferred += disk_remote_bytes;
    let mut chunks_total = manifest.disk.chunk_hashes.len();
    let mut chunks_skipped_zero = manifest
        .disk
        .chunk_hashes
        .iter()
        .filter(|h| h.as_str() == ZERO_CHUNK_HASH)
        .count();

    // 5. If FullSuspend, hydrate memory/device snapshot files and rebind host paths.
    let restored_snapshot_dir = if manifest.bindings.kind == SuspendKind::FullSuspend {
        let snap_dir = req.output_snapshot_dir.clone().ok_or_else(|| {
            anyhow::anyhow!("output_snapshot_dir is required to restore a FullSuspend checkpoint")
        })?;
        fs::create_dir_all(&snap_dir)?;
        let mem_state = manifest
            .memory_state
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("FullSuspend manifest missing memory_state"))?;

        let abs_disk = fs::canonicalize(&req.output_disk_path)
            .unwrap_or_else(|_| req.output_disk_path.clone());
        let abs_snap = fs::canonicalize(&snap_dir).unwrap_or_else(|_| snap_dir.clone());
        let target_vsock = abs_snap.join("vsock.sock");

        for file_meta in &mem_state.files {
            validate_id_segment("snapshot filename", &file_meta.name)?;
            let target_path = snap_dir.join(&file_meta.name);
            let (fetched, hits, rbytes) = hydrate_chunks_to_file(
                file_meta.size,
                &file_meta.chunk_hashes,
                &target_path,
                local,
                s3,
                req.concurrency,
            )?;
            chunks_total += file_meta.chunk_hashes.len();
            chunks_transferred += fetched;
            chunks_cache_hit += hits;
            chunks_skipped_zero += file_meta
                .chunk_hashes
                .iter()
                .filter(|h| h.as_str() == ZERO_CHUNK_HASH)
                .count();
            bytes_transferred += rbytes;

            if file_meta.name == "config.json" {
                let raw = fs::read(&target_path)?;
                let rebound = rebind_ch_config(&raw, &abs_disk, &target_vsock)?;
                fs::write(&target_path, rebound)?;
            }
        }
        Some(snap_dir)
    } else {
        None
    };

    // 6. Final fencing check right before handing execution to the second host.
    quasar.verify_fencing(&fencing_token)?;

    let stats = PortableStats {
        kind: manifest.bindings.kind.clone(),
        generation: certified.generation,
        round: fencing_token.round,
        manifest_digest: certified.manifest_digest.clone(),
        disk_root: certified.disk_root.clone(),
        chunks_total,
        chunks_transferred,
        chunks_skipped_zero,
        chunks_skipped_dedup: 0,
        chunks_cache_hit,
        bytes_transferred,
        duration_ms: t0.elapsed().as_millis() as u64,
    };

    Ok(RestoreResult {
        manifest,
        fencing_token,
        certified,
        stats,
        restored_disk_path: req.output_disk_path.clone(),
        restored_snapshot_dir,
    })
}

/// Collect all S3 relative object keys referenced by a certified manifest (for cleanup in tests).
pub fn collect_manifest_keys(
    manifest: &PortableManifest,
    manifest_digest: &str,
) -> (Vec<String>, Vec<String>) {
    let mut chunk_hashes = HashSet::new();
    for h in &manifest.disk.chunk_hashes {
        if h != ZERO_CHUNK_HASH {
            chunk_hashes.insert(h.clone());
        }
    }
    if let Some(ref mem) = manifest.memory_state {
        for f in &mem.files {
            for h in &f.chunk_hashes {
                if h != ZERO_CHUNK_HASH {
                    chunk_hashes.insert(h.clone());
                }
            }
        }
    }
    let mut obj_keys = vec![manifest_s3_key(manifest_digest)];
    if let Some(ref p) = manifest.bindings.parent_manifest_digest {
        obj_keys.push(manifest_s3_key(p));
    }
    (chunk_hashes.into_iter().collect(), obj_keys)
}

/// Expose a simple summary map helper for CLI JSON reporting.
pub fn stats_as_json(stats: &PortableStats) -> serde_json::Value {
    let mut map: HashMap<&str, serde_json::Value> = HashMap::new();
    map.insert(
        "kind",
        serde_json::json!(match stats.kind {
            SuspendKind::DiskOnly => "disk_only",
            SuspendKind::FullSuspend => "full_suspend",
        }),
    );
    map.insert("generation", serde_json::json!(stats.generation));
    map.insert("round", serde_json::json!(stats.round));
    map.insert("manifest_digest", serde_json::json!(stats.manifest_digest));
    map.insert("disk_root", serde_json::json!(stats.disk_root));
    map.insert("chunks_total", serde_json::json!(stats.chunks_total));
    map.insert(
        "chunks_transferred",
        serde_json::json!(stats.chunks_transferred),
    );
    map.insert(
        "chunks_skipped_zero",
        serde_json::json!(stats.chunks_skipped_zero),
    );
    map.insert(
        "chunks_skipped_dedup",
        serde_json::json!(stats.chunks_skipped_dedup),
    );
    map.insert(
        "chunks_cache_hit",
        serde_json::json!(stats.chunks_cache_hit),
    );
    map.insert(
        "bytes_transferred",
        serde_json::json!(stats.bytes_transferred),
    );
    map.insert("duration_ms", serde_json::json!(stats.duration_ms));
    serde_json::Value::Object(map.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(kind: SuspendKind) -> PortableManifest {
        let hashes = vec![
            blake3::hash(b"chunk0").to_hex().to_string(),
            ZERO_CHUNK_HASH.to_string(),
        ];
        let disk_size = (2 * CHUNK_SIZE) as u64;
        let disk_root = compute_disk_root(disk_size, &hashes);
        PortableManifest {
            bindings: ManifestBindings {
                owner: "org-alpha".into(),
                workload_id: "vm-01".into(),
                generation: 1,
                round: 1,
                image_digest: "1".repeat(64),
                compat: CompatSpec {
                    format_version: PORTABLE_FORMAT_VERSION,
                    arch: "x86_64".into(),
                    vmm: "hanzo-vm".into(),
                    vcpus: 2,
                    memory_bytes: 1024 * 1024 * 1024,
                },
                parent_manifest_digest: None,
                disk_root,
                kind,
            },
            disk: DiskArtifact {
                disk_size,
                chunk_size: CHUNK_SIZE,
                chunk_hashes: hashes,
            },
            memory_state: None,
            created_at_unix: 1_700_000_000,
        }
    }

    #[test]
    fn sealed_manifest_roundtrips_and_rejects_binding_or_ciphertext_tampering() {
        let key = SealingKey::from_passphrase_or_hex("test-seal-secret-key").unwrap();
        let manifest = sample_manifest(SuspendKind::FullSuspend);
        let env = seal_manifest(&manifest, &key).unwrap();

        // Valid unseal succeeds.
        let opened = unseal_manifest(
            &env,
            &key,
            "org-alpha",
            "vm-01",
            Some(&"1".repeat(64)),
            Some(&manifest.bindings.compat),
        )
        .unwrap();
        assert_eq!(opened, manifest);

        // Wrong owner fails.
        assert!(unseal_manifest(&env, &key, "org-evil", "vm-01", None, None).is_err());

        // Wrong image digest fails.
        assert!(unseal_manifest(
            &env,
            &key,
            "org-alpha",
            "vm-01",
            Some(&"2".repeat(64)),
            None
        )
        .is_err());

        // Incompatible arch fails for FullSuspend.
        let mut arm_compat = manifest.bindings.compat.clone();
        arm_compat.arch = "aarch64".into();
        assert!(
            unseal_manifest(&env, &key, "org-alpha", "vm-01", None, Some(&arm_compat)).is_err()
        );

        // Wrong decryption key fails AEAD auth.
        let wrong_key = SealingKey::from_passphrase_or_hex("other-key").unwrap();
        assert!(unseal_manifest(&env, &wrong_key, "org-alpha", "vm-01", None, None).is_err());

        // Tampered binding header fails digest + AAD check.
        let mut tampered_hdr = env.clone();
        tampered_hdr.bindings.generation = 99;
        assert!(unseal_manifest(&tampered_hdr, &key, "org-alpha", "vm-01", None, None).is_err());

        // Tampered ciphertext bit fails digest + AEAD check.
        let mut tampered_ct = env.clone();
        let mut ct = BASE64.decode(&tampered_ct.ciphertext_b64).unwrap();
        ct[0] ^= 0xFF;
        tampered_ct.ciphertext_b64 = BASE64.encode(&ct);
        assert!(unseal_manifest(&tampered_ct, &key, "org-alpha", "vm-01", None, None).is_err());
    }

    #[test]
    fn ch_config_sanitizes_host_paths_and_rebinds_on_second_host() {
        let raw = serde_json::json!({
            "cpus": { "boot_vcpus": 2, "max_vcpus": 2 },
            "disks": [{ "path": "/home/host-a/.hanzo/vm/disks/old.ext4", "readonly": false }],
            "vsock": { "cid": 3, "socket": "/tmp/hanzo-vm-123/vsock.sock" }
        });
        let sanitized = sanitize_ch_config(&serde_json::to_vec(&raw).unwrap()).unwrap();
        let san_str = String::from_utf8(sanitized.clone()).unwrap();
        assert!(!san_str.contains("/home/host-a"));
        assert!(!san_str.contains("/tmp/hanzo-vm-123"));

        let rebound = rebind_ch_config(
            &sanitized,
            Path::new("/var/host-b/disk.ext4"),
            Path::new("/var/host-b/vsock.sock"),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&rebound).unwrap();
        assert_eq!(parsed["disks"][0]["path"], "/var/host-b/disk.ext4");
        assert_eq!(parsed["vsock"]["socket"], "/var/host-b/vsock.sock");

        // Host-local virtiofs mounts are rejected for portable FullSuspend.
        let with_fs = serde_json::json!({
            "fs": [{ "tag": "share0", "socket": "/tmp/fs.sock" }]
        });
        assert!(sanitize_ch_config(&serde_json::to_vec(&with_fs).unwrap()).is_err());
    }

    #[test]
    fn rebind_refuses_a_config_that_names_paths_of_its_own() {
        let rebind = |cfg: serde_json::Value| {
            rebind_ch_config(
                &serde_json::to_vec(&cfg).unwrap(),
                Path::new("/var/host-b/disk.ext4"),
                Path::new("/var/host-b/vsock.sock"),
            )
        };
        let disk = |path: &str| serde_json::json!({ "path": path });
        // A real disk in place of the placeholder.
        assert!(rebind(serde_json::json!({ "disks": [disk("/home/b/.ssh/id_ed25519")] })).is_err());
        // A real socket path in place of the placeholder.
        assert!(rebind(serde_json::json!({
            "vsock": { "cid": 3, "socket": "/home/b/.ssh/agent.sock" }
        }))
        .is_err());
        // A second disk, which sanitising never leaves.
        assert!(rebind(serde_json::json!({
            "disks": [disk(PORTABLE_DISK_PLACEHOLDER), disk(PORTABLE_DISK_PLACEHOLDER)]
        }))
        .is_err());
        // The placeholders themselves rebind.
        rebind(serde_json::json!({
            "disks": [disk(PORTABLE_DISK_PLACEHOLDER)],
            "vsock": { "cid": 3, "socket": PORTABLE_VSOCK_PLACEHOLDER }
        }))
        .unwrap();
    }
}
