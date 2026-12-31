//! OCI layer decompression, tar extraction with `.wh.` / `.wh..wh..opq` whiteouts,
//! ZipSlip protection, and container rootfs materialization.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
#[cfg(not(target_os = "linux"))]
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use flate2::read::GzDecoder;

const IO_BUF_BYTES: usize = 1 << 20;

enum LayerCompression {
    Gzip,
    Zstd,
    None,
}

fn detect_layer_compression(blob_path: &Path, media_type: &str) -> Result<LayerCompression> {
    let mut magic = [0u8; 4];
    let mut f = File::open(blob_path)?;
    let n = f.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(LayerCompression::Gzip);
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok(LayerCompression::Zstd);
    }
    if media_type.contains("gzip") {
        return Ok(LayerCompression::Gzip);
    }
    if media_type.contains("zstd") {
        return Ok(LayerCompression::Zstd);
    }
    Ok(LayerCompression::None)
}

/// Decompress and unpack a single OCI layer blob into `rootfs`, applying OCI whiteouts.
pub fn unpack_oci_layer(blob_path: &Path, media_type: &str, rootfs: &Path) -> Result<()> {
    match detect_layer_compression(blob_path, media_type)? {
        LayerCompression::Gzip => {
            let file = File::open(blob_path)?;
            unpack_tar_reader(GzDecoder::new(BufReader::with_capacity(IO_BUF_BYTES, file)), rootfs)
        }
        LayerCompression::None => {
            let file = File::open(blob_path)?;
            unpack_tar_reader(BufReader::with_capacity(IO_BUF_BYTES, file), rootfs)
        }
        LayerCompression::Zstd => {
            if unpack_zstd_with_cli(blob_path, rootfs)?.is_some() {
                return Ok(());
            }
            unpack_zstd_pure_rust(blob_path, rootfs)
        }
    }
}

fn unpack_zstd_with_cli(blob_path: &Path, rootfs: &Path) -> Result<Option<()>> {
    let mut child = match Command::new("zstd")
        .args(["-d", "-c", "--"])
        .arg(blob_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("spawning zstd to decompress {}", blob_path.display())
            });
        }
    };

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("zstd stdout pipe unavailable for {}", blob_path.display()))?;
    let mut reader = BufReader::with_capacity(IO_BUF_BYTES, stdout);
    let unpack_res = unpack_tar_reader(&mut reader, rootfs);
    let _ = io::copy(&mut reader, &mut io::sink());
    let output = child.wait_with_output().with_context(|| {
        format!("waiting for zstd decompressing {}", blob_path.display())
    })?;
    unpack_res?;
    ensure!(
        output.status.success(),
        "zstd failed decompressing {} (exit {}): {}",
        blob_path.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(Some(()))
}

fn unpack_zstd_pure_rust(blob_path: &Path, rootfs: &Path) -> Result<()> {
    let file = File::open(blob_path)?;
    let reader = BufReader::with_capacity(IO_BUF_BYTES, file);
    let decoder = ruzstd::StreamingDecoder::new(reader)
        .with_context(|| format!("initializing zstd decoder for {}", blob_path.display()))?;
    unpack_tar_reader(decoder, rootfs)
}

#[cfg(target_os = "linux")]
mod confined {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, BufWriter, Read, Write};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    use anyhow::{bail, Context, Result};
    use rustix::fs::{
        chownat, fchmod, fchown, linkat, mkdirat, open, openat, openat2, statat, symlinkat,
        unlinkat, AtFlags, Gid, Mode, OFlags, RawDir, ResolveFlags, Uid,
    };
    use rustix::io::Errno;

    use super::IO_BUF_BYTES;

    const RESOLVE_CONFINED: ResolveFlags =
        ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);

    pub(super) fn open_rootfs_dir(rootfs: &Path) -> Result<OwnedFd> {
        open(
            rootfs,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("opening rootfs directory {}", rootfs.display()))
    }

    fn open_dir_seg(dirfd: BorrowedFd<'_>, seg: &OsStr) -> rustix::io::Result<OwnedFd> {
        let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        match openat2(dirfd, seg, oflags, Mode::empty(), RESOLVE_CONFINED) {
            Err(Errno::NOSYS) => openat(dirfd, seg, oflags | OFlags::NOFOLLOW, Mode::empty()),
            res => res,
        }
    }

    fn open_new_file_seg(
        dirfd: BorrowedFd<'_>,
        seg: &OsStr,
        mode: Mode,
    ) -> rustix::io::Result<OwnedFd> {
        let oflags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        match openat2(dirfd, seg, oflags, mode, RESOLVE_CONFINED) {
            Err(Errno::NOSYS) => openat(dirfd, seg, oflags | OFlags::NOFOLLOW, mode),
            res => res,
        }
    }

    fn open_readonly_file_seg(dirfd: BorrowedFd<'_>, seg: &OsStr) -> rustix::io::Result<OwnedFd> {
        let oflags = OFlags::RDONLY | OFlags::CLOEXEC;
        match openat2(dirfd, seg, oflags, Mode::empty(), RESOLVE_CONFINED) {
            Err(Errno::NOSYS) => openat(dirfd, seg, oflags | OFlags::NOFOLLOW, Mode::empty()),
            res => res,
        }
    }

    fn check_single_segment(name: &OsStr) -> Result<()> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
            bail!("invalid tar path segment '{}'", name.to_string_lossy());
        }
        Ok(())
    }

    /// Resolve `rel` strictly beneath `rootfs_fd`, creating missing directories as `0755`.
    /// Fails closed if any ancestor traverses a symlink or non-directory.
    pub(super) fn ensure_dir(rootfs_fd: BorrowedFd<'_>, rel: &Path) -> Result<OwnedFd> {
        let mut cur = rootfs_fd
            .try_clone_to_owned()
            .context("cloning rootfs directory descriptor")?;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                bail!("invalid directory component in '{}'", rel.display());
            };
            cur = match open_dir_seg(cur.as_fd(), seg) {
                Ok(next) => next,
                Err(Errno::NOENT) => {
                    mkdirat(cur.as_fd(), seg, Mode::from_raw_mode(0o755))
                        .map_err(io::Error::from)
                        .with_context(|| {
                            format!(
                                "creating directory '{}' under '{}'",
                                seg.to_string_lossy(),
                                rel.display()
                            )
                        })?;
                    let next = open_dir_seg(cur.as_fd(), seg)
                        .map_err(io::Error::from)
                        .with_context(|| {
                            format!(
                                "opening newly created directory '{}' under '{}'",
                                seg.to_string_lossy(),
                                rel.display()
                            )
                        })?;
                    let _ = fchmod(next.as_fd(), Mode::from_raw_mode(0o755));
                    next
                }
                Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => {
                    bail!(
                        "OCI tar entry traverses symlink or non-directory component '{}' in '{}'",
                        seg.to_string_lossy(),
                        rel.display()
                    );
                }
                Err(err) => {
                    return Err(io::Error::from(err)).with_context(|| {
                        format!(
                            "resolving directory component '{}' in '{}'",
                            seg.to_string_lossy(),
                            rel.display()
                        )
                    });
                }
            };
        }
        Ok(cur)
    }

    /// Resolve an existing directory `rel` strictly beneath `rootfs_fd`.
    /// Returns `Ok(None)` if a component does not exist; fails closed on any symlink/escape.
    pub(super) fn resolve_existing_dir(
        rootfs_fd: BorrowedFd<'_>,
        rel: &Path,
    ) -> Result<Option<OwnedFd>> {
        let mut cur = rootfs_fd
            .try_clone_to_owned()
            .context("cloning rootfs directory descriptor")?;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                bail!("invalid directory component in '{}'", rel.display());
            };
            cur = match open_dir_seg(cur.as_fd(), seg) {
                Ok(next) => next,
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP | Errno::NOTDIR | Errno::XDEV) => {
                    bail!(
                        "OCI tar entry traverses symlink or non-directory component '{}' in '{}'",
                        seg.to_string_lossy(),
                        rel.display()
                    );
                }
                Err(err) => {
                    return Err(io::Error::from(err)).with_context(|| {
                        format!(
                            "resolving directory component '{}' in '{}'",
                            seg.to_string_lossy(),
                            rel.display()
                        )
                    });
                }
            };
        }
        Ok(Some(cur))
    }

    pub(super) fn list_dir_names(dir_fd: BorrowedFd<'_>) -> Result<Vec<OsString>> {
        let scan_fd = openat(
            dir_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .context("opening directory handle for listing")?;
        let mut buf = [MaybeUninit::<u8>::uninit(); 8192];
        let mut iter = RawDir::new(scan_fd.as_fd(), &mut buf);
        let mut names = Vec::new();
        while let Some(entry_res) = iter.next() {
            let entry = entry_res.map_err(io::Error::from)?;
            let name_bytes = entry.file_name().to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            names.push(OsStr::from_bytes(name_bytes).to_os_string());
        }
        Ok(names)
    }

    /// Remove `name` under `parent_fd` without ever following symlinks.
    pub(super) fn remove_entry(parent_fd: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
        check_single_segment(name)?;
        let st = match statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(()),
            Err(err) => {
                return Err(io::Error::from(err))
                    .with_context(|| format!("stating '{}'", name.to_string_lossy()));
            }
        };
        if (st.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFDIR {
            let child_fd = open_dir_seg(parent_fd, name)
                .map_err(io::Error::from)
                .with_context(|| format!("opening directory '{}' for removal", name.to_string_lossy()))?;
            for child_name in list_dir_names(child_fd.as_fd())? {
                remove_entry(child_fd.as_fd(), &child_name)?;
            }
            drop(child_fd);
            unlinkat(parent_fd, name, AtFlags::REMOVEDIR)
                .map_err(io::Error::from)
                .with_context(|| format!("removing directory '{}'", name.to_string_lossy()))?;
        } else {
            unlinkat(parent_fd, name, AtFlags::empty())
                .map_err(io::Error::from)
                .with_context(|| format!("unlinking '{}'", name.to_string_lossy()))?;
        }
        Ok(())
    }

    pub(super) fn unpack_directory(
        rootfs_fd: BorrowedFd<'_>,
        parent_rel: &Path,
        leaf: &OsStr,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        check_single_segment(leaf)?;
        let parent_fd = ensure_dir(rootfs_fd, parent_rel)?;
        match statat(parent_fd.as_fd(), leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if (st.st_mode as libc::mode_t & libc::S_IFMT) != libc::S_IFDIR {
                    remove_entry(parent_fd.as_fd(), leaf)?;
                    mkdirat(parent_fd.as_fd(), leaf, Mode::from_raw_mode(0o755))
                        .map_err(io::Error::from)?;
                }
            }
            Err(Errno::NOENT) => {
                mkdirat(parent_fd.as_fd(), leaf, Mode::from_raw_mode(0o755))
                    .map_err(io::Error::from)?;
            }
            Err(err) => return Err(io::Error::from(err).into()),
        }
        let dir_fd = open_dir_seg(parent_fd.as_fd(), leaf)
            .map_err(io::Error::from)
            .with_context(|| format!("opening unpacked directory '{}'", leaf.to_string_lossy()))?;
        let _ = fchown(dir_fd.as_fd(), uid.map(Uid::from_raw), gid.map(Gid::from_raw));
        let raw_mode = mode.map(|m| (m & 0o7777) | 0o700).unwrap_or(0o755);
        let _ = fchmod(dir_fd.as_fd(), Mode::from_raw_mode(raw_mode));
        Ok(())
    }

    pub(super) fn unpack_regular<R: Read>(
        rootfs_fd: BorrowedFd<'_>,
        parent_rel: &Path,
        leaf: &OsStr,
        reader: &mut R,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        check_single_segment(leaf)?;
        let parent_fd = ensure_dir(rootfs_fd, parent_rel)?;
        remove_entry(parent_fd.as_fd(), leaf)?;
        let fd = open_new_file_seg(parent_fd.as_fd(), leaf, Mode::from_raw_mode(0o644))
            .map_err(io::Error::from)
            .with_context(|| {
                format!(
                    "creating unpacked file '{}' in '{}'",
                    leaf.to_string_lossy(),
                    parent_rel.display()
                )
            })?;
        let file = File::from(fd);
        let mut bw = BufWriter::with_capacity(IO_BUF_BYTES, file);
        io::copy(reader, &mut bw)?;
        bw.flush()?;
        let file = bw.into_inner().map_err(|e| e.into_error())?;
        let _ = fchown(file.as_fd(), uid.map(Uid::from_raw), gid.map(Gid::from_raw));
        let raw_mode = mode.map(|m| m & 0o7777).unwrap_or(0o644);
        let _ = fchmod(file.as_fd(), Mode::from_raw_mode(raw_mode));
        Ok(())
    }

    pub(super) fn unpack_symlink(
        rootfs_fd: BorrowedFd<'_>,
        parent_rel: &Path,
        leaf: &OsStr,
        link_target: &Path,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        check_single_segment(leaf)?;
        let parent_fd = ensure_dir(rootfs_fd, parent_rel)?;
        remove_entry(parent_fd.as_fd(), leaf)?;
        symlinkat(link_target, parent_fd.as_fd(), leaf)
            .map_err(io::Error::from)
            .with_context(|| format!("creating symlink '{}'", leaf.to_string_lossy()))?;
        let _ = chownat(
            parent_fd.as_fd(),
            leaf,
            uid.map(Uid::from_raw),
            gid.map(Gid::from_raw),
            AtFlags::SYMLINK_NOFOLLOW,
        );
        Ok(())
    }

    pub(super) fn unpack_hardlink(
        rootfs_fd: BorrowedFd<'_>,
        dest_parent_rel: &Path,
        dest_leaf: &OsStr,
        target_rel: &Path,
    ) -> Result<()> {
        check_single_segment(dest_leaf)?;
        let target_parent_rel = target_rel.parent().unwrap_or(Path::new(""));
        let Some(target_leaf) = target_rel.file_name() else {
            return Ok(());
        };
        check_single_segment(target_leaf)?;

        let Some(target_parent_fd) = resolve_existing_dir(rootfs_fd, target_parent_rel)? else {
            return Ok(());
        };
        let target_st = match statat(target_parent_fd.as_fd(), target_leaf, AtFlags::SYMLINK_NOFOLLOW)
        {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(()),
            Err(err) => return Err(io::Error::from(err).into()),
        };
        if (target_st.st_mode as libc::mode_t & libc::S_IFMT) == libc::S_IFLNK {
            bail!(
                "OCI tar hardlink target '{}' is a symlink (forbidden)",
                target_rel.display()
            );
        }

        let dest_parent_fd = ensure_dir(rootfs_fd, dest_parent_rel)?;
        remove_entry(dest_parent_fd.as_fd(), dest_leaf)?;
        if linkat(
            target_parent_fd.as_fd(),
            target_leaf,
            dest_parent_fd.as_fd(),
            dest_leaf,
            AtFlags::empty(),
        )
        .is_err()
        {
            // Confined fallback copy without ever following symlinks.
            let src_fd = open_readonly_file_seg(target_parent_fd.as_fd(), target_leaf)
                .map_err(io::Error::from)
                .with_context(|| {
                    format!(
                        "opening hardlink target '{}' for confined copy",
                        target_rel.display()
                    )
                })?;
            let mut src_file = File::from(src_fd);
            let dst_fd = open_new_file_seg(
                dest_parent_fd.as_fd(),
                dest_leaf,
                Mode::from_raw_mode(target_st.st_mode & 0o7777),
            )
            .map_err(io::Error::from)?;
            let mut dst_file = File::from(dst_fd);
            io::copy(&mut src_file, &mut dst_file)?;
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
fn ensure_no_symlink_ancestors(rootfs: &Path, rel: &Path) -> Result<()> {
    let mut cur = rootfs.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            bail!("invalid path component in '{}'", rel.display());
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                bail!(
                    "OCI tar entry traverses symlink component '{}' in '{}'",
                    seg.to_string_lossy(),
                    rel.display()
                );
            }
        }
    }
    Ok(())
}

fn unpack_tar_reader<R: Read>(reader: R, rootfs: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut created_in_layer: HashSet<PathBuf> = HashSet::new();

    #[cfg(target_os = "linux")]
    let rootfs_fd = confined::open_rootfs_dir(rootfs)?;

    for entry_res in archive.entries().context("reading OCI tar layer entries")? {
        let mut entry = entry_res.context("reading OCI tar entry")?;
        let raw_path = entry.path().context("reading tar entry path")?.into_owned();
        let Some(rel_path) = sanitize_tar_rel_path(&raw_path)? else {
            continue;
        };

        let Some(leaf_os) = rel_path.file_name().map(OsStr::to_os_string) else {
            continue;
        };
        let file_name = leaf_os.to_str().unwrap_or("");
        let parent_rel = rel_path.parent().unwrap_or(Path::new(""));

        // OCI opaque directory whiteout: remove prior-layer entries in `parent_rel`.
        if file_name == ".wh..wh..opq" {
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsFd;
                if let Some(target_dir_fd) =
                    confined::resolve_existing_dir(rootfs_fd.as_fd(), parent_rel)?
                {
                    for child_name in confined::list_dir_names(target_dir_fd.as_fd())? {
                        let child_rel = parent_rel.join(&child_name);
                        if !created_in_layer.contains(&child_rel) {
                            confined::remove_entry(target_dir_fd.as_fd(), &child_name)?;
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                ensure_no_symlink_ancestors(rootfs, parent_rel)?;
                let target_dir = rootfs.join(parent_rel);
                if target_dir.is_dir() {
                    for child in fs::read_dir(&target_dir)? {
                        let child = child?;
                        let child_rel = parent_rel.join(child.file_name());
                        if !created_in_layer.contains(&child_rel) {
                            remove_path_any(&child.path())?;
                        }
                    }
                }
            }
            continue;
        }

        // OCI single-entry whiteout: `.wh.<name>` deletes `<parent>/<name>`.
        if let Some(target_name) = file_name.strip_prefix(".wh.") {
            if !target_name.is_empty()
                && target_name != "."
                && target_name != ".."
                && !target_name.contains('/')
            {
                #[cfg(target_os = "linux")]
                {
                    use std::os::fd::AsFd;
                    if let Some(parent_fd) =
                        confined::resolve_existing_dir(rootfs_fd.as_fd(), parent_rel)?
                    {
                        confined::remove_entry(parent_fd.as_fd(), OsStr::new(target_name))?;
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    ensure_no_symlink_ancestors(rootfs, parent_rel)?;
                    let target_path = rootfs.join(parent_rel).join(target_name);
                    if target_path.symlink_metadata().is_ok() {
                        remove_path_any(&target_path)?;
                    }
                }
            }
            continue;
        }

        let mut cur = rel_path.as_path();
        while !cur.as_os_str().is_empty() {
            created_in_layer.insert(cur.to_path_buf());
            cur = cur.parent().unwrap_or(Path::new(""));
        }

        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let uid = entry.header().uid().ok().map(|u| u as u32);
        let gid = entry.header().gid().ok().map(|g| g as u32);

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            match entry_type {
                tar::EntryType::Directory => {
                    confined::unpack_directory(
                        rootfs_fd.as_fd(),
                        parent_rel,
                        &leaf_os,
                        mode,
                        uid,
                        gid,
                    )?;
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    confined::unpack_regular(
                        rootfs_fd.as_fd(),
                        parent_rel,
                        &leaf_os,
                        &mut entry,
                        mode,
                        uid,
                        gid,
                    )?;
                }
                tar::EntryType::Symlink => {
                    if let Some(link_target) = entry.link_name()? {
                        confined::unpack_symlink(
                            rootfs_fd.as_fd(),
                            parent_rel,
                            &leaf_os,
                            link_target.as_ref(),
                            uid,
                            gid,
                        )?;
                    }
                }
                tar::EntryType::Link => {
                    if let Some(link_target) = entry.link_name()? {
                        if let Some(target_rel) = sanitize_tar_rel_path(link_target.as_ref())? {
                            confined::unpack_hardlink(
                                rootfs_fd.as_fd(),
                                parent_rel,
                                &leaf_os,
                                &target_rel,
                            )?;
                        }
                    }
                }
                tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                    tracing::debug!(
                        path = %rel_path.display(),
                        "skipping special device/fifo entry in unprivileged rootfs unpack"
                    );
                }
                _ => {}
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            ensure_no_symlink_ancestors(rootfs, parent_rel)?;
            let dest = rootfs.join(&rel_path);
            match entry_type {
                tar::EntryType::Directory => {
                    if let Ok(meta) = dest.symlink_metadata() {
                        if !meta.is_dir() {
                            remove_path_any(&dest)?;
                        }
                    }
                    create_dir_all_0755(&dest, rootfs)?;
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::chown(&dest, uid, gid);
                        if let Some(m) = mode {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = fs::set_permissions(
                                &dest,
                                fs::Permissions::from_mode((m & 0o7777) | 0o700),
                            );
                        }
                    }
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    if let Some(parent) = dest.parent() {
                        create_dir_all_0755(parent, rootfs)?;
                    }
                    if dest.symlink_metadata().is_ok() {
                        remove_path_any(&dest)?;
                    }
                    let f = File::create(&dest)
                        .with_context(|| format!("creating unpacked file {}", dest.display()))?;
                    let mut bw = BufWriter::with_capacity(IO_BUF_BYTES, f);
                    io::copy(&mut entry, &mut bw)?;
                    bw.flush()?;
                    drop(bw);
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::chown(&dest, uid, gid);
                        if let Some(m) = mode {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = fs::set_permissions(
                                &dest,
                                fs::Permissions::from_mode(m & 0o7777),
                            );
                        } else {
                            set_file_0644(&dest);
                        }
                    }
                }
                tar::EntryType::Symlink => {
                    if let Some(link_target) = entry.link_name()? {
                        if let Some(parent) = dest.parent() {
                            create_dir_all_0755(parent, rootfs)?;
                        }
                        if dest.symlink_metadata().is_ok() {
                            remove_path_any(&dest)?;
                        }
                        #[cfg(unix)]
                        {
                            std::os::unix::fs::symlink(link_target.as_ref(), &dest)?;
                            let _ = std::os::unix::fs::lchown(&dest, uid, gid);
                        }
                    }
                }
                tar::EntryType::Link => {
                    if let Some(link_target) = entry.link_name()? {
                        if let Some(target_rel) = sanitize_tar_rel_path(link_target.as_ref())? {
                            if let Some(tp) = target_rel.parent() {
                                ensure_no_symlink_ancestors(rootfs, tp)?;
                            }
                            let target_abs = rootfs.join(&target_rel);
                            if let Ok(meta) = target_abs.symlink_metadata() {
                                if meta.file_type().is_symlink() {
                                    bail!(
                                        "OCI tar hardlink target '{}' is a symlink (forbidden)",
                                        target_rel.display()
                                    );
                                }
                                if let Some(parent) = dest.parent() {
                                    create_dir_all_0755(parent, rootfs)?;
                                }
                                if dest.symlink_metadata().is_ok() {
                                    remove_path_any(&dest)?;
                                }
                                if fs::hard_link(&target_abs, &dest).is_err() {
                                    let _ = fs::copy(&target_abs, &dest);
                                }
                            }
                        }
                    }
                }
                tar::EntryType::Char | tar::EntryType::Block | tar::EntryType::Fifo => {
                    tracing::debug!(
                        path = %rel_path.display(),
                        "skipping special device/fifo entry in unprivileged rootfs unpack"
                    );
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Ensure `dir` exists with world-traversable `0755` mode (clearing inherited `0750`/setgid).
pub(crate) fn set_dir_0755(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Ensure a file has world-readable `0644` mode (clearing host virtio-fs `UMask=0027` `0640`).
pub(crate) fn set_file_0644(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Create `dir` and any missing ancestors below `stop_at`, forcing `0755` on each newly created
/// directory so inherited `umask 0027` or parent `setgid` bits cannot block non-root containers.
#[cfg(any(test, not(target_os = "linux")))]
fn create_dir_all_0755(dir: &Path, stop_at: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() && cur != stop_at {
        missing.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        cur = parent;
    }
    if missing.is_empty() {
        return Ok(());
    }
    missing.reverse();
    for d in missing {
        if !d.exists() {
            fs::create_dir(&d)
                .with_context(|| format!("creating directory {}", d.display()))?;
            set_dir_0755(&d);
        }
    }
    Ok(())
}

/// Recursively populate `dest` from an unpacked image `src` rootfs directory.
/// Preserves regular files, subdirectories, symlinks, ownership, and Unix mode bits.
pub fn copy_rootfs_dir(src: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)
        .with_context(|| format!("creating container rootfs {}", dest.display()))?;
    set_dir_0755(dest);
    if !src.exists() {
        return Ok(());
    }
    copy_dir_recursive(src, dest)?;
    set_dir_0755(dest);
    Ok(())
}

fn copy_dir_recursive(src: &Path, dest: &Path) -> Result<()> {
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dest.join(entry.file_name());
        if file_type.is_symlink() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let target = fs::read_link(&src_path)?;
                if dst_path.symlink_metadata().is_ok() {
                    let _ = remove_path_any(&dst_path);
                }
                std::os::unix::fs::symlink(&target, &dst_path)?;
                if let Ok(meta) = fs::symlink_metadata(&src_path) {
                    let _ = std::os::unix::fs::lchown(&dst_path, Some(meta.uid()), Some(meta.gid()));
                }
            }
        } else if file_type.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_recursive(&src_path, &dst_path)?;
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&src_path) {
                use std::os::unix::fs::MetadataExt;
                let _ = std::os::unix::fs::chown(&dst_path, Some(meta.uid()), Some(meta.gid()));
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        } else if file_type.is_file() {
            if dst_path.symlink_metadata().is_ok() {
                let _ = remove_path_any(&dst_path);
            }
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&src_path) {
                use std::os::unix::fs::MetadataExt;
                let _ = std::os::unix::fs::chown(&dst_path, Some(meta.uid()), Some(meta.gid()));
                let _ = fs::set_permissions(&dst_path, meta.permissions());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn mount_overlay_syscall(dest: &Path, opts: &str) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let dest_c = CString::new(dest.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "overlay target path contains interior NUL byte",
        )
    })?;
    let opts_c = CString::new(opts).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "overlay mount options contain interior NUL byte",
        )
    })?;
    let fstype = c"overlay";
    // SAFETY: `fstype`, `dest_c`, and `opts_c` are valid NUL-terminated C strings
    // whose buffers remain live for the duration of the `mount(2)` syscall.
    let rc = unsafe {
        libc::mount(
            fstype.as_ptr(),
            dest_c.as_ptr(),
            fstype.as_ptr(),
            0,
            opts_c.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn umount_detach_syscall(target: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let target_c = CString::new(target.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "umount target path contains interior NUL byte",
        )
    })?;
    // SAFETY: `target_c` is a valid NUL-terminated C string living for `umount2(2)`.
    let rc = unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn overlay_base() -> PathBuf {
    std::env::var_os("HANZO_OVERLAY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/hanzo-vm-overlay"))
}

/// Remove the bundles, overlays and exec files a dead runtime left under
/// `state_dir`. Its processes must be gone. What cannot be removed is logged and
/// left: no new sandbox reuses a name.
pub fn sweep_bundles(state_dir: &Path) {
    let cri = state_dir.join("cri");
    let _ = fs::remove_dir_all(cri.join("exec"));
    let Ok(bundles) = fs::read_dir(cri.join("bundles")) else {
        return;
    };
    for bundle in bundles.flatten() {
        let overlay = overlay_base().join(bundle.file_name());
        let overlay = overlay.is_dir().then_some(overlay.as_path());
        if let Err(err) = cleanup_bundle_rootfs(&bundle.path(), overlay) {
            tracing::warn!(
                bundle = %bundle.path().display(),
                error = %format!("{err:#}"),
                "stale bundle kept"
            );
        }
    }
}

/// Materialize a container rootfs at `dest` from an unpacked image `src`.
/// Prefers Linux `overlayfs` (`lowerdir=src`, `upperdir`/`workdir` on local ext4 under
/// `HANZO_OVERLAY_DIR` or `/var/lib/hanzo-vm-overlay`) via direct `mount(2)` syscall for
/// instant `<1ms` container creation, falling back cleanly to `copy_rootfs_dir` when
/// overlayfs is unavailable or returns `EPERM`/`ENODEV`.
pub fn materialize_rootfs(
    src: &Path,
    dest: &Path,
    container_id: &str,
) -> Result<Option<PathBuf>> {
    fs::create_dir_all(dest)
        .with_context(|| format!("creating container rootfs {}", dest.display()))?;
    set_dir_0755(dest);
    if !src.exists() {
        return Ok(None);
    }

    #[cfg(target_os = "linux")]
    {
        let overlay_base = overlay_base();
        let src_s = src.to_string_lossy();
        let base_s = overlay_base.to_string_lossy();
        if !src_s.contains(',')
            && !src_s.contains(':')
            && !base_s.contains(',')
            && !base_s.contains(':')
            && !container_id.contains(',')
            && !container_id.contains(':')
        {
            let ovl_dir = overlay_base.join(container_id);
            let upper = ovl_dir.join("upper");
            let work = ovl_dir.join("work");
            if fs::create_dir_all(&upper).is_ok() && fs::create_dir_all(&work).is_ok() {
                set_dir_0755(&overlay_base);
                set_dir_0755(&ovl_dir);
                set_dir_0755(&upper);
                set_dir_0755(&work);
                let opts = format!(
                    "lowerdir={},upperdir={},workdir={}",
                    src.display(),
                    upper.display(),
                    work.display()
                );
                match mount_overlay_syscall(dest, &opts) {
                    Ok(()) => return Ok(Some(ovl_dir)),
                    Err(err) => {
                        tracing::debug!(
                            container_id = %container_id,
                            error = %err,
                            "overlayfs mount(2) failed; falling back to copy_rootfs_dir"
                        );
                    }
                }
            }
            let _ = fs::remove_dir_all(&ovl_dir);
        }
    }

    let _ = container_id;
    copy_rootfs_dir(src, dest)?;
    Ok(None)
}

/// Unmount any overlayfs backing `bundle_dir/rootfs` via direct `umount2(MNT_DETACH)` syscall,
/// delete `overlay_dir`, and remove `bundle_dir`.
pub fn cleanup_bundle_rootfs(bundle_dir: &Path, overlay_dir: Option<&Path>) -> Result<()> {
    fn remove(path: &Path) -> io::Result<()> {
        match fs::remove_dir_all(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    if let Some(ovl) = overlay_dir {
        #[cfg(target_os = "linux")]
        {
            let target = bundle_dir.join("rootfs");
            if target.try_exists()? {
                // Never recurse through a mount if detach failed. Removing the
                // empty mount point first makes the remaining cleanup retryable.
                umount_detach_syscall(&target).context("detaching container rootfs")?;
                fs::remove_dir(&target)?;
            }
        }
        remove(ovl)?;
    }
    remove(bundle_dir)?;
    Ok(())
}

fn sanitize_tar_rel_path(raw: &Path) -> Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "OCI tar layer entry contains forbidden '..' traversal: '{}'",
                    raw.display()
                );
            }
            Component::Normal(seg) => clean.push(seg),
            Component::Prefix(_) => {
                bail!("unsupported path prefix in tar entry: '{}'", raw.display());
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn remove_path_any(path: &Path) -> Result<()> {
    let Ok(meta) = path.symlink_metadata() else {
        return Ok(());
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn blocks_tar_symlink_host_filesystem_escape_across_files_whiteouts_and_hardlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"host-secret").unwrap();

        let make_tar = |build: &dyn Fn(&mut tar::Builder<Vec<u8>>)| -> Vec<u8> {
            let mut b = tar::Builder::new(Vec::new());
            build(&mut b);
            b.into_inner().unwrap()
        };

        let add_escape_symlink = |b: &mut tar::Builder<Vec<u8>>| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            b.append_link(&mut h, "escape", &outside).unwrap();
        };

        // 1. Symlink escape followed by regular file `escape/pwn` must fail closed.
        {
            let rootfs = tmp.path().join("rootfs-file");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                add_escape_symlink(b);
                let data = b"pwned";
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                b.append_data(&mut h, "escape/pwn", &data[..]).unwrap();
            });
            let err = unpack_tar_reader(&raw[..], &rootfs).unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink escape rejection, got: {err:#}"
            );
            assert!(!outside.join("pwn").exists(), "wrote file outside rootfs!");
        }

        // 2. Symlink escape followed by `.wh.victim.txt` whiteout must fail closed and spare host file.
        {
            let rootfs = tmp.path().join("rootfs-wh");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                add_escape_symlink(b);
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(0);
                h.set_mode(0o644);
                b.append_data(&mut h, "escape/.wh.victim.txt", &[][..])
                    .unwrap();
            });
            assert!(unpack_tar_reader(&raw[..], &rootfs).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"host-secret");
        }

        // 3. Symlink escape followed by opaque whiteout `.wh..wh..opq` must fail closed.
        {
            let rootfs = tmp.path().join("rootfs-opq");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                add_escape_symlink(b);
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(0);
                h.set_mode(0o644);
                b.append_data(&mut h, "escape/.wh..wh..opq", &[][..])
                    .unwrap();
            });
            assert!(unpack_tar_reader(&raw[..], &rootfs).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"host-secret");
        }

        // 4. Hardlink into escaped symlink parent (`escape/hl -> ok.txt`) must fail closed.
        {
            let rootfs = tmp.path().join("rootfs-hl-dst");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                add_escape_symlink(b);
                let data = b"hello";
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                b.append_data(&mut h, "ok.txt", &data[..]).unwrap();
                let mut hl = tar::Header::new_gnu();
                hl.set_entry_type(tar::EntryType::Link);
                hl.set_size(0);
                b.append_link(&mut hl, "escape/hl", "ok.txt").unwrap();
            });
            assert!(unpack_tar_reader(&raw[..], &rootfs).is_err());
            assert!(!outside.join("hl").exists());
        }

        // 5. Hardlink sourcing through escaped symlink (`stolen -> escape/victim.txt`) must fail closed.
        {
            let rootfs = tmp.path().join("rootfs-hl-src");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                add_escape_symlink(b);
                let mut hl = tar::Header::new_gnu();
                hl.set_entry_type(tar::EntryType::Link);
                hl.set_size(0);
                b.append_link(&mut hl, "stolen", "escape/victim.txt")
                    .unwrap();
            });
            assert!(unpack_tar_reader(&raw[..], &rootfs).is_err());
            assert!(!rootfs.join("stolen").exists());
        }

        // 6. Hardlink directly to a symlink entry (`stolen -> sym_victim`) must fail closed.
        {
            let rootfs = tmp.path().join("rootfs-hl-sym");
            fs::create_dir_all(&rootfs).unwrap();
            let raw = make_tar(&|b| {
                let mut sh = tar::Header::new_gnu();
                sh.set_entry_type(tar::EntryType::Symlink);
                sh.set_size(0);
                sh.set_mode(0o777);
                b.append_link(&mut sh, "sym_victim", &victim).unwrap();
                let mut hl = tar::Header::new_gnu();
                hl.set_entry_type(tar::EntryType::Link);
                hl.set_size(0);
                b.append_link(&mut hl, "stolen", "sym_victim").unwrap();
            });
            assert!(unpack_tar_reader(&raw[..], &rootfs).is_err());
            assert!(!rootfs.join("stolen").exists());
        }
    }

    #[test]
    fn rejects_parent_traversal_in_tar_paths() {
        assert!(sanitize_tar_rel_path(Path::new("../etc/passwd")).is_err());
        assert!(sanitize_tar_rel_path(Path::new("a/../../escape")).is_err());
        assert_eq!(
            sanitize_tar_rel_path(Path::new("/usr/bin/sh")).unwrap(),
            Some(PathBuf::from("usr/bin/sh"))
        );
    }

    #[test]
    fn unpacks_zstd_layer_with_pure_rust_decoder() {
        const TAR_ZST: [u8; 100] = [
            40, 181, 47, 253, 4, 88, 189, 2, 0, 18, 196, 14, 23, 128, 197, 233, 57, 16, 217, 206,
            65, 111, 26, 18, 25, 77, 113, 244, 4, 249, 224, 18, 54, 15, 42, 3, 20, 0, 1, 211, 99,
            203, 168, 197, 4, 38, 245, 218, 92, 74, 143, 241, 129, 201, 113, 54, 38, 207, 249, 31,
            33, 228, 159, 29, 148, 72, 189, 86, 44, 85, 1, 9, 0, 213, 11, 224, 3, 2, 148, 21, 111,
            72, 13, 0, 201, 1, 6, 208, 106, 128, 99, 229, 50, 104, 2, 95, 23, 237, 79, 90,
        ];
        let tmp = tempfile::tempdir().unwrap();
        let blob = tmp.path().join("layer.tar.zst");
        let rootfs = tmp.path().join("rootfs");
        fs::write(&blob, TAR_ZST).unwrap();
        fs::create_dir_all(&rootfs).unwrap();

        unpack_zstd_pure_rust(&blob, &rootfs).unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/zstd.txt")).unwrap(),
            "zstd-pure-rust-ok\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let etc_mode = fs::metadata(rootfs.join("etc")).unwrap().permissions().mode() & 0o7777;
            assert_eq!(etc_mode, 0o755);
        }

        let rootfs_auto = tmp.path().join("rootfs-auto");
        fs::create_dir_all(&rootfs_auto).unwrap();
        unpack_oci_layer(
            &blob,
            "application/vnd.oci.image.layer.v1.tar+zstd",
            &rootfs_auto,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(rootfs_auto.join("etc/zstd.txt")).unwrap(),
            "zstd-pure-rust-ok\n"
        );
    }

    #[test]
    fn create_dir_all_0755_clears_inherited_umask_and_setgid() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let rootfs = tmp.path().join("rootfs");
            fs::create_dir_all(&rootfs).unwrap();
            fs::set_permissions(&rootfs, fs::Permissions::from_mode(0o2750)).unwrap();
            let nested = rootfs.join("etc/hanzo/certs");
            create_dir_all_0755(&nested, &rootfs).unwrap();
            for rel in ["etc", "etc/hanzo", "etc/hanzo/certs"] {
                let mode = fs::metadata(rootfs.join(rel)).unwrap().permissions().mode() & 0o7777;
                assert_eq!(mode, 0o755, "expected 0755 on {rel}, got {mode:#o}");
            }
        }
    }

    #[test]
    fn copy_rootfs_dir_sets_0755_on_rootfs_root() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("src");
            let dst = tmp.path().join("dst");
            fs::create_dir_all(&src).unwrap();
            fs::set_permissions(&src, fs::Permissions::from_mode(0o750)).unwrap();
            fs::write(src.join("ok"), b"ok").unwrap();
            copy_rootfs_dir(&src, &dst).unwrap();
            let mode = fs::metadata(&dst).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755);
        }
    }

    static OVERLAY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn materialize_rootfs_falls_back_cleanly_and_cleans_up() {
        let _lock = OVERLAY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let bundle = tmp.path().join("bundle");
        let dst = bundle.join("rootfs");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hello.txt"), b"overlay-fallback-ok").unwrap();

        // Force fallback path via a path containing ',' (invalid in overlay mount options).
        let bad_ovl = tmp.path().join("ovl,bad");
        std::env::set_var("HANZO_OVERLAY_DIR", &bad_ovl);
        let ovl = materialize_rootfs(&src, &dst, "ctr-test-1").unwrap();
        std::env::remove_var("HANZO_OVERLAY_DIR");
        assert!(ovl.is_none());
        assert_eq!(
            fs::read_to_string(dst.join("hello.txt")).unwrap(),
            "overlay-fallback-ok"
        );
        cleanup_bundle_rootfs(&bundle, ovl.as_deref()).unwrap();
        cleanup_bundle_rootfs(&bundle, ovl.as_deref()).unwrap();
        assert!(!bundle.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn overlay_syscall_direct_path_and_nul_validation() {
        let _lock = OVERLAY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Validate interior NUL rejection before reaching libc::mount/umount2.
        let nul_path = Path::new("/tmp/bad\0path");
        assert_eq!(
            mount_overlay_syscall(nul_path, "lowerdir=/a,upperdir=/b,workdir=/c")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            mount_overlay_syscall(Path::new("/tmp/ok"), "lowerdir=/a\0b")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            umount_detach_syscall(nul_path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Exercise the live mount(2) syscall path (either mounts when privileged or
        // falls back cleanly on EPERM/ENODEV without leaking the overlay dir).
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let bundle = tmp.path().join("bundle");
        let dst = bundle.join("rootfs");
        let ovl_base = tmp.path().join("overlay");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("probe.txt"), b"direct-syscall-ok").unwrap();

        std::env::set_var("HANZO_OVERLAY_DIR", &ovl_base);
        let ovl = materialize_rootfs(&src, &dst, "ctr-syscall-1").unwrap();
        std::env::remove_var("HANZO_OVERLAY_DIR");

        assert_eq!(
            fs::read_to_string(dst.join("probe.txt")).unwrap(),
            "direct-syscall-ok"
        );
        if ovl.is_none() {
            assert!(
                !ovl_base.join("ctr-syscall-1").exists(),
                "failed mount(2) must remove unused overlay staging dir"
            );
        }
        cleanup_bundle_rootfs(&bundle, ovl.as_deref()).unwrap();
        assert!(!bundle.exists());
        assert!(!ovl_base.join("ctr-syscall-1").exists());
    }
}
