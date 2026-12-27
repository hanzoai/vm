//! OCI layer decompression, tar extraction with `.wh.` / `.wh..wh..opq` whiteouts,
//! ZipSlip protection, and container rootfs materialization.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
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

fn unpack_tar_reader<R: Read>(reader: R, rootfs: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    let mut created_in_layer: HashSet<PathBuf> = HashSet::new();

    for entry_res in archive.entries().context("reading OCI tar layer entries")? {
        let mut entry = entry_res.context("reading OCI tar entry")?;
        let raw_path = entry.path().context("reading tar entry path")?.into_owned();
        let Some(rel_path) = sanitize_tar_rel_path(&raw_path)? else {
            continue;
        };

        let file_name = rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let parent_rel = rel_path.parent().unwrap_or(Path::new(""));

        // OCI opaque directory whiteout: remove prior-layer entries in `parent_rel`.
        if file_name == ".wh..wh..opq" {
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
            continue;
        }

        // OCI single-entry whiteout: `.wh.<name>` deletes `<parent>/<name>`.
        if let Some(target_name) = file_name.strip_prefix(".wh.") {
            if !target_name.is_empty() && !target_name.contains('/') {
                let target_path = rootfs.join(parent_rel).join(target_name);
                if target_path.symlink_metadata().is_ok() {
                    remove_path_any(&target_path)?;
                }
            }
            continue;
        }

        let mut cur = rel_path.as_path();
        while !cur.as_os_str().is_empty() {
            created_in_layer.insert(cur.to_path_buf());
            cur = cur.parent().unwrap_or(Path::new(""));
        }

        let dest = rootfs.join(&rel_path);
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let uid = entry.header().uid().ok().map(|u| u as u32);
        let gid = entry.header().gid().ok().map(|g| g as u32);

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
                        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(m & 0o7777));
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
                        let target_abs = rootfs.join(target_rel);
                        if let Some(parent) = dest.parent() {
                            create_dir_all_0755(parent, rootfs)?;
                        }
                        if dest.symlink_metadata().is_ok() {
                            remove_path_any(&dest)?;
                        }
                        if target_abs.exists() && fs::hard_link(&target_abs, &dest).is_err() {
                            let _ = fs::copy(&target_abs, &dest);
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

/// Materialize a container rootfs at `dest` from an unpacked image `src`.
/// Prefers Linux `overlayfs` (`lowerdir=src`, `upperdir`/`workdir` on local ext4 under
/// `HANZO_OVERLAY_DIR` or `/var/lib/hanzo-vm-overlay`) for instant `<5ms` container creation,
/// falling back cleanly to `copy_rootfs_dir` when overlayfs is unavailable or fails to mount.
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
        let overlay_base = std::env::var_os("HANZO_OVERLAY_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/hanzo-vm-overlay"));
        let src_s = src.to_string_lossy();
        let base_s = overlay_base.to_string_lossy();
        if !src_s.contains(',')
            && !src_s.contains(':')
            && !base_s.contains(',')
            && !base_s.contains(':')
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
                match Command::new("mount")
                    .args(["-t", "overlay", "overlay", "-o", &opts])
                    .arg(dest)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                {
                    Ok(out) if out.status.success() => return Ok(Some(ovl_dir)),
                    Ok(out) => {
                        tracing::debug!(
                            container_id = %container_id,
                            stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                            "overlayfs mount failed; falling back to copy_rootfs_dir"
                        );
                    }
                    Err(err) => {
                        tracing::debug!(
                            container_id = %container_id,
                            error = %err,
                            "spawning mount -t overlay failed; falling back to copy_rootfs_dir"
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

/// Unmount any overlayfs backing `bundle_dir/rootfs`, delete `overlay_dir`, and remove `bundle_dir`.
pub fn cleanup_bundle_rootfs(bundle_dir: &Path, overlay_dir: Option<&Path>) {
    if let Some(ovl) = overlay_dir {
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("umount")
                .args(["-l"])
                .arg(bundle_dir.join("rootfs"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(ovl);
    }
    let _ = fs::remove_dir_all(bundle_dir);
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

    #[test]
    fn materialize_rootfs_falls_back_cleanly_and_cleans_up() {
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
        cleanup_bundle_rootfs(&bundle, ovl.as_deref());
        assert!(!bundle.exists());
    }
}
