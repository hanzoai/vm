//! Linux rootfs clone. The base image is a 4 GB sparse ext4 file; a plain
//! `fs::copy` materializes every hole as written zeros (~1.2 s on ext4), so
//! clone with the cheapest mechanism the filesystem offers:
//!
//! 1. `ioctl(FICLONE)` — free reflink on XFS/btrfs.
//! 2. Sparse copy — walk `lseek(SEEK_DATA)`/`lseek(SEEK_HOLE)` extents,
//!    `copy_file_range` only the data, `ftruncate` to full size so holes
//!    stay holes.
//! 3. Plain copy — filesystems without SEEK_HOLE.
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::fd::AsRawFd;

use anyhow::{Context, Result};

/// Create `dst` for a clone: it must not exist, is never reached through a
/// link, and is readable by this user alone. A disk that the guest boots is
/// the guest's whole world, so nobody else gets to put a file where it will be.
fn create_new(dst: &str) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
}

/// Clone `src` to the new file `dst`, preserving sparseness where the
/// filesystem allows. An existing `dst` is an error, never overwritten.
pub fn clone_file(src: &str, dst: &str) -> Result<()> {
    let mut sf = File::open(src).with_context(|| format!("failed to open {}", src))?;
    let mut df = create_new(dst).with_context(|| format!("failed to create {}", dst))?;
    if reflink(&sf, &df).is_ok() {
        return Ok(());
    }
    if sparse_copy(&sf, &df).is_ok() {
        return Ok(());
    }
    // Start over on the same open file: reopening the path would follow
    // whatever it names by then.
    df.set_len(0)?;
    sf.seek(SeekFrom::Start(0))?;
    io::copy(&mut sf, &mut df).with_context(|| format!("failed to copy {} -> {}", src, dst))?;
    Ok(())
}

/// Reflink `src` to `dst` (FICLONE), no fallback. Fails on filesystems
/// without reflink (ext4, tmpfs) and across filesystems (EXDEV); the
/// caller decides where the working copy should live in that case.
pub fn reflink_file(src: &str, dst: &str) -> io::Result<()> {
    let sf = File::open(src)?;
    let df = create_new(dst)?;
    let r = reflink(&sf, &df);
    if r.is_err() {
        drop(df);
        let _ = std::fs::remove_file(dst);
    }
    r
}

fn reflink(src: &File, dst: &File) -> io::Result<()> {
    // EOPNOTSUPP on ext4/tmpfs; the caller falls through to sparse_copy.
    let ret = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn sparse_copy(src: &File, dst: &File) -> io::Result<()> {
    let len = src.metadata()?.len();
    dst.set_len(len)?;
    let (sfd, dfd) = (src.as_raw_fd(), dst.as_raw_fd());
    // copy_file_range refuses cross-filesystem copies (EXDEV, kernels
    // >= 5.19); pread/pwrite covers that at page-cache speed.
    let mut use_rw = false;
    let mut buf = Vec::new();
    let mut off: i64 = 0;
    while (off as u64) < len {
        let data = unsafe { libc::lseek(sfd, off, libc::SEEK_DATA) };
        if data < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break; // only holes from `off` to EOF
            }
            return Err(err); // EINVAL: no SEEK_DATA on this fs
        }
        let end = unsafe { libc::lseek(sfd, data, libc::SEEK_HOLE) };
        if end < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pos = data;
        while pos < end {
            if use_rw {
                if buf.is_empty() {
                    buf = vec![0u8; 1 << 20];
                }
                let want = ((end - pos) as usize).min(buf.len());
                let n =
                    unsafe { libc::pread(sfd, buf.as_mut_ptr() as *mut libc::c_void, want, pos) };
                if n <= 0 {
                    return Err(io::Error::last_os_error());
                }
                let n = n as i64;
                let mut written: i64 = 0;
                while written < n {
                    let w = unsafe {
                        libc::pwrite(
                            dfd,
                            buf.as_ptr().add(written as usize) as *const libc::c_void,
                            (n - written) as usize,
                            pos + written,
                        )
                    };
                    if w <= 0 {
                        return Err(io::Error::last_os_error());
                    }
                    written += w as i64;
                }
                pos += n;
                continue;
            }
            let (mut s_off, mut d_off) = (pos, pos);
            let n = unsafe {
                libc::copy_file_range(sfd, &mut s_off, dfd, &mut d_off, (end - pos) as usize, 0)
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EXDEV) | Some(libc::EINVAL) | Some(libc::ENOSYS) => {
                        use_rw = true;
                        continue;
                    }
                    _ => return Err(err),
                }
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "copy_file_range returned 0 before extent end",
                ));
            }
            pos += n as i64;
        }
        off = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    const HOLE: u64 = 100 * 1024 * 1024;

    #[test]
    fn clone_preserves_content_and_holes() {
        let dir = tempfile::tempdir().unwrap();
        check_sparse_clone(&dir.path().join("src.img"), dir.path());
    }

    fn check_sparse_clone(src: &Path, to: &Path) {
        let dst = to.join("dst.img");

        let mut f = File::create(src).unwrap();
        f.write_all(b"head data").unwrap();
        f.seek(SeekFrom::Start(HOLE)).unwrap();
        f.write_all(b"tail data").unwrap();
        f.set_len(HOLE + 4096).unwrap();
        drop(f);

        // On ext4/tmpfs the FICLONE attempt fails (EOPNOTSUPP) and the
        // sparse copy takes over; on XFS/btrfs the reflink succeeds. Either
        // way the result must be identical and stay sparse.
        clone_file(src.to_str().unwrap(), dst.to_str().unwrap()).unwrap();

        // Compare every byte without materializing two 100 MiB images in RAM.
        let mut source = File::open(src).unwrap();
        let mut copied = File::open(&dst).unwrap();
        let mut expected = [0; 32 * 1024];
        let mut actual = [0; 32 * 1024];
        loop {
            let n = source.read(&mut expected).unwrap();
            if n == 0 {
                break;
            }
            copied.read_exact(&mut actual[..n]).unwrap();
            assert!(expected[..n] == actual[..n], "clone content differs");
        }
        let meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(meta.len(), HOLE + 4096);
        let allocated = meta.blocks() * 512;
        assert!(
            allocated < 1024 * 1024,
            "destination materialized holes: {} bytes allocated for {} apparent",
            allocated,
            meta.len()
        );
    }

    #[test]
    fn a_clone_never_replaces_or_follows_what_is_already_there() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let src = dir.join("src.img");
        std::fs::write(&src, b"disk").unwrap();
        let (src, dst) = (src.to_str().unwrap(), dir.join("dst.img"));

        clone_file(src, dst.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"disk");
        let mode = std::fs::metadata(&dst).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(clone_file(src, dst.to_str().unwrap()).is_err());

        // A link planted at the destination is not written through.
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let link = dir.join("link.img");
        symlink(&victim, &link).unwrap();
        assert!(clone_file(src, link.to_str().unwrap()).is_err());
        assert!(reflink_file(src, link.to_str().unwrap()).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn clone_across_filesystems_stays_sparse() {
        use std::os::fd::FromRawFd;

        let dir = tempfile::tempdir().unwrap();
        if let Some(scratch) = std::env::var_os("HANZO_VM_TEST_SECOND_FS") {
            let to = tempfile::tempdir_in(scratch).unwrap();
            assert_ne!(
                dir.path().metadata().unwrap().dev(),
                to.path().metadata().unwrap().dev(),
                "set HANZO_VM_TEST_SECOND_FS to a different filesystem than TMPDIR"
            );
            check_sparse_clone(&dir.path().join("src.img"), to.path());
            return;
        }

        // Factory guests may have no /dev/shm. A memfd lives on the kernel's
        // own shmem filesystem even when TMPDIR itself is a tmpfs mount.
        // Keep its descriptor open through the clone and every byte comparison.
        // SAFETY: the name is a static C string, and a successful call hands
        // ownership of one new descriptor to the File below.
        let fd = unsafe { libc::memfd_create(c"vm-clone".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create: {}", io::Error::last_os_error());
        // SAFETY: fd is valid, unique and owned by this test.
        let source = unsafe { File::from_raw_fd(fd) };
        assert_ne!(
            source.metadata().unwrap().dev(),
            dir.path().metadata().unwrap().dev(),
            "the sparse copy must cross a filesystem boundary"
        );
        let path = format!("/proc/self/fd/{}", source.as_raw_fd());
        check_sparse_clone(Path::new(&path), dir.path());
    }
}
