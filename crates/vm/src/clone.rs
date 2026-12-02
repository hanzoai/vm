//! Rootfs clone (Linux & Windows). The base image is a 4 GB sparse ext4 file;
//! a plain `fs::copy` materializes every hole as written zeros, so clone with
//! the cheapest sparse mechanism the host filesystem offers.
#![allow(unsafe_code)]

use std::fs::File;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;

use anyhow::{Context, Result};

/// Clone `src` to `dst`, preserving sparseness where the filesystem allows.
#[cfg(target_os = "linux")]
pub fn clone_file(src: &str, dst: &str) -> Result<()> {
    let sf = File::open(src).with_context(|| format!("failed to open {}", src))?;
    let df = File::create(dst).with_context(|| format!("failed to create {}", dst))?;
    if reflink(&sf, &df).is_ok() {
        return Ok(());
    }
    if sparse_copy(&sf, &df).is_ok() {
        return Ok(());
    }
    drop(df); // fs::copy reopens and truncates any partial sparse copy
    std::fs::copy(src, dst).with_context(|| format!("failed to copy {} -> {}", src, dst))?;
    Ok(())
}

/// Clone `src` to `dst` on Windows NTFS using `FSCTL_SET_SPARSE` and skipping
/// all-zero blocks, plus writing a `.source` sidecar so `vm-windows` can stage
/// directly from its WSL2 ext4 cache when the source image is unchanged.
#[cfg(target_os = "windows")]
pub fn clone_file(src: &str, dst: &str) -> Result<()> {
    use std::io::Read;
    use std::os::windows::fs::FileExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let mut sf = File::open(src).with_context(|| format!("failed to open {}", src))?;
    let len = sf.metadata()?.len();
    let df = File::create(dst).with_context(|| format!("failed to create {}", dst))?;

    unsafe {
        let mut returned: u32 = 0;
        let _ = DeviceIoControl(
            df.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
    }

    df.set_len(len)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut offset: u64 = 0;
    while offset < len {
        let n = sf.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if chunk.iter().any(|&b| b != 0) {
            let mut written = 0usize;
            while written < n {
                let w = df.seek_write(&chunk[written..], offset + written as u64)?;
                if w == 0 {
                    anyhow::bail!("seek_write returned 0 writing {}", dst);
                }
                written += w;
            }
        }
        offset += n as u64;
    }

    if let Ok(canon) = std::fs::canonicalize(src) {
        let _ = std::fs::write(
            format!("{dst}.source"),
            format!("{}\n{}\n", canon.display(), len),
        );
    }
    Ok(())
}

/// Reflink `src` to `dst` (FICLONE), no fallback. Fails on filesystems
/// without reflink (ext4, tmpfs) and across filesystems (EXDEV); the
/// caller decides where the working copy should live in that case.
#[cfg(target_os = "linux")]
pub fn reflink_file(src: &str, dst: &str) -> io::Result<()> {
    let sf = File::open(src)?;
    let df = File::create(dst)?;
    let r = reflink(&sf, &df);
    if r.is_err() {
        drop(df);
        let _ = std::fs::remove_file(dst);
    }
    r
}

#[cfg(target_os = "linux")]
fn reflink(src: &File, dst: &File) -> io::Result<()> {
    // EOPNOTSUPP on ext4/tmpfs; the caller falls through to sparse_copy.
    let ret = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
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
    use std::io::{Seek, SeekFrom, Write};

    const HOLE: u64 = 16 * 1024 * 1024;

    #[test]
    fn clone_preserves_content_and_holes() {
        let dir = std::env::temp_dir().join(format!("vm-clone-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");

        let mut f = File::create(&src).unwrap();
        f.write_all(b"head data").unwrap();
        f.seek(SeekFrom::Start(HOLE)).unwrap();
        f.write_all(b"tail data").unwrap();
        f.set_len(HOLE + 4096).unwrap();
        drop(f);

        clone_file(src.to_str().unwrap(), dst.to_str().unwrap()).unwrap();

        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&dst).unwrap());
        let meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(meta.len(), HOLE + 4096);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let allocated = meta.blocks() * 512;
            assert!(
                allocated < 1024 * 1024,
                "destination materialized holes: {} bytes allocated for {} apparent",
                allocated,
                meta.len()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clone_across_filesystems_stays_sparse() {
        use std::os::unix::fs::MetadataExt;
        if !std::path::Path::new("/dev/shm").is_dir() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("vm-clone-x-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        let dst = format!("/dev/shm/vm-clone-x-{}.img", std::process::id());

        let mut f = File::create(&src).unwrap();
        f.write_all(b"head data").unwrap();
        f.seek(SeekFrom::Start(HOLE)).unwrap();
        f.write_all(b"tail data").unwrap();
        f.set_len(HOLE + 4096).unwrap();
        drop(f);

        clone_file(src.to_str().unwrap(), &dst).unwrap();

        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&dst).unwrap());
        let meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(meta.len(), HOLE + 4096);
        let allocated = meta.blocks() * 512;
        assert!(
            allocated < 1024 * 1024,
            "destination materialized holes: {} bytes allocated",
            allocated
        );

        std::fs::remove_file(&dst).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
