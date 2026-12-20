//! The guest's vsock address in a cloud-hypervisor VM.
//!
//! cloud-hypervisor's vsock device is a Unix socket on the host, so the kernel
//! grants no address and cannot say one is taken. An address is held instead by
//! an exclusive lock on a file named for it in a directory private to this
//! user. The lock is the claim: the kernel drops it when the holder exits, even
//! by a kill, so a crashed controller never strands its address. A VM holds it
//! until its VMM process has been reaped.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// An address no other VM of this user holds while this value lives.
#[derive(Debug)]
pub(crate) struct GuestCid {
    cid: u32,
    path: PathBuf,
    _lock: File,
}

impl GuestCid {
    /// A free address from the shared pool, offered in order from `seed`.
    pub(crate) fn claim(dir: &Path, seed: u32) -> io::Result<Self> {
        vm_proto::cid::claim(seed, |cid| lock(dir, cid)).map(|(_, held)| held)
    }

    /// The address a restored guest already has: its kernel read it at boot and
    /// the snapshot keeps it, so it cannot be changed, only held or refused.
    pub(crate) fn hold(dir: &Path, cid: u32) -> io::Result<Self> {
        lock(dir, cid)
    }

    pub(crate) fn cid(&self) -> u32 {
        self.cid
    }
}

impl Drop for GuestCid {
    /// Unlink before the lock goes, so the directory does not collect one file
    /// per address ever used. [`lock`] checks for exactly this.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Lock the file for `cid`. Another holder is `AddrInUse`, as in the pool.
fn lock(dir: &Path, cid: u32) -> io::Result<GuestCid> {
    let path = dir.join(cid.to_string());
    loop {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            let err = io::Error::last_os_error();
            return Err(if err.kind() == io::ErrorKind::WouldBlock {
                io::ErrorKind::AddrInUse.into()
            } else {
                err
            });
        }
        // The holder before us unlinks its file as it lets go, and we may have
        // opened that file just before. Its lock then means nothing: the next
        // claimant creates a new file at this path.
        match std::fs::metadata(&path) {
            Ok(now) if now.ino() == file.metadata()?.ino() => {
                return Ok(GuestCid {
                    cid,
                    path,
                    _lock: file,
                })
            }
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vm-ch-cid-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn two_claims_with_the_same_seed_hold_distinct_addresses() {
        let dir = scratch("distinct");
        let a = GuestCid::claim(&dir, u32::MAX).unwrap();
        let b = GuestCid::claim(&dir, u32::MAX).unwrap();
        assert_ne!(a.cid(), b.cid());
        assert!((vm_proto::cid::POOL_START..vm_proto::cid::POOL_END).contains(&a.cid()));
        assert!((vm_proto::cid::POOL_START..vm_proto::cid::POOL_END).contains(&b.cid()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_released_address_is_free_again_and_leaves_no_file() {
        let dir = scratch("release");
        let a = GuestCid::claim(&dir, 7).unwrap();
        let cid = a.cid();
        assert!(GuestCid::hold(&dir, cid).is_err());
        drop(a);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert_eq!(GuestCid::claim(&dir, 7).unwrap().cid(), cid);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_held_address_is_refused_to_a_restore_that_needs_it() {
        let dir = scratch("hold");
        let a = GuestCid::claim(&dir, 11).unwrap();
        let err = GuestCid::hold(&dir, a.cid()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        let free = GuestCid::hold(&dir, 3).unwrap();
        assert_eq!(free.cid(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pool_with_no_free_address_is_an_error() {
        let dir = scratch("full");
        let held: Vec<_> = (0..vm_proto::cid::ATTEMPTS)
            .map(|_| GuestCid::claim(&dir, 5).unwrap())
            .collect();
        assert_eq!(
            GuestCid::claim(&dir, 5).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
