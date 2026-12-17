//! A vsock address is valid only while the kernel claim on this file is held.
//! Both the virtio device and the VM retain the same claim across guest resets.
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

const CLAIM_ATTEMPTS: u32 = 64;

/// Candidates lie above every address an earlier hanzo-vm registered (the
/// fixed CID 3 and a pid-derived range ending at 0x8000_0402), so a claim never
/// races an older instance that registers late. 0xFFFF_FFFF is the wildcard.
const POOL_START: u32 = 0x8000_1000;
const POOL_END: u32 = 0xFFFF_0000;

#[derive(Debug)]
pub(crate) struct GuestVsock {
    pub(super) file: File,
    cid: u32,
    ready: AtomicBool,
}

impl GuestVsock {
    /// Try candidates on one open vhost file. Only the kernel's successful
    /// SET_GUEST_CID grants an address: EADDRINUSE means another VM holds it,
    /// so the next candidate is tried, up to a fixed bound. Any other error
    /// is final.
    pub(super) fn claim(
        file: File,
        seed: u32,
        mut register: impl FnMut(&File, u32) -> io::Result<()>,
    ) -> io::Result<Self> {
        let first = POOL_START + seed % (POOL_END - POOL_START - CLAIM_ATTEMPTS);
        for cid in first..first + CLAIM_ATTEMPTS {
            match register(&file, cid) {
                Ok(()) => {
                    return Ok(Self {
                        file,
                        cid,
                        ready: AtomicBool::new(false),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free guest CID after bounded retries",
        ))
    }

    pub(super) fn cid(&self) -> u32 {
        self.cid
    }

    /// Set once every queue of the device is programmed and the worker runs;
    /// cleared before the worker stops.
    pub(super) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// The address clients may dial, only while the device is active.
    pub(crate) fn active_cid(&self) -> Option<u32> {
        self.ready.load(Ordering::Acquire).then_some(self.cid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::os::fd::AsRawFd;

    fn dummy() -> File {
        File::open("/dev/null").unwrap()
    }

    #[test]
    fn simultaneous_guests_with_the_same_seed_never_share_a_cid() {
        let mut taken = HashSet::new();
        let mut register = |_: &File, cid: u32| {
            assert!((POOL_START..POOL_END).contains(&cid));
            if !taken.insert(cid) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            Ok(())
        };
        let a = GuestVsock::claim(dummy(), u32::MAX, &mut register).unwrap();
        let b = GuestVsock::claim(dummy(), u32::MAX, &mut register).unwrap();
        a.set_ready(true);
        b.set_ready(true);
        assert_ne!(a.active_cid(), b.active_cid());
        assert_eq!(b.cid(), a.cid() + 1);
    }

    #[test]
    fn an_unclaimed_address_never_reaches_the_client() {
        for (kind, attempts) in [
            (io::ErrorKind::AddrInUse, CLAIM_ATTEMPTS),
            (io::ErrorKind::PermissionDenied, 1),
            (io::ErrorKind::InvalidInput, 1),
        ] {
            let mut calls = 0;
            let result = GuestVsock::claim(dummy(), 0, |_, _| {
                calls += 1;
                Err(kind.into())
            });
            assert_eq!(result.unwrap_err().kind(), kind);
            assert_eq!(calls, attempts);
        }
    }

    #[test]
    fn candidates_stay_inside_the_pool_for_every_seed() {
        for seed in [0, 1, u32::MAX / 2, u32::MAX - 1, u32::MAX] {
            let mut seen = Vec::new();
            let _ = GuestVsock::claim(dummy(), seed, |_, cid| {
                seen.push(cid);
                Err(io::ErrorKind::AddrInUse.into())
            });
            assert_eq!(seen.len() as u32, CLAIM_ATTEMPTS);
            assert!(seen.iter().all(|c| (POOL_START..POOL_END).contains(c)));
        }
    }

    #[test]
    fn activation_and_reset_keep_the_original_claim() {
        let file = dummy();
        let fd = file.as_raw_fd();
        let mut claimed = None;
        let vsock = GuestVsock::claim(file, 0, |f, cid| {
            assert_eq!(fd, f.as_raw_fd());
            claimed = Some(cid);
            Ok(())
        })
        .unwrap();
        assert_eq!(vsock.active_cid(), None);
        vsock.set_ready(true);
        assert_eq!(vsock.active_cid(), claimed);
        vsock.set_ready(false);
        assert_eq!(vsock.active_cid(), None);
        assert_eq!(vsock.file.as_raw_fd(), fd);
        assert!(vsock.file.metadata().is_ok());
        vsock.set_ready(true);
        assert_eq!(vsock.active_cid(), claimed);
    }
}
