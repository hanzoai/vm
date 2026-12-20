//! A vsock address is valid only while the kernel claim on this file is held.
//! Both the virtio device and the VM retain the same claim across guest resets.
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
pub(crate) struct GuestVsock {
    pub(super) file: File,
    cid: u32,
    ready: AtomicBool,
}

impl GuestVsock {
    /// Offer vm-proto's pool to the kernel on one open vhost file. Only the
    /// kernel's successful SET_GUEST_CID grants an address.
    pub(super) fn claim(
        file: File,
        seed: u32,
        mut register: impl FnMut(&File, u32) -> io::Result<()>,
    ) -> io::Result<Self> {
        let (cid, ()) = vm_proto::cid::claim(seed, |cid| register(&file, cid))?;
        Ok(Self {
            file,
            cid,
            ready: AtomicBool::new(false),
        })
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
    }

    #[test]
    fn an_unclaimed_address_never_reaches_the_client() {
        let result = GuestVsock::claim(dummy(), 0, |_, _| {
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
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
