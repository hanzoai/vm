//! The address a guest has on its vsock. One allocator hands it out for every
//! backend, so no two guests that share its arbiter are given the same one.
//!
//! The pool lies above every address an earlier hanzo-vm registered (the fixed
//! CID 3 and a pid-derived range ending at 0x8000_0402), so a claim never
//! races an older instance that registers late. 0xFFFF_FFFF is the wildcard.
//!
//! Only the backend's own arbiter grants an address: the kernel's
//! `VHOST_VSOCK_SET_GUEST_CID` for the KVM backend, which covers every guest of
//! the host with a vhost-vsock device, and a file lock in the user's temporary
//! directory for cloud-hypervisor, which covers that user's cloud-hypervisor
//! guests. A candidate it reports taken (`AddrInUse`) is skipped, up to a fixed
//! bound; any other error is final.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;

pub const POOL_START: u32 = 0x8000_1000;
pub const POOL_END: u32 = 0xFFFF_0000;
pub const ATTEMPTS: u32 = 64;

/// Spreads contenders over the pool. The arbiter, not the seed, decides who
/// holds an address.
pub fn seed() -> u32 {
    RandomState::new().hash_one(std::process::id()) as u32
}

/// Offer candidates in order from `seed` to `register` until one is granted,
/// and return it with whatever `register` made of the grant (the lock or file
/// that keeps it).
pub fn claim<T>(seed: u32, mut register: impl FnMut(u32) -> io::Result<T>) -> io::Result<(u32, T)> {
    let first = POOL_START + seed % (POOL_END - POOL_START - ATTEMPTS);
    for cid in first..first + ATTEMPTS {
        match register(cid) {
            Ok(held) => return Ok((cid, held)),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no free guest CID after bounded retries",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn simultaneous_guests_with_the_same_seed_never_share_a_cid() {
        let mut taken = HashSet::new();
        let mut register = |cid: u32| {
            assert!((POOL_START..POOL_END).contains(&cid));
            if !taken.insert(cid) {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            Ok(())
        };
        let (a, ()) = claim(u32::MAX, &mut register).unwrap();
        let (b, ()) = claim(u32::MAX, &mut register).unwrap();
        assert_ne!(a, b);
        assert_eq!(b, a + 1);
    }

    #[test]
    fn an_unclaimed_address_is_never_returned() {
        for (kind, attempts) in [
            (io::ErrorKind::AddrInUse, ATTEMPTS),
            (io::ErrorKind::PermissionDenied, 1),
            (io::ErrorKind::InvalidInput, 1),
        ] {
            let mut calls = 0;
            let result = claim::<()>(0, |_| {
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
            let _ = claim::<()>(seed, |cid| {
                seen.push(cid);
                Err(io::ErrorKind::AddrInUse.into())
            });
            assert_eq!(seen.len() as u32, ATTEMPTS);
            assert!(seen.iter().all(|c| (POOL_START..POOL_END).contains(c)));
        }
    }

    #[test]
    fn the_grant_travels_with_the_address() {
        let (cid, held) = claim(7, |cid| Ok(format!("lock-{cid}"))).unwrap();
        assert_eq!(held, format!("lock-{cid}"));
    }
}
