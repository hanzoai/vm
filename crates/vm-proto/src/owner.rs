//! Who owns a shared file in the guest. Workloads in a guest run as 1000:1000, so
//! the files of whoever runs the VM appear under those ids, whatever host account
//! that is. The native KVM backend applies this translation in its in-process
//! virtio-fs device.

use std::fmt;

/// The user and group workloads in a guest run as.
pub const GUEST: u32 = 1000;

/// Guest ids `guest..guest + count` are host ids `host..host + count`. Every
/// other id is itself on both sides. The default range is empty.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub guest: u32,
    pub host: u32,
    pub count: u32,
}

impl Range {
    /// The host id of guest id `id`.
    pub fn to_host(self, id: u32) -> u32 {
        shift(id, self.guest, self.host, self.count)
    }

    /// The guest id of host id `id`.
    pub fn to_guest(self, id: u32) -> u32 {
        shift(id, self.host, self.guest, self.count)
    }

    /// Whether `id` falls within the mapped guest range `guest..guest + count`.
    pub fn contains_guest(self, id: u32) -> bool {
        id.checked_sub(self.guest).is_some_and(|off| off < self.count)
    }
}

fn shift(id: u32, from: u32, to: u32, count: u32) -> u32 {
    match id.checked_sub(from) {
        Some(off) if off < count => to.wrapping_add(off),
        _ => id,
    }
}

/// Formats as `map:<guest>:<host>:<count>`.
impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "map:{}:{}:{}", self.guest, self.host, self.count)
    }
}

/// The translation of user and group ids for shared files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    pub uid: Range,
    pub gid: Range,
}

impl Owner {
    /// The translation for shared files of host user `uid`:`gid`, or none when the
    /// ids already agree or root serves every owner as it is.
    pub fn of(uid: u32, gid: u32) -> Option<Owner> {
        if uid == 0 || (uid == GUEST && gid == GUEST) {
            return None;
        }
        let one = |host| Range {
            guest: GUEST,
            host,
            count: 1,
        };
        Some(Owner {
            uid: one(uid),
            gid: one(gid),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_running_the_vm_is_the_guest_owner() {
        assert_eq!(Owner::of(0, 0), None);
        assert_eq!(Owner::of(1000, 1000), None);
        let owner = Owner::of(996, 980).unwrap();
        assert_eq!(owner.uid.to_string(), "map:1000:996:1");
        assert_eq!(owner.gid.to_string(), "map:1000:980:1");
        assert_eq!(
            (owner.uid.to_guest(996), owner.uid.to_host(1000)),
            (1000, 996)
        );
        assert_eq!(
            (owner.gid.to_guest(980), owner.gid.to_host(1000)),
            (1000, 980)
        );
        // Ids outside the range are themselves.
        assert_eq!((owner.uid.to_guest(0), owner.uid.to_host(0)), (0, 0));
        assert_eq!(
            (owner.uid.to_guest(997), owner.uid.to_host(1001)),
            (997, 1001)
        );
        // The group alone may differ.
        assert_eq!(
            Owner::of(1000, 985).unwrap().uid.to_string(),
            "map:1000:1000:1"
        );
    }

    #[test]
    fn a_range_covers_count_ids() {
        let r = Range {
            guest: 100_000,
            host: 2000,
            count: 3,
        };
        assert_eq!(r.to_host(100_002), 2002);
        assert_eq!(r.to_host(100_003), 100_003);
        assert_eq!(r.to_guest(2000), 100_000);
        assert_eq!(r.to_guest(1999), 1999);
        assert_eq!(Range::default().to_host(7), 7);
        // No overflow at the top of the id space.
        let top = Range {
            guest: u32::MAX,
            host: 5,
            count: 1,
        };
        assert_eq!((top.to_host(u32::MAX), top.to_guest(5)), (5, u32::MAX));
    }
}
