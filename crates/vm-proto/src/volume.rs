//! A share served by a hanzoai/vfs Volume instead of a host directory.
//!
//! The host side of such a mount is `vfs+unix:<socket>`: the Unix socket a
//! `vfs serve` process listens on. That process holds the Volume's key and its
//! store's credentials; the VM holds neither. Only the native KVM backend serves
//! these shares (its in-process virtio-fs device hands the guest's FUSE requests
//! to the socket); the others refuse them.

/// What a host path starts with when a Volume serves the share.
pub const SCHEME: &str = "vfs+unix:";

/// The socket of a Volume share, or none for a host directory.
pub fn socket(host_path: &str) -> Option<&str> {
    host_path.strip_prefix(SCHEME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_share_names_its_socket() {
        assert_eq!(socket("vfs+unix:/run/v.sock"), Some("/run/v.sock"));
        assert_eq!(socket("/srv/data"), None);
        assert_eq!(socket("vfs:/run/v.sock"), None);
    }
}
