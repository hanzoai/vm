//! Which disks hold a guest that checks the run token.
//!
//! A guest from before authentication answers every process on the host that
//! can open a vsock, for as long as it runs. The host refuses to use one, but
//! only after it has booted, so a disk is booted only when a stamp beside it
//! says its guest checks. The release image carries the stamp, and a disk made
//! from a stamped one (a persistent disk, a checkpoint) is stamped with it.

use std::path::Path;

use anyhow::{bail, Context, Result};
use vm_proto::auth::GUEST_AUTH;

/// The stamp that belongs to `disk`.
fn path(disk: &str) -> String {
    format!("{disk}.guest-auth")
}

/// True when the stamp beside `disk` names the guest generation this binary
/// authenticates.
pub(crate) fn granted(disk: &str) -> bool {
    std::fs::read_to_string(path(disk)).is_ok_and(|stamp| stamp.trim() == GUEST_AUTH)
}

/// Refuse to boot `disk` unless it is stamped. `what` names it for the error.
pub(crate) fn require(disk: &str, what: &str) -> Result<()> {
    let stamp_path = path(disk);
    if let Ok(raw) = std::fs::read_to_string(&stamp_path) {
        let found = raw.trim();
        if found == GUEST_AUTH {
            return Ok(());
        }
        if !found.is_empty() {
            bail!(
                "{what} is stamped `{found}`, but this hanzo-vm requires `{GUEST_AUTH}` \
                 (ZAP1 binary framing). A guest image from an older protocol generation \
                 cannot authenticate with this host. Rebuild or refresh the image with the \
                 current `vm-guest` binary (or run `hanzo-vm init --force`) and update {stamp_path}."
            );
        }
    }
    bail!(
        "{what} holds a guest that does not check the run token, so any user on this host could drive it. \
         Create it again from the current image (an image you built needs `{GUEST_AUTH}` in {stamp_path})"
    )
}

/// Stamp a disk made from a stamped one.
pub(crate) fn grant(disk: &str) -> Result<()> {
    std::fs::write(path(disk), format!("{GUEST_AUTH}\n"))
        .with_context(|| format!("failed to stamp {disk}"))
}

/// Drop the stamp of a disk that is going away.
pub(crate) fn revoke(disk: &str) {
    let stamp = path(disk);
    if Path::new(&stamp).exists() {
        let _ = std::fs::remove_file(stamp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("vm-stamp-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("disk.ext4").to_string_lossy().into_owned()
    }

    #[test]
    fn a_disk_with_no_stamp_is_refused() {
        let disk = scratch("none");
        std::fs::write(&disk, b"x").unwrap();
        let err = require(&disk, "checkpoint 'old'").unwrap_err().to_string();
        assert!(err.contains("checkpoint 'old'"), "{err}");
        assert!(err.contains("does not check the run token"), "{err}");
    }

    #[test]
    fn a_stamped_disk_is_accepted_until_the_stamp_goes() {
        let disk = scratch("granted");
        grant(&disk).unwrap();
        require(&disk, "disk").unwrap();
        revoke(&disk);
        assert!(!granted(&disk));
        revoke(&disk);
    }

    #[test]
    fn a_stamp_for_another_generation_is_refused() {
        let disk = scratch("other");
        std::fs::write(path(&disk), "hanzo-vm-guest-auth/0\n").unwrap();
        assert!(!granted(&disk));
        let err = require(&disk, "persistent disk 'builder'")
            .unwrap_err()
            .to_string();
        assert!(err.contains("hanzo-vm-guest-auth/0"), "{err}");
        assert!(err.contains(GUEST_AUTH), "{err}");
        assert!(err.contains("ZAP1"), "{err}");

        std::fs::write(path(&disk), "hanzo-vm-guest-auth/2\n").unwrap();
        assert!(!granted(&disk));
        let err = require(&disk, "the root filesystem rootfs.ext4")
            .unwrap_err()
            .to_string();
        assert!(err.contains("hanzo-vm-guest-auth/2"), "{err}");
        assert!(err.contains(GUEST_AUTH), "{err}");

        std::fs::write(path(&disk), "").unwrap();
        assert!(!granted(&disk));
        let err = require(&disk, "empty stamp disk").unwrap_err().to_string();
        assert!(err.contains("does not check the run token"), "{err}");
    }

    #[test]
    fn the_image_script_stamps_the_generation_the_guest_carries() {
        let script = include_str!("../../../scripts/prepare-rootfs.sh");
        assert!(script.contains(GUEST_AUTH));
    }
}
