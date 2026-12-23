use crate::error::{Result, VzError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskImageCachingMode {
    Automatic,
    Cached,
    Uncached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskImageSynchronizationMode {
    Full,
    Fsync,
    None,
}

/// Probe whether the host filesystem or block device backing `path` accepts
/// `O_DIRECT` (e.g. ext4/xfs/btrfs/NVMe return `true`; tmpfs/ramfs return `false`).
#[cfg(target_os = "linux")]
fn supports_direct_io(path: &str) -> bool {
    let Ok(c_path) = std::ffi::CString::new(path) else {
        return false;
    };
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECT | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        true
    } else {
        false
    }
}

#[cfg(not(target_os = "linux"))]
fn supports_direct_io(_path: &str) -> bool {
    false
}

// ---------------------------------------------------------------------------
// Attachment types – store config consumed later by the VM builder
// ---------------------------------------------------------------------------

pub trait StorageAttachment {
    fn disk_path(&self) -> Option<&str>;
    fn nbd_uri(&self) -> Option<&str>;
    fn is_read_only(&self) -> bool;
    fn is_ephemeral(&self) -> bool {
        false
    }
    fn is_direct(&self) -> bool {
        false
    }
    fn is_sparse(&self) -> bool {
        true
    }
}

pub struct DiskImageAttachment {
    pub(crate) path: String,
    pub(crate) read_only: bool,
    pub(crate) ephemeral: bool,
    pub(crate) direct: bool,
    pub(crate) sparse: bool,
}

impl DiskImageAttachment {
    pub fn new(path: &str, read_only: bool) -> Result<Self> {
        Ok(DiskImageAttachment {
            path: path.to_string(),
            read_only,
            ephemeral: false,
            direct: false,
            sparse: !read_only,
        })
    }

    pub fn new_with_options(
        path: &str,
        read_only: bool,
        caching_mode: DiskImageCachingMode,
        sync_mode: DiskImageSynchronizationMode,
    ) -> Result<Self> {
        let direct = match caching_mode {
            DiskImageCachingMode::Uncached => true,
            DiskImageCachingMode::Cached => false,
            DiskImageCachingMode::Automatic => {
                !read_only && !path.ends_with(".qcow2") && supports_direct_io(path)
            }
        };
        Ok(DiskImageAttachment {
            path: path.to_string(),
            read_only,
            ephemeral: !read_only && matches!(sync_mode, DiskImageSynchronizationMode::None),
            direct,
            sparse: !read_only,
        })
    }

    /// Control Cloud Hypervisor `sparse` (`VIRTIO_BLK_F_DISCARD` / hole-punching)
    /// for writable raw disks. Defaults to `true` for writable disks.
    pub fn with_sparse(mut self, sparse: bool) -> Self {
        self.sparse = sparse;
        self
    }
}

impl StorageAttachment for DiskImageAttachment {
    fn disk_path(&self) -> Option<&str> {
        Some(&self.path)
    }
    fn nbd_uri(&self) -> Option<&str> {
        None
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
    fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
    fn is_direct(&self) -> bool {
        self.direct
    }
    fn is_sparse(&self) -> bool {
        self.sparse
    }
}

pub struct NbdAttachment {
    pub(crate) uri: String,
    pub(crate) read_only: bool,
}

impl NbdAttachment {
    pub fn new(uri: &str, _timeout_secs: f64, _read_only: bool) -> Result<Self> {
        // TODO: implement userspace NBD client for Linux.
        // For now fall back to HANZO_VM_STORAGE=direct.
        Err(VzError::new(format!(
            "NBD storage ({}) not yet supported on Linux. Set HANZO_VM_STORAGE=direct",
            uri
        )))
    }
}

impl StorageAttachment for NbdAttachment {
    fn disk_path(&self) -> Option<&str> {
        None
    }
    fn nbd_uri(&self) -> Option<&str> {
        Some(&self.uri)
    }
    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

// ---------------------------------------------------------------------------
// Block device config
// ---------------------------------------------------------------------------

pub trait StorageDevice {
    fn get_disk_path(&self) -> Option<&str>;
    fn get_read_only(&self) -> bool;
    fn get_ephemeral(&self) -> bool {
        false
    }
    fn get_direct(&self) -> bool {
        false
    }
    fn get_sparse(&self) -> bool {
        true
    }
}

pub struct VirtioBlockDevice {
    pub(crate) path: Option<String>,
    pub(crate) read_only: bool,
    pub(crate) ephemeral: bool,
    pub(crate) direct: bool,
    pub(crate) sparse: bool,
}

impl VirtioBlockDevice {
    pub fn new(attachment: &dyn StorageAttachment) -> Self {
        VirtioBlockDevice {
            path: attachment.disk_path().map(|s| s.to_string()),
            read_only: attachment.is_read_only(),
            ephemeral: attachment.is_ephemeral(),
            direct: attachment.is_direct(),
            sparse: attachment.is_sparse(),
        }
    }
}

impl StorageDevice for VirtioBlockDevice {
    fn get_disk_path(&self) -> Option<&str> {
        self.path.as_deref()
    }
    fn get_read_only(&self) -> bool {
        self.read_only
    }
    fn get_ephemeral(&self) -> bool {
        self.ephemeral
    }
    fn get_direct(&self) -> bool {
        self.direct
    }
    fn get_sparse(&self) -> bool {
        self.sparse
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_attachment_maps_caching_and_sparse_modes() {
        let ro = DiskImageAttachment::new("/var/lib/hanzo/rootfs.ext4", true).unwrap();
        let ro_dev = VirtioBlockDevice::new(&ro);
        assert!(ro_dev.get_read_only());
        assert!(!ro_dev.get_direct());
        assert!(!ro_dev.get_sparse());

        let direct = DiskImageAttachment::new_with_options(
            "/var/lib/hanzo/sql.raw",
            false,
            DiskImageCachingMode::Uncached,
            DiskImageSynchronizationMode::Fsync,
        )
        .unwrap();
        let direct_dev = VirtioBlockDevice::new(&direct);
        assert!(!direct_dev.get_read_only());
        assert!(direct_dev.get_direct());
        assert!(direct_dev.get_sparse());
        assert!(!direct_dev.get_ephemeral());

        let cached_nodiscard = DiskImageAttachment::new_with_options(
            "/var/lib/hanzo/cache.raw",
            false,
            DiskImageCachingMode::Cached,
            DiskImageSynchronizationMode::Fsync,
        )
        .unwrap()
        .with_sparse(false);
        let cached_dev = VirtioBlockDevice::new(&cached_nodiscard);
        assert!(!cached_dev.get_direct());
        assert!(!cached_dev.get_sparse());
    }
}
