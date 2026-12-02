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

pub trait StorageAttachment {
    fn disk_path(&self) -> Option<&str>;
    fn nbd_uri(&self) -> Option<&str>;
    fn is_read_only(&self) -> bool;
    fn sync_disk(&self) -> bool;
}

pub struct DiskImageAttachment {
    pub(crate) path: String,
    pub(crate) read_only: bool,
    pub(crate) sync_disk: bool,
}

impl DiskImageAttachment {
    pub fn new(path: &str, read_only: bool) -> Result<Self> {
        Ok(DiskImageAttachment {
            path: path.to_string(),
            read_only,
            sync_disk: true,
        })
    }

    pub fn new_with_options(
        path: &str,
        read_only: bool,
        _caching_mode: DiskImageCachingMode,
        sync_mode: DiskImageSynchronizationMode,
    ) -> Result<Self> {
        Ok(DiskImageAttachment {
            path: path.to_string(),
            read_only,
            sync_disk: sync_mode != DiskImageSynchronizationMode::None,
        })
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
    fn sync_disk(&self) -> bool {
        self.sync_disk
    }
}

pub struct NbdAttachment {
    pub(crate) uri: String,
    pub(crate) read_only: bool,
}

impl NbdAttachment {
    pub fn new(uri: &str, _timeout_secs: f64, _read_only: bool) -> Result<Self> {
        Err(VzError::new(format!(
            "NBD storage ({}) not yet supported on Windows. Set HANZO_VM_STORAGE=direct",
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
    fn sync_disk(&self) -> bool {
        false
    }
}

pub trait StorageDevice {
    fn get_disk_path(&self) -> Option<&str>;
    fn get_read_only(&self) -> bool;
    fn get_sync_disk(&self) -> bool;
}

pub struct VirtioBlockDevice {
    pub(crate) path: Option<String>,
    pub(crate) read_only: bool,
    pub(crate) sync_disk: bool,
}

impl VirtioBlockDevice {
    pub fn new(attachment: &dyn StorageAttachment) -> Self {
        VirtioBlockDevice {
            path: attachment.disk_path().map(|s| s.to_string()),
            read_only: attachment.is_read_only(),
            sync_disk: attachment.sync_disk(),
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
    fn get_sync_disk(&self) -> bool {
        self.sync_disk
    }
}
