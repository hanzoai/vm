pub use vm_proto::{VirtioFsCacheMode, VirtioFsShareSpec};

/// Stores host directory path, read-only flag, and cache mode for virtiofs sharing.
/// On Linux KVM (`vm-linux`), virtio-fs is served in-process by `kvm::virtio_fs`;
/// this type holds config and is consumed by VirtualMachine.
pub struct SharedDirectory {
    pub(crate) path: String,
    pub(crate) read_only: bool,
    pub(crate) cache_mode: VirtioFsCacheMode,
}

impl SharedDirectory {
    pub fn new(path: &str, read_only: bool) -> Self {
        SharedDirectory {
            path: path.to_string(),
            read_only,
            cache_mode: VirtioFsCacheMode::default(),
        }
    }

    /// Configure per-mount cache mode (`"direct"`/`"never"`/`"nocache"` -> `Direct`,
    /// `"writeback"`/`"always"` -> `Writeback`). Defaults to `Direct` so host-shared
    /// and stateful database mounts never double-cache host page-cache pages in guest RAM.
    pub fn with_cache_mode(mut self, mode: &str) -> Self {
        self.cache_mode = VirtioFsCacheMode::parse(mode).unwrap_or(VirtioFsCacheMode::Direct);
        self
    }

    /// Set an explicit [`VirtioFsCacheMode`] without string parsing.
    pub fn with_virtio_cache_mode(mut self, mode: VirtioFsCacheMode) -> Self {
        self.cache_mode = mode;
        self
    }
}

pub struct VirtioFileSystemDevice {
    pub(crate) tag: String,
    pub(crate) host_path: String,
    pub(crate) read_only: bool,
    pub(crate) cache_mode: VirtioFsCacheMode,
}

impl VirtioFileSystemDevice {
    pub fn new(tag: &str, directory: &SharedDirectory) -> Self {
        VirtioFileSystemDevice {
            tag: tag.to_string(),
            host_path: directory.path.clone(),
            read_only: directory.read_only,
            cache_mode: directory.cache_mode,
        }
    }
}
