/// Stores host directory path and read-only flag for virtiofs sharing.
/// On Linux arm64 KVM (`vm-linux`), virtio-fs is served in-process by
/// `kvm::virtio_fs`; this type holds config and is consumed by VirtualMachine.
pub struct SharedDirectory {
    pub(crate) path: String,
    pub(crate) read_only: bool,
    pub(crate) direct_io: bool,
}

impl SharedDirectory {
    pub fn new(path: &str, read_only: bool) -> Self {
        SharedDirectory {
            path: path.to_string(),
            read_only,
            direct_io: false,
        }
    }

    /// Configure per-mount cache mode (`"auto"`, `"never"`, `"always"`).
    /// `"never"` enables `FOPEN_DIRECT_IO` and zero entry/attr cache TTLs.
    pub fn with_cache_mode(mut self, mode: &str) -> Self {
        self.direct_io = mode.eq_ignore_ascii_case("never");
        self
    }
}

pub struct VirtioFileSystemDevice {
    pub(crate) tag: String,
    pub(crate) host_path: String,
    pub(crate) read_only: bool,
    pub(crate) direct_io: bool,
}

impl VirtioFileSystemDevice {
    pub fn new(tag: &str, directory: &SharedDirectory) -> Self {
        VirtioFileSystemDevice {
            tag: tag.to_string(),
            host_path: directory.path.clone(),
            read_only: directory.read_only,
            direct_io: directory.direct_io,
        }
    }
}
