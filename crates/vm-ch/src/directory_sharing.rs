/// Stores host directory path, read-only flag, and optional per-mount
/// `virtiofsd --cache` policy for virtiofs sharing.
/// On Linux/KVM, virtiofs requires an external `virtiofsd` process;
/// this type only holds config and is consumed by VirtualMachine.
pub struct SharedDirectory {
    pub(crate) path: String,
    pub(crate) read_only: bool,
    pub(crate) cache_mode: Option<String>,
}

impl SharedDirectory {
    pub fn new(path: &str, read_only: bool) -> Self {
        SharedDirectory {
            path: path.to_string(),
            read_only,
            cache_mode: None,
        }
    }

    /// Override `virtiofsd --cache` for this mount (`"auto"`, `"never"`, `"always"`).
    pub fn with_cache_mode(mut self, mode: &str) -> Self {
        self.cache_mode = Some(mode.to_string());
        self
    }
}

pub struct VirtioFileSystemDevice {
    pub(crate) tag: String,
    pub(crate) host_path: String,
    pub(crate) read_only: bool,
    pub(crate) cache_mode: Option<String>,
}

impl VirtioFileSystemDevice {
    pub fn new(tag: &str, directory: &SharedDirectory) -> Self {
        VirtioFileSystemDevice {
            tag: tag.to_string(),
            host_path: directory.path.clone(),
            read_only: directory.read_only,
            cache_mode: directory.cache_mode.clone(),
        }
    }
}
