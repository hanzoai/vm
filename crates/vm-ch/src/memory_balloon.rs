/// Virtio memory balloon device configuration for Cloud Hypervisor.
///
/// Defaults to `size = 0`, `deflate_on_oom = true`, `free_page_reporting = true`
/// so the guest keeps 100% of its configured RAM at boot while continuously
/// reporting freed pages back to the host for reclamation via `madvise`
/// (`MADV_DONTNEED` for private RAM, `MADV_REMOVE` for shared `memfd` RAM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioMemoryBalloonDevice {
    pub(crate) size: u64,
    pub(crate) deflate_on_oom: bool,
    pub(crate) free_page_reporting: bool,
}

impl VirtioMemoryBalloonDevice {
    pub fn new() -> Self {
        VirtioMemoryBalloonDevice {
            size: 0,
            deflate_on_oom: true,
            free_page_reporting: true,
        }
    }

    pub fn with_options(size: u64, deflate_on_oom: bool, free_page_reporting: bool) -> Self {
        VirtioMemoryBalloonDevice {
            size,
            deflate_on_oom,
            free_page_reporting,
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn deflate_on_oom(&self) -> bool {
        self.deflate_on_oom
    }

    pub fn free_page_reporting(&self) -> bool {
        self.free_page_reporting
    }
}

impl Default for VirtioMemoryBalloonDevice {
    fn default() -> Self {
        Self::new()
    }
}
