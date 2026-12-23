/// Virtio memory balloon configuration (API-compatible with `vm-ch` and `vm-darwin`).
/// The custom aarch64 in-process KVM VMM does not yet emulate a virtio-balloon MMIO
/// device, so this stores configuration cleanly without failing boot.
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
