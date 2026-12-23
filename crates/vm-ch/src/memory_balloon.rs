/// The balloon is always present for free page reporting (`boot_config`); it is
/// not resizable from the host, so this type configures nothing.
/// Kept for API compatibility with vm-darwin.
pub struct VirtioMemoryBalloonDevice;

impl VirtioMemoryBalloonDevice {
    pub fn new() -> Self {
        VirtioMemoryBalloonDevice
    }
}

impl Default for VirtioMemoryBalloonDevice {
    fn default() -> Self {
        Self::new()
    }
}
