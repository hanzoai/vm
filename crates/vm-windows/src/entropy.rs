pub struct VirtioEntropyDevice;

impl VirtioEntropyDevice {
    pub fn new() -> Self {
        VirtioEntropyDevice
    }
}

impl Default for VirtioEntropyDevice {
    fn default() -> Self {
        Self::new()
    }
}
