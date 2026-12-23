use objc2::rc::Retained;
use objc2::AnyThread;
use objc2_virtualization::{
    VZMemoryBalloonDeviceConfiguration, VZVirtioTraditionalMemoryBalloonDeviceConfiguration,
};

pub struct VirtioMemoryBalloonDevice {
    inner: Retained<VZVirtioTraditionalMemoryBalloonDeviceConfiguration>,
}

impl VirtioMemoryBalloonDevice {
    pub fn new() -> Self {
        VirtioMemoryBalloonDevice {
            inner: unsafe {
                VZVirtioTraditionalMemoryBalloonDeviceConfiguration::init(
                    VZVirtioTraditionalMemoryBalloonDeviceConfiguration::alloc(),
                )
            },
        }
    }

    /// API-compatible constructor with Linux backends; Apple Virtualization.framework
    /// configures `VZVirtioTraditionalMemoryBalloonDeviceConfiguration` with dynamic
    /// runtime target sizing rather than static boot-time options.
    pub fn with_options(_size: u64, _deflate_on_oom: bool, _free_page_reporting: bool) -> Self {
        Self::new()
    }

    pub(crate) fn as_memory_balloon_config(&self) -> Retained<VZMemoryBalloonDeviceConfiguration> {
        unsafe { Retained::cast_unchecked(self.inner.clone()) }
    }
}

impl Default for VirtioMemoryBalloonDevice {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::VirtualMachineConfiguration;

    #[test]
    fn configures_traditional_memory_balloon_device() {
        let cfg = VirtualMachineConfiguration::default();
        let balloon = VirtioMemoryBalloonDevice::with_options(0, true, true);
        cfg.set_memory_balloon_devices(&[balloon]);
        let devices = unsafe { cfg.inner.memoryBalloonDevices() };
        assert_eq!(devices.len(), 1);
    }
}
