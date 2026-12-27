use std::cell::RefCell;

use crate::bootloader::LinuxBootLoader;
use crate::directory_sharing::VirtioFileSystemDevice;
use crate::entropy::VirtioEntropyDevice;
use crate::error::{Result, VzError};
use crate::memory_balloon::VirtioMemoryBalloonDevice;
use crate::network::VirtioNetworkDevice;
use crate::serial::VirtioConsoleSerialPort;
use crate::socket::VirtioSocketDevice;
use crate::storage::StorageDevice;

#[derive(Debug, Clone)]
pub(crate) struct DiskConfig {
    pub path: String,
    pub read_only: bool,
    pub ephemeral: bool,
}

pub(crate) struct ConfigData {
    pub cpu_count: usize,
    pub memory_size: u64,
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub command_line: String,
    pub serial_read_fd: Option<i32>,
    pub serial_write_fd: Option<i32>,
    pub disks: Vec<DiskConfig>,
    pub network_fd: Option<i32>,
    pub network_tap: Option<String>,
    pub network_mac: Option<[u8; 6]>,
    pub has_socket: bool,
    pub mounts: Vec<(String, String, bool)>,
    pub nested_virt: bool,
    pub balloon: Option<VirtioMemoryBalloonDevice>,
    pub pin_cpus: bool,
    pub has_entropy: bool,
}

pub struct VirtualMachineConfiguration {
    pub(crate) inner: RefCell<ConfigData>,
}

impl VirtualMachineConfiguration {
    pub fn new(boot_loader: &LinuxBootLoader, cpus: usize, memory: u64) -> Self {
        VirtualMachineConfiguration {
            inner: RefCell::new(ConfigData {
                cpu_count: cpus,
                memory_size: memory,
                kernel_path: boot_loader.kernel_path.clone(),
                initrd_path: boot_loader.initrd_path.borrow().clone(),
                command_line: boot_loader
                    .command_line
                    .borrow()
                    .clone()
                    .unwrap_or_default(),
                serial_read_fd: None,
                serial_write_fd: None,
                disks: Vec::new(),
                network_fd: None,
                network_tap: None,
                network_mac: None,
                has_socket: false,
                mounts: Vec::new(),
                nested_virt: false,
                balloon: None,
                pin_cpus: false,
                has_entropy: false,
            }),
        }
    }

    /// Pin each vCPU thread to a distinct allowed host CPU.
    pub fn set_pin_cpus(&self, enabled: bool) {
        self.inner.borrow_mut().pin_cpus = enabled;
    }

    /// Expose nested hardware virtualization to the guest (x86_64).
    pub fn set_nested_virt(&self, enabled: bool) {
        self.inner.borrow_mut().nested_virt = enabled;
    }

    pub fn set_cpu_count(&self, cpus: usize) {
        self.inner.borrow_mut().cpu_count = cpus;
    }

    pub fn set_memory_size(&self, memory: u64) {
        self.inner.borrow_mut().memory_size = memory;
    }

    pub fn set_boot_loader(&self, boot_loader: &LinuxBootLoader) {
        let mut inner = self.inner.borrow_mut();
        inner.kernel_path = boot_loader.kernel_path.clone();
        inner.initrd_path = boot_loader.initrd_path.borrow().clone();
        if let Some(ref cmdline) = *boot_loader.command_line.borrow() {
            inner.command_line = cmdline.clone();
        }
    }

    pub fn set_serial_ports(&self, ports: &[VirtioConsoleSerialPort]) {
        if let Some(port) = ports.first() {
            let mut inner = self.inner.borrow_mut();
            inner.serial_read_fd = port.read_fd;
            inner.serial_write_fd = port.write_fd;
        }
    }

    pub fn set_storage_devices(&self, devices: &[&dyn StorageDevice]) {
        let mut inner = self.inner.borrow_mut();
        inner.disks.clear();
        for device in devices {
            if let Some(path) = device.get_disk_path() {
                inner.disks.push(DiskConfig {
                    path: path.to_string(),
                    read_only: device.get_read_only(),
                    ephemeral: device.get_ephemeral(),
                });
            }
        }
    }

    pub fn set_network_devices(&self, devices: &[VirtioNetworkDevice]) {
        if let Some(device) = devices.first() {
            let mut inner = self.inner.borrow_mut();
            inner.network_fd = device.fd;
            inner.network_tap = device.tap.clone();
            let mac = device.mac_bytes();
            if mac != [0; 6] {
                inner.network_mac = Some(mac);
            }
        }
    }

    pub fn set_socket_devices(&self, devices: &[VirtioSocketDevice]) {
        if !devices.is_empty() {
            self.inner.borrow_mut().has_socket = true;
        }
    }

    pub fn set_directory_sharing_devices(&self, devices: &[VirtioFileSystemDevice]) {
        let mut inner = self.inner.borrow_mut();
        for dev in devices {
            inner
                .mounts
                .push((dev.tag.clone(), dev.host_path.clone(), dev.read_only));
        }
    }

    pub fn set_entropy_devices(&self, devices: &[VirtioEntropyDevice]) {
        self.inner.borrow_mut().has_entropy = !devices.is_empty();
    }

    pub fn set_memory_balloon_devices(&self, devices: &[VirtioMemoryBalloonDevice]) {
        self.inner.borrow_mut().balloon = devices.first().cloned();
    }

    pub fn validate(&self) -> Result<()> {
        let inner = self.inner.borrow();
        if inner.kernel_path.is_empty() {
            return Err(VzError::new("kernel path is required"));
        }
        if inner.memory_size == 0 {
            return Err(VzError::new("memory size must be > 0"));
        }
        if inner.cpu_count == 0 {
            return Err(VzError::new("CPU count must be > 0"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{MACAddress, TapNetworkAttachment};
    use crate::storage::{DiskImageAttachment, VirtioBlockDevice};

    #[test]
    fn records_config_options_and_validates() {
        let bl = LinuxBootLoader::new_with_kernel("C:\\hanzo\\vmlinux");
        let cfg = VirtualMachineConfiguration::new(&bl, 4, 2 * 1024 * 1024 * 1024);
        cfg.set_pin_cpus(true);
        cfg.set_nested_virt(true);
        cfg.set_entropy_devices(&[VirtioEntropyDevice::new()]);

        let d0 = DiskImageAttachment::new("C:\\hanzo\\rootfs.ext4", true).unwrap();
        let d1 = DiskImageAttachment::new("C:\\hanzo\\data.raw", false)
            .unwrap()
            .with_sparse(true);
        let b0 = VirtioBlockDevice::new(&d0);
        let b1 = VirtioBlockDevice::new(&d1);
        cfg.set_storage_devices(&[&b0, &b1]);

        let tap = TapNetworkAttachment::new("hanzo-tap0");
        let net = VirtioNetworkDevice::new_with_tap(&tap);
        net.set_mac_address(&MACAddress::from_bytes([
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        ]));
        cfg.set_network_devices(&[net]);

        cfg.validate().unwrap();
        let inner = cfg.inner.borrow();
        assert!(inner.pin_cpus);
        assert!(inner.nested_virt);
        assert!(inner.has_entropy);
        assert_eq!(inner.disks.len(), 2);
        assert!(inner.disks[0].read_only);
        assert!(!inner.disks[1].read_only);
        assert_eq!(inner.network_tap.as_deref(), Some("hanzo-tap0"));
        assert_eq!(
            inner.network_mac,
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
    }

    #[test]
    fn rejects_invalid_config() {
        let bl = LinuxBootLoader::new_with_kernel("");
        let cfg = VirtualMachineConfiguration::new(&bl, 1, 1024);
        assert!(cfg.validate().is_err());

        let bl2 = LinuxBootLoader::new_with_kernel("vmlinux");
        assert!(VirtualMachineConfiguration::new(&bl2, 0, 1024)
            .validate()
            .is_err());
        assert!(VirtualMachineConfiguration::new(&bl2, 1, 0)
            .validate()
            .is_err());
    }
}
