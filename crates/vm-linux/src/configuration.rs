use std::cell::RefCell;
use std::os::fd::RawFd;

use crate::bootloader::LinuxBootLoader;
use crate::directory_sharing::{VirtioFileSystemDevice, VirtioFsCacheMode};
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
    pub serial_read_fd: Option<RawFd>,
    pub serial_write_fd: Option<RawFd>,
    pub disks: Vec<DiskConfig>,
    pub network_fd: Option<RawFd>,
    pub network_tap: Option<String>,
    pub network_mac: Option<[u8; 6]>,
    pub has_socket: bool,
    pub mounts: Vec<(String, String, bool, VirtioFsCacheMode)>, // (tag, host_path, read_only, cache_mode)
    pub nested_virt: bool,
    pub balloon: Option<VirtioMemoryBalloonDevice>,
    pub pin_cpus: bool,
    pub lock_memory: bool,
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
                lock_memory: false,
            }),
        }
    }

    /// Pin each vCPU thread to a distinct allowed host CPU.
    pub fn set_pin_cpus(&self, enabled: bool) {
        self.inner.borrow_mut().pin_cpus = enabled;
    }

    /// Keep guest memory in RAM: the host never swaps it.
    pub fn set_lock_memory(&self, enabled: bool) {
        self.inner.borrow_mut().lock_memory = enabled;
    }

    /// Expose hardware virtualization to the guest (x86_64).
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
            inner.mounts.push((
                dev.tag.clone(),
                dev.host_path.clone(),
                dev.read_only,
                dev.cache_mode,
            ));
        }
    }

    pub fn set_entropy_devices(&self, _devices: &[VirtioEntropyDevice]) {
        // Entropy device is a no-op on KVM — /dev/urandom is available.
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
    fn records_directory_sharing_cache_modes() {
        use crate::directory_sharing::{SharedDirectory, VirtioFileSystemDevice};

        let bl = LinuxBootLoader::new_with_kernel("/boot/Image");
        let cfg = VirtualMachineConfiguration::new(&bl, 2, 1024 * 1024 * 1024);

        let d_default = SharedDirectory::new("/tmp/a", true);
        let d_direct = SharedDirectory::new("/tmp/b", false).with_cache_mode("direct");
        let d_never = SharedDirectory::new("/tmp/c", false).with_cache_mode("never");
        let d_writeback = SharedDirectory::new("/tmp/d", false).with_cache_mode("writeback");
        let d_always = SharedDirectory::new("/tmp/e", true).with_cache_mode("always");

        cfg.set_directory_sharing_devices(&[
            VirtioFileSystemDevice::new("mount0", &d_default),
            VirtioFileSystemDevice::new("mount1", &d_direct),
            VirtioFileSystemDevice::new("mount2", &d_never),
            VirtioFileSystemDevice::new("mount3", &d_writeback),
            VirtioFileSystemDevice::new("mount4", &d_always),
        ]);

        let inner = cfg.inner.borrow();
        assert_eq!(
            inner.mounts,
            vec![
                ("mount0".into(), "/tmp/a".into(), true, VirtioFsCacheMode::Direct),
                ("mount1".into(), "/tmp/b".into(), false, VirtioFsCacheMode::Direct),
                ("mount2".into(), "/tmp/c".into(), false, VirtioFsCacheMode::Direct),
                ("mount3".into(), "/tmp/d".into(), false, VirtioFsCacheMode::Writeback),
                ("mount4".into(), "/tmp/e".into(), true, VirtioFsCacheMode::Writeback),
            ]
        );
    }

    #[test]
    fn records_multiple_storage_devices_and_tap_network() {
        let bl = LinuxBootLoader::new_with_kernel("/boot/Image");
        let cfg = VirtualMachineConfiguration::new(&bl, 4, 4096 * 1024 * 1024);

        let d0 = DiskImageAttachment::new("/var/lib/hanzo/rootfs.ext4", true).unwrap();
        let d1 = DiskImageAttachment::new("/var/lib/hanzo/k3s-data.raw", false).unwrap();
        let b0 = VirtioBlockDevice::new(&d0);
        let b1 = VirtioBlockDevice::new(&d1);
        cfg.set_storage_devices(&[&b0, &b1]);

        let tap = TapNetworkAttachment::new("tap-k3s0");
        let net = VirtioNetworkDevice::new_with_tap(&tap);
        net.set_mac_address(&MACAddress::from_bytes([
            0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        ]));
        cfg.set_network_devices(&[net]);

        let inner = cfg.inner.borrow();
        assert_eq!(inner.disks.len(), 2);
        assert_eq!(inner.disks[0].path, "/var/lib/hanzo/rootfs.ext4");
        assert!(inner.disks[0].read_only);
        assert_eq!(inner.disks[1].path, "/var/lib/hanzo/k3s-data.raw");
        assert!(!inner.disks[1].read_only);
        assert_eq!(inner.network_tap.as_deref(), Some("tap-k3s0"));
        assert_eq!(inner.network_fd, None);
        assert_eq!(
            inner.network_mac,
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
    }
}
