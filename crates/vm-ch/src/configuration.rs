use std::cell::RefCell;
use std::os::fd::RawFd;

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
    pub direct: bool,
    pub sparse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BalloonConfig {
    pub size: u64,
    pub deflate_on_oom: bool,
    pub free_page_reporting: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountConfig {
    pub tag: String,
    pub host_path: String,
    pub read_only: bool,
    pub cache_mode: Option<String>,
}

#[derive(Clone)]
pub(crate) struct ConfigData {
    pub cpu_count: usize,
    pub nested_virt: bool,
    pub memory_size: u64,
    pub balloon: Option<BalloonConfig>,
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
    pub mounts: Vec<MountConfig>,
}

pub struct VirtualMachineConfiguration {
    pub(crate) inner: RefCell<ConfigData>,
}

impl VirtualMachineConfiguration {
    pub fn new(boot_loader: &LinuxBootLoader, cpus: usize, memory: u64) -> Self {
        VirtualMachineConfiguration {
            inner: RefCell::new(ConfigData {
                cpu_count: cpus,
                nested_virt: false,
                memory_size: memory,
                balloon: None,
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
            }),
        }
    }

    pub fn set_cpu_count(&self, cpus: usize) {
        self.inner.borrow_mut().cpu_count = cpus;
    }

    pub fn set_nested_virt(&self, enabled: bool) {
        self.inner.borrow_mut().nested_virt = enabled;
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
                    direct: device.get_direct(),
                    sparse: device.get_sparse(),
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
        inner.mounts.clear();
        for dev in devices {
            inner.mounts.push(MountConfig {
                tag: dev.tag.clone(),
                host_path: dev.host_path.clone(),
                read_only: dev.read_only,
                cache_mode: dev.cache_mode.clone(),
            });
        }
    }

    pub fn set_entropy_devices(&self, _devices: &[VirtioEntropyDevice]) {
        // Entropy device is a no-op on KVM — /dev/urandom is available.
    }

    pub fn set_memory_balloon_devices(&self, devices: &[VirtioMemoryBalloonDevice]) {
        let mut inner = self.inner.borrow_mut();
        inner.balloon = devices.first().map(|b| BalloonConfig {
            size: b.size,
            deflate_on_oom: b.deflate_on_oom,
            free_page_reporting: b.free_page_reporting,
        });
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
        if let Some(ref balloon) = inner.balloon {
            if balloon.size >= inner.memory_size {
                return Err(VzError::new(format!(
                    "balloon size ({} bytes) must be smaller than memory size ({} bytes)",
                    balloon.size, inner.memory_size
                )));
            }
        }
        if inner
            .mounts
            .iter()
            .any(|m| vm_proto::volume::socket(&m.host_path).is_some())
        {
            return Err(VzError::new(
                "vfs+unix: mounts require the native KVM backend",
            ));
        }
        Ok(())
    }
}
