mod kvm;

mod bootloader;
mod configuration;
mod directory_sharing;
mod entropy;
mod error;
mod memory_balloon;
pub mod network;
mod serial;
mod socket;
mod storage;
pub mod terminal;
mod vm;

pub use bootloader::LinuxBootLoader;
pub use configuration::VirtualMachineConfiguration;
pub use directory_sharing::{
    SharedDirectory, VirtioFileSystemDevice, VirtioFsCacheMode, VirtioFsShareSpec,
};
pub use entropy::VirtioEntropyDevice;
pub use error::{Result, VzError};
pub use memory_balloon::VirtioMemoryBalloonDevice;
pub use network::{
    FileHandleNetworkAttachment, MACAddress, TapNetworkAttachment, VirtioNetworkDevice,
};
pub use serial::{FileHandleSerialAttachment, VirtioConsoleSerialPort};
pub use socket::VirtioSocketDevice;
pub use storage::{
    DiskImageAttachment, DiskImageCachingMode, DiskImageSynchronizationMode, NbdAttachment,
    StorageAttachment, StorageDevice, VirtioBlockDevice,
};
pub use vm::{VirtualMachine, VmState, VsockListener};

/// Kernel console device name for this backend: PL011 on aarch64, 8250 on x86_64.
pub use kvm::CONSOLE_DEVICE;
