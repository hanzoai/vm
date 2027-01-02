#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod clone;
pub mod gpu;
mod private;
mod sandbox;

#[cfg(target_os = "linux")]
pub use clone::{clone_file, reflink_file};

pub use gpu::{
    detect_host_gpu_capability, detect_linux_capability, detect_macos_capability,
    detect_windows_capability, has_dri_render_nodes, resolve_gpu_plan, scan_vfio_devices,
    validate_loopback_endpoint, GpuBridgeHandle, GpuMode, GpuPlan, HostGpuCapability,
    LinuxGpuProbe, LoopbackBridge, WindowsGpuProbe, DEFAULT_GPU_BRIDGE_HOST_PORT,
    DEFAULT_GPU_HOST_ENDPOINT, GUEST_ENV_GPU_BACKEND, GUEST_ENV_GPU_BRIDGE,
    GUEST_ENV_GPU_BRIDGE_HTTP, GUEST_ENV_HYPERVISOR, VSOCK_PORT_GPU_BRIDGE,
};
pub use private::private_dir;
pub use sandbox::{
    command_line, detect_rootfs_fstype, BalloonConfig, DiskCacheMode, DiskConfig, GuestOs,
    MountCacheMode, MountConfig, PortForwardHandle, RootfsFormat, Sandbox, ShareConfig, TapConfig,
    VirtioFsCacheMode, VmConfigBuilder,
};
pub use vm_proto::{
    frame, ExecRequest, ForwardRequest, ForwardResponse, MountRequest, MountResponse, PortMapping,
    ReadFileRequest, WriteFileRequest, WriteFileResponse, VSOCK_PORT, VSOCK_PORT_FORWARD,
};

// The platform backend: Virtualization.framework on macOS, native KVM on
// Linux (arm64 and x86_64), and native WHPX on Windows (x86_64).
#[cfg(target_os = "macos")]
pub(crate) use vm_darwin as backend;
#[cfg(target_os = "linux")]
pub(crate) use vm_linux as backend;
#[cfg(target_os = "windows")]
pub(crate) use vm_windows as backend;

// Re-exports from the backend for advanced/escape-hatch use
pub use backend::{VirtualMachine, VmState, VzError};

/// Reject checkpoint names that could escape the checkpoints directory.
pub fn validate_checkpoint_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("checkpoint name cannot be empty".into());
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(format!("invalid checkpoint name: '{}'", name));
    }
    Ok(())
}

/// `HANZO_VM_HOME`, else `~/.hanzo/vm`.
pub fn default_data_dir() -> String {
    if let Ok(dir) = std::env::var("HANZO_VM_HOME") {
        return dir;
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    format!("{}/.hanzo/vm", home)
}
