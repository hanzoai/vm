//! Runtime capabilities, backend detection, and HIP-1146 feature reporting.

use serde::{Deserialize, Serialize};

/// Supported `hanzoai/vm` hypervisor backends selected per host platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmmBackend {
    /// Linux arm64 native KVM VMM (`crates/vm-linux`).
    VmLinux,
    /// Linux x86_64 Cloud Hypervisor + KVM (`crates/vm-ch`).
    VmCh,
    /// macOS Apple Virtualization.framework (`crates/vm-darwin`).
    VmDarwin,
}

impl VmmBackend {
    /// Select the native `hanzoai/vm` backend for the current compilation target.
    pub const fn host_default() -> Self {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            Self::VmLinux
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            Self::VmCh
        }
        #[cfg(target_os = "macos")]
        {
            Self::VmDarwin
        }
        #[cfg(not(any(
            all(target_os = "linux", target_arch = "aarch64"),
            all(target_os = "linux", target_arch = "x86_64"),
            target_os = "macos"
        )))]
        {
            Self::VmCh
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VmLinux => "vm-linux",
            Self::VmCh => "vm-ch",
            Self::VmDarwin => "vm-darwin",
        }
    }

    /// Whether this backend supports live memory+device snapshot restore.
    pub const fn supports_memory_snapshot_restore(self) -> bool {
        matches!(self, Self::VmCh)
    }

    /// Whether this backend supports in-place vCPU pause/resume.
    pub const fn supports_pause_resume(self) -> bool {
        matches!(self, Self::VmLinux | Self::VmCh)
    }

    /// Whether this backend supports virtio-fs host directory / PVC shares.
    pub const fn supports_virtio_fs(self) -> bool {
        true
    }
}

impl std::fmt::Display for VmmBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HIP-1146 feature matrix advertised by `hanzo-container`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hip1146Features {
    pub cri_sandbox: bool,
    pub multi_container_exec: bool,
    pub virtio_fs_pvcs: bool,
    pub cni_netns: bool,
    pub guest_seccomp: bool,
    pub measured_boot: bool,
    pub exclusive_guest_cid: bool,
    pub aes256_gcm_s3_suspend: bool,
    pub memory_snapshot_restore: bool,
    pub disk_checkpoint: bool,
    pub forbidden_mount_rejection: bool,
    pub annotation_stripping: bool,
}

/// Complete machine-readable capability report returned by `hanzo-container capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub runtime: String,
    pub version: String,
    pub runtime_type: String,
    pub containerd_discovery_symlink: String,
    pub os: String,
    pub arch: String,
    pub vmm_backend: VmmBackend,
    pub virtualization_supported: bool,
    pub exclusive_guest_cid: bool,
    pub guest_auth: bool,
    pub guest_image_generation: String,
    pub measurement_algorithm: String,
    pub protocol: String,
    pub transport: String,
    pub guest_transport: String,
    pub profiles: Vec<String>,
    pub hip_1146: Hip1146Features,
}

/// Query whether this build gives every guest a CID no other guest holds.
pub const fn host_exclusive_guest_cid() -> bool {
    #[cfg(target_os = "linux")]
    {
        vm::VirtualMachine::EXCLUSIVE_GUEST_CID
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Build the capability snapshot for the current host and build.
pub fn current_capabilities() -> RuntimeCapabilities {
    let backend = VmmBackend::host_default();
    let exclusive_cid = host_exclusive_guest_cid();
    let mut profiles = Vec::new();
    if backend.supports_pause_resume() {
        profiles.push("pause".to_string());
    }
    if backend.supports_memory_snapshot_restore() {
        profiles.push("snapshot".to_string());
    }
    profiles.push("s3".to_string());

    RuntimeCapabilities {
        runtime: "hanzo-container".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        runtime_type: "io.containerd.kvm.v2".to_string(),
        containerd_discovery_symlink: "containerd-shim-kvm-v2 -> hanzo-container".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        vmm_backend: backend,
        virtualization_supported: vm::VirtualMachine::supported(),
        exclusive_guest_cid: exclusive_cid,
        guest_auth: true,
        guest_image_generation: vm_proto::auth::GUEST_AUTH.to_string(),
        measurement_algorithm: vm_measure::ALGORITHM.to_string(),
        protocol: crate::protocol::ZAP_WIRE_PROTOCOL.to_string(),
        transport: crate::protocol::ZAP_UNIX_TRANSPORT.to_string(),
        guest_transport: crate::protocol::ZAP_VSOCK_TRANSPORT.to_string(),
        profiles,
        hip_1146: Hip1146Features {
            cri_sandbox: true,
            multi_container_exec: true,
            virtio_fs_pvcs: backend.supports_virtio_fs(),
            cni_netns: true,
            guest_seccomp: true,
            measured_boot: true,
            exclusive_guest_cid: exclusive_cid,
            aes256_gcm_s3_suspend: true,
            memory_snapshot_restore: backend.supports_memory_snapshot_restore(),
            disk_checkpoint: true,
            forbidden_mount_rejection: true,
            annotation_stripping: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_reflect_host_backend_and_hip1146_surface() {
        let caps = current_capabilities();
        assert_eq!(caps.runtime, "hanzo-container");
        assert_eq!(caps.runtime_type, "io.containerd.kvm.v2");
        assert_eq!(caps.measurement_algorithm, "sha384");
        assert_eq!(caps.protocol, "zap-v1");
        assert_eq!(caps.transport, "zap+unix");
        assert_eq!(caps.guest_transport, "zap+vsock");
        assert!(caps.guest_auth);
        assert!(caps.hip_1146.cri_sandbox);
        assert!(caps.hip_1146.multi_container_exec);
        assert!(caps.hip_1146.virtio_fs_pvcs);
        assert!(caps.hip_1146.cni_netns);
        assert!(caps.hip_1146.guest_seccomp);
        assert!(caps.hip_1146.measured_boot);
        assert!(caps.hip_1146.aes256_gcm_s3_suspend);
        assert!(caps.hip_1146.forbidden_mount_rejection);
        assert!(caps.hip_1146.annotation_stripping);

        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            assert_eq!(caps.vmm_backend, VmmBackend::VmLinux);
            assert!(caps.exclusive_guest_cid);
            assert!(caps.hip_1146.exclusive_guest_cid);
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            assert_eq!(caps.vmm_backend, VmmBackend::VmCh);
            assert!(caps.exclusive_guest_cid);
            assert!(caps.hip_1146.exclusive_guest_cid);
            assert!(caps.hip_1146.memory_snapshot_restore);
        }
    }
}
