use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Default vsock port for the authenticated host↔guest GPU bridge (`vsock://2:3691`).
pub const VSOCK_PORT_GPU_BRIDGE: u32 = 3691;

/// Default host loopback TCP port where `hanzod` / `hanzo-engine` serves GPU workloads.
pub const DEFAULT_GPU_BRIDGE_HOST_PORT: u16 = 3690;

/// Default host loopback endpoint (`127.0.0.1:3690`) for the GPU bridge.
pub const DEFAULT_GPU_HOST_ENDPOINT: &str = "127.0.0.1:3690";

/// Guest environment variable naming the active OS-native GPU backend.
pub const GUEST_ENV_GPU_BACKEND: &str = "HANZO_GPU_BACKEND";

/// Guest environment variable naming the primary GPU bridge endpoint (`vsock://2:3691`).
pub const GUEST_ENV_GPU_BRIDGE: &str = "HANZO_GPU_BRIDGE";

/// Optional guest environment variable naming the proxy HTTP gateway GPU bridge endpoint.
pub const GUEST_ENV_GPU_BRIDGE_HTTP: &str = "HANZO_GPU_BRIDGE_HTTP";

/// Guest environment variable naming the host hypervisor (`macos-vz`, `linux-kvm`, `windows-whp`).
pub const GUEST_ENV_HYPERVISOR: &str = "HANZO_HYPERVISOR";

fn default_host_endpoint() -> String {
    DEFAULT_GPU_HOST_ENDPOINT.to_string()
}

fn default_vsock_port() -> u32 {
    VSOCK_PORT_GPU_BRIDGE
}

/// Requested or resolved OS-native GPU acceleration mode for a microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    Auto,
    #[default]
    None,
    Metal,
    Cuda,
    Rocm,
    Vulkan,
    Wgpu,
    Vfio,
}

impl GpuMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Metal => "metal",
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::Vulkan => "vulkan",
            Self::Wgpu => "wgpu",
            Self::Vfio => "vfio",
        }
    }
}

impl fmt::Display for GpuMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GpuMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "none" => Ok(Self::None),
            "metal" => Ok(Self::Metal),
            "cuda" => Ok(Self::Cuda),
            "rocm" => Ok(Self::Rocm),
            "vulkan" => Ok(Self::Vulkan),
            "wgpu" => Ok(Self::Wgpu),
            "vfio" => Ok(Self::Vfio),
            other => Err(format!(
                "invalid GPU mode '{other}': expected one of auto, none, metal, cuda, rocm, vulkan, wgpu, vfio"
            )),
        }
    }
}

/// Detected native hypervisor and OS GPU capability of the host machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGpuCapability {
    /// Native host hypervisor: `"macos-vz"`, `"linux-kvm"`, or `"windows-whp"`.
    pub hypervisor: String,
    /// Primary native OS GPU backend: `"metal"`, `"cuda"`, `"rocm"`, `"vulkan"`, `"wgpu"`, or `"none"`.
    pub backend: String,
    /// All supported native OS GPU backends on this host (for explicit overrides like `--gpu vulkan`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_backends: Vec<String>,
    /// Default GPU bridge mode: `"vsock-bridge"`, `"vfio-passthrough"`, or `"none"`.
    pub bridge_mode: String,
    /// Discovered VFIO-PCI IOMMU group device nodes (e.g. `"/dev/vfio/12"`).
    #[serde(default)]
    pub vfio_devices: Vec<String>,
    /// Default host-side loopback GPU endpoint (`"127.0.0.1:3690"`).
    #[serde(default = "default_host_endpoint")]
    pub default_host_endpoint: String,
    /// Default host↔guest vsock port (`3691`).
    #[serde(default = "default_vsock_port")]
    pub vsock_port: u32,
}

impl HostGpuCapability {
    /// Returns true if this host supports the named bridge backend (e.g. `"metal"`, `"cuda"`).
    pub fn supports_backend(&self, backend: &str) -> bool {
        if backend == "none" {
            return true;
        }
        self.backend.eq_ignore_ascii_case(backend)
            || self
                .available_backends
                .iter()
                .any(|b| b.eq_ignore_ascii_case(backend))
    }

    /// Returns true if Linux KVM VFIO-PCI passthrough devices are present on this host.
    pub fn vfio_available(&self) -> bool {
        self.hypervisor == "linux-kvm" && !self.vfio_devices.is_empty()
    }
}

/// Resolved, validated GPU execution plan for a single microVM launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuPlan {
    pub requested_mode: GpuMode,
    pub resolved_mode: GpuMode,
    pub hypervisor: String,
    pub backend: String,
    pub bridge_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_port: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vfio_devices: Vec<String>,
}

impl GpuPlan {
    /// Construct a disabled (CPU-only) GPU plan.
    pub fn disabled(hypervisor: impl Into<String>, requested_mode: GpuMode) -> Self {
        Self {
            requested_mode,
            resolved_mode: GpuMode::None,
            hypervisor: hypervisor.into(),
            backend: "none".to_string(),
            bridge_mode: "none".to_string(),
            host_endpoint: None,
            vsock_port: None,
            vfio_devices: Vec::new(),
        }
    }

    /// Returns true when GPU acceleration is active for this VM.
    pub fn is_enabled(&self) -> bool {
        self.resolved_mode != GpuMode::None
    }

    /// Returns true when this plan uses the authenticated vsock→loopback GPU bridge.
    pub fn uses_vsock_bridge(&self) -> bool {
        self.is_enabled() && self.bridge_mode == "vsock-bridge"
    }

    /// Returns true when this plan uses Linux KVM VFIO-PCI passthrough.
    pub fn uses_vfio(&self) -> bool {
        self.is_enabled() && self.bridge_mode == "vfio-passthrough"
    }

    /// Parse and return the validated loopback host port for `vsock-bridge` plans.
    pub fn host_bridge_port(&self) -> Option<u16> {
        self.host_endpoint
            .as_deref()
            .and_then(|ep| validate_loopback_endpoint(ep).ok())
            .map(|addr| addr.port())
    }

    /// Override the host-side loopback bridge port (`127.0.0.1:<port>`).
    /// Always rejects port 0. When GPU acceleration is disabled or uses VFIO,
    /// the override is validated and kept as a no-op on `host_endpoint`.
    pub fn with_host_bridge_port(mut self, port: u16) -> Result<Self, String> {
        if port == 0 {
            return Err("GPU bridge port must be greater than zero".to_string());
        }
        if self.uses_vsock_bridge() {
            self.host_endpoint = Some(format!("127.0.0.1:{port}"));
        }
        Ok(self)
    }

    /// Guest environment variables injected for this GPU plan.
    ///
    /// When `uses_vsock_bridge()` is true:
    /// - `HANZO_GPU_BACKEND` = resolved backend (`metal`, `cuda`, `rocm`, `vulkan`, `wgpu`)
    /// - `HANZO_GPU_BRIDGE` = `vsock://2:<vsock_port>` (CID 2 = host)
    /// - `HANZO_HYPERVISOR` = host hypervisor (`macos-vz`, `linux-kvm`, `windows-whp`)
    /// - `HANZO_GPU_BRIDGE_HTTP` = `http://<gateway_ip>:<host_port>` when a proxy gateway is active
    pub fn guest_env(&self, http_gateway_ip: Option<Ipv4Addr>) -> HashMap<String, String> {
        let mut env = HashMap::new();
        if !self.is_enabled() {
            return env;
        }
        env.insert(GUEST_ENV_GPU_BACKEND.to_string(), self.backend.clone());
        env.insert(GUEST_ENV_HYPERVISOR.to_string(), self.hypervisor.clone());
        if self.uses_vsock_bridge() {
            let vsock_port = self.vsock_port.unwrap_or(VSOCK_PORT_GPU_BRIDGE);
            env.insert(
                GUEST_ENV_GPU_BRIDGE.to_string(),
                format!("vsock://2:{vsock_port}"),
            );
            if let (Some(gw), Some(host_port)) = (http_gateway_ip, self.host_bridge_port()) {
                env.insert(
                    GUEST_ENV_GPU_BRIDGE_HTTP.to_string(),
                    format!("http://{gw}:{host_port}"),
                );
            }
        }
        env
    }
}

/// Strictly validate that a GPU bridge host endpoint binds/targets `127.0.0.1:<port>`
/// with a non-zero port — never `0.0.0.0` or any non-loopback address.
pub fn validate_loopback_endpoint(endpoint: &str) -> Result<SocketAddrV4, String> {
    let addr: SocketAddrV4 = endpoint.trim().parse().map_err(|_| {
        format!(
            "invalid GPU bridge host endpoint '{endpoint}': expected strictly loopback 127.0.0.1:<port>"
        )
    })?;
    if *addr.ip() != Ipv4Addr::LOCALHOST {
        return Err(format!(
            "GPU bridge host endpoint '{}' refused: only loopback 127.0.0.1 is permitted (never 0.0.0.0 or remote addresses)",
            endpoint.trim()
        ));
    }
    if addr.port() == 0 {
        return Err(format!(
            "GPU bridge host endpoint '{}' refused: port must be greater than zero",
            endpoint.trim()
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_mode_parses_and_displays_roundtrip() {
        let modes = [
            (GpuMode::Auto, "auto"),
            (GpuMode::None, "none"),
            (GpuMode::Metal, "metal"),
            (GpuMode::Cuda, "cuda"),
            (GpuMode::Rocm, "rocm"),
            (GpuMode::Vulkan, "vulkan"),
            (GpuMode::Wgpu, "wgpu"),
            (GpuMode::Vfio, "vfio"),
        ];
        for (mode, expected) in modes {
            assert_eq!(mode.to_string(), expected);
            assert_eq!(GpuMode::from_str(expected).unwrap(), mode);
            assert_eq!(GpuMode::from_str(&expected.to_uppercase()).unwrap(), mode);
        }
        assert!(GpuMode::from_str("opencl").is_err());
        assert!(GpuMode::from_str("").is_err());
    }

    #[test]
    fn validate_loopback_endpoint_rejects_wildcard_and_non_loopback() {
        assert_eq!(
            validate_loopback_endpoint("127.0.0.1:3690").unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3690)
        );
        for bad in [
            "0.0.0.0:3690",
            "192.168.1.5:3690",
            "10.0.0.1:3690",
            "127.0.0.2:3690",
            "127.0.0.1:0",
            "[::]:3690",
            "localhost:3690",
        ] {
            assert!(
                validate_loopback_endpoint(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }
}
