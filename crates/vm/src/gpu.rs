//! OS-native GPU capability detection, fail-closed plan resolution, and
//! strictly loopback-only host↔guest GPU bridge forwarding.

use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};

pub use vm_proto::{
    validate_loopback_endpoint, GpuMode, GpuPlan, HostGpuCapability, DEFAULT_GPU_BRIDGE_HOST_PORT,
    DEFAULT_GPU_HOST_ENDPOINT, GUEST_ENV_GPU_BACKEND, GUEST_ENV_GPU_BRIDGE,
    GUEST_ENV_GPU_BRIDGE_HTTP, GUEST_ENV_HYPERVISOR, VSOCK_PORT_GPU_BRIDGE,
};

use crate::backend::{VirtualMachine, VsockListener};

/// Platform-independent probe snapshot for Linux KVM hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxGpuProbe {
    pub has_nvidia_dev: bool,
    pub has_nvidia_smi: bool,
    pub has_kfd: bool,
    pub has_dri_render: bool,
    pub vfio_devices: Vec<String>,
}

/// Platform-independent probe snapshot for Windows WHP hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsGpuProbe {
    pub has_cuda: bool,
    pub has_directml_or_d3d12: bool,
}

/// Scan a VFIO device directory (normally `/dev/vfio`) for passthrough IOMMU group
/// nodes, excluding the `/dev/vfio/vfio` container control node.
pub fn scan_vfio_devices(vfio_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(vfio_dir) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == "vfio" || name_str.is_empty() {
            continue;
        }
        devices.push(entry.path().to_string_lossy().into_owned());
    }
    devices.sort();
    devices
}

/// Return true if a DRI directory (normally `/dev/dri`) contains at least one
/// GPU render node (`renderD*`).
pub fn has_dri_render_nodes(dri_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dri_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("renderD"))
    })
}

/// Build a [`HostGpuCapability`] for macOS Virtualization.framework hosts.
///
/// Apple Virtualization.framework does not expose raw PCI passthrough of Apple
/// Silicon Metal GPUs to Linux guests, so native Metal runs via the host
/// `hanzod` / `hanzo-engine` Metal bridge over vsock port `3691` → `127.0.0.1:3690`.
pub fn detect_macos_capability(is_arm64: bool, has_metal_framework: bool) -> HostGpuCapability {
    let metal_available = is_arm64 || has_metal_framework;
    if metal_available {
        HostGpuCapability {
            hypervisor: "macos-vz".to_string(),
            backend: "metal".to_string(),
            available_backends: vec!["metal".to_string(), "wgpu".to_string()],
            bridge_mode: "vsock-bridge".to_string(),
            vfio_devices: Vec::new(),
            default_host_endpoint: DEFAULT_GPU_HOST_ENDPOINT.to_string(),
            vsock_port: VSOCK_PORT_GPU_BRIDGE,
        }
    } else {
        HostGpuCapability {
            hypervisor: "macos-vz".to_string(),
            backend: "none".to_string(),
            available_backends: Vec::new(),
            bridge_mode: "none".to_string(),
            vfio_devices: Vec::new(),
            default_host_endpoint: DEFAULT_GPU_HOST_ENDPOINT.to_string(),
            vsock_port: VSOCK_PORT_GPU_BRIDGE,
        }
    }
}

/// Build a [`HostGpuCapability`] for Linux KVM hosts from a hardware probe.
///
/// Users never have to unbind their primary host GPU: CUDA, ROCm, and Vulkan
/// default to `vsock-bridge`, while `/dev/vfio/*` devices are discovered and
/// enabled when the user explicitly requests `--gpu vfio`.
pub fn detect_linux_capability(probe: &LinuxGpuProbe) -> HostGpuCapability {
    let mut available = Vec::new();
    if probe.has_nvidia_dev || probe.has_nvidia_smi {
        available.push("cuda".to_string());
    }
    if probe.has_kfd {
        available.push("rocm".to_string());
    }
    if probe.has_dri_render {
        available.push("vulkan".to_string());
        available.push("wgpu".to_string());
    }

    let backend = available
        .first()
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let bridge_mode = if backend != "none" {
        "vsock-bridge"
    } else if !probe.vfio_devices.is_empty() {
        "vfio-passthrough"
    } else {
        "none"
    };

    HostGpuCapability {
        hypervisor: "linux-kvm".to_string(),
        backend,
        available_backends: available,
        bridge_mode: bridge_mode.to_string(),
        vfio_devices: probe.vfio_devices.clone(),
        default_host_endpoint: DEFAULT_GPU_HOST_ENDPOINT.to_string(),
        vsock_port: VSOCK_PORT_GPU_BRIDGE,
    }
}

/// Build a [`HostGpuCapability`] for Windows WHP hosts from a hardware probe.
pub fn detect_windows_capability(probe: &WindowsGpuProbe) -> HostGpuCapability {
    let mut available = Vec::new();
    if probe.has_cuda {
        available.push("cuda".to_string());
    }
    if probe.has_directml_or_d3d12 || probe.has_cuda {
        available.push("wgpu".to_string());
    }

    let backend = available
        .first()
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let bridge_mode = if backend != "none" {
        "vsock-bridge"
    } else {
        "none"
    };

    HostGpuCapability {
        hypervisor: "windows-whp".to_string(),
        backend,
        available_backends: available,
        bridge_mode: bridge_mode.to_string(),
        vfio_devices: Vec::new(),
        default_host_endpoint: DEFAULT_GPU_HOST_ENDPOINT.to_string(),
        vsock_port: VSOCK_PORT_GPU_BRIDGE,
    }
}

/// Detect the current host machine's native hypervisor, OS GPU backend,
/// bridge mode, and VFIO-PCI availability.
pub fn detect_host_gpu_capability() -> HostGpuCapability {
    #[cfg(target_os = "macos")]
    {
        let is_arm64 = cfg!(target_arch = "aarch64");
        let has_metal = Path::new("/System/Library/Frameworks/Metal.framework").exists();
        detect_macos_capability(is_arm64, has_metal)
    }

    #[cfg(target_os = "linux")]
    {
        let has_nvidia_dev = Path::new("/dev/nvidia0").exists()
            || Path::new("/dev/nvidiactl").exists()
            || Path::new("/proc/driver/nvidia/version").exists();
        let has_nvidia_smi = if has_nvidia_dev {
            false
        } else {
            probe_nvidia_smi()
        };
        let probe = LinuxGpuProbe {
            has_nvidia_dev,
            has_nvidia_smi,
            has_kfd: Path::new("/dev/kfd").exists(),
            has_dri_render: has_dri_render_nodes(Path::new("/dev/dri")),
            vfio_devices: scan_vfio_devices(Path::new("/dev/vfio")),
        };
        detect_linux_capability(&probe)
    }

    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys32 = Path::new(&sys_root).join("System32");
        let probe = WindowsGpuProbe {
            has_cuda: sys32.join("nvcuda.dll").exists(),
            has_directml_or_d3d12: sys32.join("DirectML.dll").exists()
                || sys32.join("d3d12.dll").exists(),
        };
        detect_windows_capability(&probe)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        HostGpuCapability {
            hypervisor: std::env::consts::OS.to_string(),
            backend: "none".to_string(),
            available_backends: Vec::new(),
            bridge_mode: "none".to_string(),
            vfio_devices: Vec::new(),
            default_host_endpoint: DEFAULT_GPU_HOST_ENDPOINT.to_string(),
            vsock_port: VSOCK_PORT_GPU_BRIDGE,
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_nvidia_smi() -> bool {
    std::process::Command::new("nvidia-smi")
        .arg("-L")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success() && !out.stdout.is_empty())
}

/// Resolve a requested [`GpuMode`] against the detected [`HostGpuCapability`].
///
/// Fail-closed: explicitly requesting an unavailable backend (e.g. `--gpu vfio`
/// on macOS or `--gpu cuda` on a host without CUDA) returns an error.
/// `--gpu auto` selects the best available native OS GPU bridge backend, or
/// resolves cleanly to `GpuMode::None` on CPU-only hosts.
pub fn resolve_gpu_plan(requested: GpuMode, cap: &HostGpuCapability) -> Result<GpuPlan> {
    match requested {
        GpuMode::None => Ok(GpuPlan::disabled(&cap.hypervisor, GpuMode::None)),
        GpuMode::Auto => {
            if cap.backend.eq_ignore_ascii_case("none") {
                return Ok(GpuPlan::disabled(&cap.hypervisor, GpuMode::Auto));
            }
            let resolved = GpuMode::from_str(&cap.backend).map_err(|e| {
                anyhow::anyhow!("unsupported detected host GPU backend '{}': {e}", cap.backend)
            })?;
            match resolved {
                GpuMode::Metal
                | GpuMode::Cuda
                | GpuMode::Rocm
                | GpuMode::Vulkan
                | GpuMode::Wgpu => {
                    let endpoint =
                        validate_loopback_endpoint(&cap.default_host_endpoint).map_err(|e| {
                            anyhow::anyhow!("invalid default GPU bridge endpoint: {e}")
                        })?;
                    Ok(GpuPlan {
                        requested_mode: GpuMode::Auto,
                        resolved_mode: resolved,
                        hypervisor: cap.hypervisor.clone(),
                        backend: resolved.as_str().to_string(),
                        bridge_mode: "vsock-bridge".to_string(),
                        host_endpoint: Some(endpoint.to_string()),
                        vsock_port: Some(cap.vsock_port),
                        vfio_devices: Vec::new(),
                    })
                }
                GpuMode::None | GpuMode::Auto | GpuMode::Vfio => {
                    Ok(GpuPlan::disabled(&cap.hypervisor, GpuMode::Auto))
                }
            }
        }
        GpuMode::Vfio => {
            if cap.hypervisor != "linux-kvm" {
                bail!(
                    "GPU mode 'vfio' is unsupported on hypervisor '{}' (raw VFIO-PCI passthrough requires linux-kvm; use --gpu auto or --gpu {})",
                    cap.hypervisor,
                    if cap.backend != "none" { cap.backend.as_str() } else { "none" }
                );
            }
            if cap.vfio_devices.is_empty() {
                bail!(
                    "GPU mode 'vfio' requested on linux-kvm, but no VFIO-PCI devices were found under /dev/vfio/* (use --gpu auto or --gpu cuda/rocm/vulkan to keep the host GPU bound)"
                );
            }
            Ok(GpuPlan {
                requested_mode: GpuMode::Vfio,
                resolved_mode: GpuMode::Vfio,
                hypervisor: cap.hypervisor.clone(),
                backend: "vfio".to_string(),
                bridge_mode: "vfio-passthrough".to_string(),
                host_endpoint: None,
                vsock_port: None,
                vfio_devices: cap.vfio_devices.clone(),
            })
        }
        GpuMode::Metal | GpuMode::Cuda | GpuMode::Rocm | GpuMode::Vulkan | GpuMode::Wgpu => {
            if !cap.supports_backend(requested.as_str()) {
                bail!(
                    "GPU mode '{}' is not available on this host (hypervisor: '{}', detected backend: '{}')",
                    requested,
                    cap.hypervisor,
                    cap.backend
                );
            }
            let endpoint = validate_loopback_endpoint(&cap.default_host_endpoint)
                .map_err(|e| anyhow::anyhow!("invalid default GPU bridge endpoint: {e}"))?;
            Ok(GpuPlan {
                requested_mode: requested,
                resolved_mode: requested,
                hypervisor: cap.hypervisor.clone(),
                backend: requested.as_str().to_string(),
                bridge_mode: "vsock-bridge".to_string(),
                host_endpoint: Some(endpoint.to_string()),
                vsock_port: Some(cap.vsock_port),
                vfio_devices: Vec::new(),
            })
        }
    }
}

/// Active host-side vsock→loopback GPU bridge handle.
///
/// Accepts guest connections on `vsock_port` (default `3691`) and forwards raw
/// TCP streams strictly to `127.0.0.1:<port>` (never `0.0.0.0`, zero host shell
/// access). Cleanly tears down the vsock listener and relay thread on drop.
pub struct GpuBridgeHandle {
    vsock_port: u32,
    target_addr: SocketAddrV4,
    stop: Arc<AtomicBool>,
    listener: Option<VsockListener>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GpuBridgeHandle {
    /// Start the host-side vsock→loopback GPU bridge on `vm` for `plan`.
    pub(crate) fn start(vm: &VirtualMachine, plan: &GpuPlan) -> Result<Self> {
        if !plan.uses_vsock_bridge() {
            bail!(
                "cannot start GPU vsock bridge for non-bridge plan (mode={}, bridge={})",
                plan.resolved_mode,
                plan.bridge_mode
            );
        }
        let endpoint = plan
            .host_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_GPU_HOST_ENDPOINT);
        let target_addr = validate_loopback_endpoint(endpoint).map_err(|e| anyhow::anyhow!(e))?;
        let vsock_port = plan.vsock_port.unwrap_or(VSOCK_PORT_GPU_BRIDGE);

        let listener = vm
            .listen_on_vsock_port(vsock_port)
            .map_err(|e| anyhow::anyhow!("failed to listen on GPU vsock port {vsock_port}: {e}"))?;
        let incoming = listener.incoming().clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let thread = std::thread::Builder::new()
            .name(format!("hanzo-gpu-bridge-{vsock_port}"))
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match incoming.recv_timeout(Duration::from_millis(50)) {
                        Ok(guest_stream) => {
                            std::thread::spawn(move || {
                                if let Err(e) = forward_to_loopback(guest_stream, target_addr) {
                                    tracing::debug!("GPU bridge connection ended: {e}");
                                }
                            });
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .context("spawning GPU bridge relay thread")?;

        tracing::info!(
            "GPU vsock bridge active: vsock://2:{vsock_port} -> {target_addr} (backend={})",
            plan.backend
        );

        Ok(Self {
            vsock_port,
            target_addr,
            stop,
            listener: Some(listener),
            thread: Some(thread),
        })
    }

    pub fn vsock_port(&self) -> u32 {
        self.vsock_port
    }

    pub fn target_addr(&self) -> SocketAddrV4 {
        self.target_addr
    }
}

impl Drop for GpuBridgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Drop the listener first so the incoming channel disconnects promptly.
        self.listener.take();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Host-side loopback-only TCP forwarder (`127.0.0.1:<listen_port>` → `127.0.0.1:<target_port>`).
///
/// Always binds strictly to `Ipv4Addr::LOCALHOST` (`127.0.0.1`) — never `0.0.0.0` —
/// and performs pure raw TCP forwarding with zero host shell access.
pub struct LoopbackBridge {
    local_addr: SocketAddrV4,
    target_addr: SocketAddrV4,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LoopbackBridge {
    /// Bind strictly on `127.0.0.1:<listen_port>` (port `0` picks an ephemeral loopback port)
    /// and forward accepted connections strictly to loopback `target_endpoint`.
    pub fn bind(listen_port: u16, target_endpoint: &str) -> Result<Self> {
        let target_addr =
            validate_loopback_endpoint(target_endpoint).map_err(|e| anyhow::anyhow!(e))?;
        let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listen_port);
        let listener = TcpListener::bind(bind_addr)
            .with_context(|| format!("failed to bind loopback GPU bridge on {bind_addr}"))?;
        let local_addr = match listener.local_addr()? {
            SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST => v4,
            other => bail!("GPU bridge bound non-loopback address {other}; refusing"),
        };
        listener
            .set_nonblocking(true)
            .context("setting GPU loopback bridge nonblocking")?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let thread = std::thread::Builder::new()
            .name(format!("hanzo-gpu-loopback-{}", local_addr.port()))
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let _ = client.set_nonblocking(false);
                            std::thread::spawn(move || {
                                if let Err(e) = forward_to_loopback(client, target_addr) {
                                    tracing::debug!("GPU loopback bridge connection ended: {e}");
                                }
                            });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .context("spawning GPU loopback bridge thread")?;

        Ok(Self {
            local_addr,
            target_addr,
            stop,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local_addr
    }

    pub fn target_addr(&self) -> SocketAddrV4 {
        self.target_addr
    }
}

impl Drop for LoopbackBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn forward_to_loopback(guest_stream: TcpStream, target_addr: SocketAddrV4) -> Result<()> {
    if *target_addr.ip() != Ipv4Addr::LOCALHOST {
        bail!("refusing non-loopback GPU bridge target {target_addr}");
    }
    let upstream = TcpStream::connect_timeout(&SocketAddr::V4(target_addr), Duration::from_secs(5))
        .with_context(|| format!("connecting GPU bridge to {target_addr}"))?;
    let _ = upstream.set_nodelay(true);
    let _ = guest_stream.set_nodelay(true);

    let mut g_read = guest_stream.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let mut u_read = upstream;
    let mut g_write = guest_stream;

    let t1 = std::thread::spawn(move || {
        let _ = io::copy(&mut g_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let t2 = std::thread::spawn(move || {
        let _ = io::copy(&mut u_read, &mut g_write);
        let _ = g_write.shutdown(Shutdown::Write);
    });
    let _ = t1.join();
    let _ = t2.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn gpu_mode_and_capability_json_roundtrip() {
        for (mode, expected) in [
            (GpuMode::Auto, "auto"),
            (GpuMode::None, "none"),
            (GpuMode::Metal, "metal"),
            (GpuMode::Cuda, "cuda"),
            (GpuMode::Rocm, "rocm"),
            (GpuMode::Vulkan, "vulkan"),
            (GpuMode::Wgpu, "wgpu"),
            (GpuMode::Vfio, "vfio"),
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            let back: GpuMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, mode);
        }

        let cap = detect_host_gpu_capability();
        let json = serde_json::to_string(&cap).unwrap();
        let cap2: HostGpuCapability = serde_json::from_str(&json).unwrap();
        assert_eq!(cap2, cap);
    }

    #[test]
    fn resolve_macos_metal_auto_explicit_and_fail_closed() {
        let cap = detect_macos_capability(true, true);
        assert_eq!(cap.hypervisor, "macos-vz");
        assert_eq!(cap.backend, "metal");
        assert_eq!(cap.bridge_mode, "vsock-bridge");
        assert!(cap.vfio_devices.is_empty());
        assert_eq!(cap.default_host_endpoint, "127.0.0.1:3690");

        let auto_plan = resolve_gpu_plan(GpuMode::Auto, &cap).unwrap();
        assert_eq!(auto_plan.resolved_mode, GpuMode::Metal);
        assert_eq!(auto_plan.backend, "metal");
        assert_eq!(auto_plan.bridge_mode, "vsock-bridge");
        assert_eq!(auto_plan.host_endpoint.as_deref(), Some("127.0.0.1:3690"));
        assert_eq!(auto_plan.vsock_port, Some(3691));

        let metal_plan = resolve_gpu_plan(GpuMode::Metal, &cap).unwrap();
        assert_eq!(metal_plan.resolved_mode, GpuMode::Metal);
        assert!(metal_plan.uses_vsock_bridge());

        let none_plan = resolve_gpu_plan(GpuMode::None, &cap).unwrap();
        assert!(!none_plan.is_enabled());
        assert!(none_plan.guest_env(None).is_empty());

        // Fail-closed on impossible modes on macOS
        for forbidden in [GpuMode::Vfio, GpuMode::Cuda, GpuMode::Rocm, GpuMode::Vulkan] {
            assert!(
                resolve_gpu_plan(forbidden, &cap).is_err(),
                "expected macOS to reject {forbidden}"
            );
        }
    }

    #[test]
    fn resolve_linux_cuda_rocm_vulkan_vfio_and_cpu_only() {
        // NVIDIA host with optional VFIO devices
        let nvidia_cap = detect_linux_capability(&LinuxGpuProbe {
            has_nvidia_dev: true,
            has_nvidia_smi: true,
            has_kfd: false,
            has_dri_render: true,
            vfio_devices: vec!["/dev/vfio/12".into()],
        });
        assert_eq!(nvidia_cap.hypervisor, "linux-kvm");
        assert_eq!(nvidia_cap.backend, "cuda");
        assert_eq!(nvidia_cap.bridge_mode, "vsock-bridge");

        // Auto chooses vsock-bridge CUDA without unbinding primary host GPU
        let auto_cuda = resolve_gpu_plan(GpuMode::Auto, &nvidia_cap).unwrap();
        assert_eq!(auto_cuda.resolved_mode, GpuMode::Cuda);
        assert!(auto_cuda.uses_vsock_bridge());
        assert!(!auto_cuda.uses_vfio());

        // Explicit Vulkan also works because /dev/dri/renderD* is present
        let vulkan = resolve_gpu_plan(GpuMode::Vulkan, &nvidia_cap).unwrap();
        assert_eq!(vulkan.resolved_mode, GpuMode::Vulkan);

        // Explicit VFIO works when /dev/vfio/* exists
        let vfio = resolve_gpu_plan(GpuMode::Vfio, &nvidia_cap).unwrap();
        assert_eq!(vfio.resolved_mode, GpuMode::Vfio);
        assert!(vfio.uses_vfio());
        assert_eq!(vfio.vfio_devices, vec!["/dev/vfio/12".to_string()]);
        assert_eq!(vfio.host_endpoint, None);

        // ROCm is rejected on NVIDIA-only host
        assert!(resolve_gpu_plan(GpuMode::Rocm, &nvidia_cap).is_err());

        // AMD ROCm host without VFIO
        let rocm_cap = detect_linux_capability(&LinuxGpuProbe {
            has_nvidia_dev: false,
            has_nvidia_smi: false,
            has_kfd: true,
            has_dri_render: true,
            vfio_devices: Vec::new(),
        });
        assert_eq!(rocm_cap.backend, "rocm");
        let auto_rocm = resolve_gpu_plan(GpuMode::Auto, &rocm_cap).unwrap();
        assert_eq!(auto_rocm.resolved_mode, GpuMode::Rocm);
        assert!(resolve_gpu_plan(GpuMode::Cuda, &rocm_cap).is_err());
        assert!(resolve_gpu_plan(GpuMode::Vfio, &rocm_cap).is_err());

        // CPU-only Linux host
        let cpu_cap = detect_linux_capability(&LinuxGpuProbe::default());
        assert_eq!(cpu_cap.backend, "none");
        assert_eq!(cpu_cap.bridge_mode, "none");
        let auto_cpu = resolve_gpu_plan(GpuMode::Auto, &cpu_cap).unwrap();
        assert!(!auto_cpu.is_enabled());
        assert_eq!(auto_cpu.resolved_mode, GpuMode::None);
        assert!(resolve_gpu_plan(GpuMode::Cuda, &cpu_cap).is_err());
        assert!(resolve_gpu_plan(GpuMode::Vfio, &cpu_cap).is_err());
    }

    #[test]
    fn resolve_windows_whp_wgpu_and_cuda() {
        let wgpu_cap = detect_windows_capability(&WindowsGpuProbe {
            has_cuda: false,
            has_directml_or_d3d12: true,
        });
        assert_eq!(wgpu_cap.hypervisor, "windows-whp");
        assert_eq!(wgpu_cap.backend, "wgpu");
        assert_eq!(wgpu_cap.bridge_mode, "vsock-bridge");

        let auto_win = resolve_gpu_plan(GpuMode::Auto, &wgpu_cap).unwrap();
        assert_eq!(auto_win.resolved_mode, GpuMode::Wgpu);
        assert!(resolve_gpu_plan(GpuMode::Cuda, &wgpu_cap).is_err());
        assert!(resolve_gpu_plan(GpuMode::Vfio, &wgpu_cap).is_err());

        let cuda_cap = detect_windows_capability(&WindowsGpuProbe {
            has_cuda: true,
            has_directml_or_d3d12: true,
        });
        assert_eq!(cuda_cap.backend, "cuda");
        assert_eq!(
            resolve_gpu_plan(GpuMode::Auto, &cuda_cap)
                .unwrap()
                .resolved_mode,
            GpuMode::Cuda
        );
        assert_eq!(
            resolve_gpu_plan(GpuMode::Wgpu, &cuda_cap)
                .unwrap()
                .resolved_mode,
            GpuMode::Wgpu
        );
    }

    #[test]
    fn guest_env_and_port_override_wire_vsock_and_http_bridge() {
        let cap = detect_macos_capability(true, true);
        let plan = resolve_gpu_plan(GpuMode::Metal, &cap)
            .unwrap()
            .with_host_bridge_port(4690)
            .unwrap();
        assert_eq!(plan.host_endpoint.as_deref(), Some("127.0.0.1:4690"));
        assert_eq!(plan.host_bridge_port(), Some(4690));

        let env_no_net = plan.guest_env(None);
        assert_eq!(
            env_no_net.get(GUEST_ENV_GPU_BACKEND).map(String::as_str),
            Some("metal")
        );
        assert_eq!(
            env_no_net.get(GUEST_ENV_GPU_BRIDGE).map(String::as_str),
            Some("vsock://2:3691")
        );
        assert_eq!(
            env_no_net.get(GUEST_ENV_HYPERVISOR).map(String::as_str),
            Some("macos-vz")
        );
        assert!(!env_no_net.contains_key(GUEST_ENV_GPU_BRIDGE_HTTP));

        let env_with_gw = plan.guest_env(Some(Ipv4Addr::new(100, 64, 250, 1)));
        assert_eq!(
            env_with_gw
                .get(GUEST_ENV_GPU_BRIDGE_HTTP)
                .map(String::as_str),
            Some("http://100.64.250.1:4690")
        );

        // Reject port 0
        assert!(plan.with_host_bridge_port(0).is_err());
    }

    #[test]
    fn loopback_bridge_binds_strictly_localhost_and_forwards_bytes() {
        // Reject wildcard or non-loopback targets fail-closed
        assert!(LoopbackBridge::bind(0, "0.0.0.0:3690").is_err());
        assert!(LoopbackBridge::bind(0, "192.168.1.10:3690").is_err());
        assert!(LoopbackBridge::bind(0, "127.0.0.1:0").is_err());

        // Start a mock loopback backend server
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = backend.accept().unwrap();
            let mut buf = [0u8; 32];
            let n = conn.read(&mut buf).unwrap();
            conn.write_all(&buf[..n]).unwrap();
        });

        let bridge = LoopbackBridge::bind(0, &backend_addr.to_string()).unwrap();
        assert_eq!(*bridge.local_addr().ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(*bridge.target_addr().ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(bridge.target_addr().port(), backend_addr.port());

        let mut client = TcpStream::connect(bridge.local_addr()).unwrap();
        client.write_all(b"hanzo-metal-ping").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"hanzo-metal-ping");

        server.join().unwrap();
        drop(bridge);
    }

    #[test]
    fn scan_vfio_and_dri_helpers_filter_control_nodes() {
        let base = std::env::temp_dir().join(format!("hanzo-gpu-scan-{}", std::process::id()));
        let vfio_dir = base.join("vfio");
        let dri_dir = base.join("dri");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&vfio_dir).unwrap();
        std::fs::create_dir_all(&dri_dir).unwrap();

        std::fs::write(vfio_dir.join("vfio"), b"").unwrap();
        std::fs::write(vfio_dir.join("12"), b"").unwrap();
        std::fs::write(vfio_dir.join("15"), b"").unwrap();

        let devices = scan_vfio_devices(&vfio_dir);
        assert_eq!(devices.len(), 2);
        assert!(devices[0].ends_with("/12"));
        assert!(devices[1].ends_with("/15"));

        assert!(!has_dri_render_nodes(&dri_dir));
        std::fs::write(dri_dir.join("card0"), b"").unwrap();
        assert!(!has_dri_render_nodes(&dri_dir));
        std::fs::write(dri_dir.join("renderD128"), b"").unwrap();
        assert!(has_dri_render_nodes(&dri_dir));

        let _ = std::fs::remove_dir_all(&base);
    }
}
