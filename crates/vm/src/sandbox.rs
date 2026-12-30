use std::collections::HashMap;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use crossbeam_channel::Receiver;

use crate::backend::network::FileHandleNetworkAttachment;
use crate::backend::terminal;
use crate::backend::*;
use crate::gpu::{detect_host_gpu_capability, resolve_gpu_plan, GpuBridgeHandle, GpuMode, GpuPlan};

use vm_proto::auth::{self, Token};
use vm_proto::frame::{self, BinCodec};
use vm_proto::{
    ChmodRequest, CopyRequest, DiscardRequest, ExecRequest, ForwardRequest, ForwardResponse,
    FsOkResponse, MkdirRequest, MountRequest, MountResponse, PortMapping, ReadDirRequest,
    ReadDirResponse, ReadFileRequest, RemoveRequest, RenameRequest, StatRequest, StatResponse,
    WatchRequest, WriteFileRequest, WriteFileResponse, VSOCK_PORT, VSOCK_PORT_FORWARD,
};

/// What the kernel is told at boot, and the only place it is decided.
///
/// The per-run guest token is appended to this at launch and is not part of it:
/// it is a secret that differs on every boot, and a measurement is the same for
/// every boot of the same guest.
///
/// mitigations=off: the guest is disposable and holds no secrets (the proxy
/// substitutes secret placeholders host-side), so CPU vulnerability
/// mitigations inside it buy nothing and cost cycles. A console is only named
/// when something reads it — registering one costs the kernel a device probe
/// plus the log replay, and a plain exec run has nowhere to show it (dmesg
/// still works).
///
/// It is a function, not a literal inside the builder, because the command
/// line is part of what a guest IS: a measurement has to state the same string
/// the hypervisor is handed, and two spellings of it would be two guests.
pub fn command_line(verbose: bool, console: bool) -> String {
    let base = "root=/dev/vda rw rootfstype=ext4 init=/usr/bin/vm-guest mitigations=off cryptomgr.notests random.trust_cpu=on random.trust_bootloader=on printk.time=1";
    if verbose {
        format!("console={} {}", CONSOLE_DEVICE, base)
    } else if console {
        format!("console={} {} quiet", CONSOLE_DEVICE, base)
    } else {
        format!("{} quiet", base)
    }
}

/// Detected root filesystem format for `/dev/vda`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsFormat {
    Ext4,
    Squashfs,
    Erofs,
}

impl RootfsFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Squashfs => "squashfs",
            Self::Erofs => "erofs",
        }
    }

    pub fn is_immutable(self) -> bool {
        matches!(self, Self::Squashfs | Self::Erofs)
    }
}

/// Detect rootfs filesystem format by magic bytes:
/// - bytes `0..4 == b"hsqs"` -> `Squashfs`
/// - bytes `1024..1028 == [0xe2, 0xe1, 0xf5, 0xe0]` -> `Erofs`
/// - otherwise -> `Ext4`
pub fn detect_rootfs_fstype(path: &std::path::Path) -> RootfsFormat {
    use std::os::unix::fs::FileExt;
    let Ok(file) = std::fs::File::open(path) else {
        return RootfsFormat::Ext4;
    };
    let mut head = [0u8; 4];
    if file.read_exact_at(&mut head, 0).is_ok() && &head == b"hsqs" {
        return RootfsFormat::Squashfs;
    }
    let mut sb = [0u8; 4];
    if file.read_exact_at(&mut sb, 1024).is_ok() && sb == [0xe2, 0xe1, 0xf5, 0xe0] {
        return RootfsFormat::Erofs;
    }
    RootfsFormat::Ext4
}

/// Build the kernel command line for the given rootfs format and overlay mode.
fn build_rootfs_command_line(
    verbose: bool,
    console: bool,
    format: RootfsFormat,
    read_only: bool,
    overlay_rootfs: bool,
) -> String {
    let use_overlay = overlay_rootfs || format.is_immutable();
    let effective_ro = read_only || use_overlay;
    let mut cmdline = command_line(verbose, console);
    if format != RootfsFormat::Ext4 {
        cmdline = cmdline.replacen(
            "rootfstype=ext4",
            &format!("rootfstype={}", format.as_str()),
            1,
        );
    }
    if effective_ro {
        cmdline = cmdline.replacen("root=/dev/vda rw", "root=/dev/vda ro", 1);
    }
    if use_overlay {
        cmdline.push_str(" hanzo.overlay=tmpfs");
    }
    cmdline
}

// --- Mount, Disk, Balloon, and TAP types ---

/// Per-mount virtio-fs cache policy.
///
/// Default is `None` (`Auto`),
/// preserving commit `3efeaf2`: `never` forces `FOPEN_DIRECT_IO` which
/// breaks `MAP_SHARED` mmap (`ENODEV`) for guest databases (zapdb/Badger/SQLite).
/// Mounts that do not require `MAP_SHARED` mmap can opt into `Never` (`:nocache`
/// / `:cache=never`) to eliminate duplicate host/guest page-cache RSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountCacheMode {
    Auto,
    Never,
    Always,
}

impl MountCacheMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Never => "never",
            Self::Always => "always",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountConfig {
    pub host_path: String,
    pub guest_path: String,
    pub read_only: bool,
    pub cache_mode: Option<MountCacheMode>,
}

/// Host page-cache policy for a secondary `virtio-blk` disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskCacheMode {
    /// Use `O_DIRECT` (`direct: true`) for writable raw disks on filesystems/block
    /// devices that support it (eliminating double host/guest page-caching for DB
    /// volumes), while keeping read-only and tmpfs/qcow2 disks host-cached.
    #[default]
    Auto,
    /// Force `O_DIRECT` (`direct: true` on Cloud Hypervisor, `Uncached` on macOS).
    Direct,
    /// Force host page-cached I/O (`direct: false` on Cloud Hypervisor, `Cached` on macOS).
    Cached,
}

/// Secondary virtio-blk disk attached alongside the rootfs (/dev/vdb, /dev/vdc, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskConfig {
    pub path: String,
    pub read_only: bool,
    pub cache_mode: DiskCacheMode,
    /// Enable sparse hole-punching / `VIRTIO_BLK_F_DISCARD` on writable disks (default: `true`).
    pub discard: bool,
}

/// Virtio memory balloon configuration for dynamic idle guest RAM reclaim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalloonConfig {
    /// Initial balloon size in bytes subtracted from guest RAM (default: `0`).
    /// `free_page_reporting` reclaims idle guest pages back to the host even with `size_bytes == 0`.
    pub size_bytes: u64,
    /// Allow the guest kernel to deflate the balloon under OOM pressure (default: `true`).
    pub deflate_on_oom: bool,
    /// Continuously report freed guest pages back to the host for reclamation (default: `true`).
    pub free_page_reporting: bool,
}

impl Default for BalloonConfig {
    fn default() -> Self {
        Self {
            size_bytes: 0,
            deflate_on_oom: true,
            free_page_reporting: true,
        }
    }
}

/// Native host L2 TAP interface attachment for a microVM NIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapConfig {
    pub iface: String,
    pub mac: Option<[u8; 6]>,
}

// --- VmConfigBuilder ---

pub struct VmConfigBuilder {
    kernel: Option<String>,
    rootfs: Option<String>,
    rootfs_read_only: bool,
    overlay_rootfs: bool,
    extra_disks: Vec<DiskConfig>,
    initrd: Option<String>,
    cpus: usize,
    nested_virt: bool,
    pin_cpus: bool,
    memory_mb: u64,
    balloon: Option<BalloonConfig>,
    console: bool,
    verbose: bool,
    network_fd: Option<i32>,
    network_tap: Option<TapConfig>,
    guest_cidr: Option<String>,
    nbd_uri: Option<String>,
    mounts: Vec<MountConfig>,
    sync_disk: bool,
    gpu_mode: GpuMode,
    gpu_bridge_port: Option<u16>,
    gpu_plan: Option<GpuPlan>,
}

impl VmConfigBuilder {
    pub(crate) fn new() -> Self {
        VmConfigBuilder {
            kernel: None,
            rootfs: None,
            rootfs_read_only: false,
            overlay_rootfs: false,
            extra_disks: Vec::new(),
            initrd: None,
            cpus: 2,
            nested_virt: false,
            pin_cpus: false,
            memory_mb: 2048,
            balloon: Some(BalloonConfig::default()),
            console: true,
            verbose: false,
            network_fd: None,
            network_tap: None,
            guest_cidr: None,
            nbd_uri: None,
            mounts: Vec::new(),
            sync_disk: true,
            gpu_mode: GpuMode::None,
            gpu_bridge_port: None,
            gpu_plan: None,
        }
    }

    /// When false, the disk image is attached with no host durability
    /// (SynchronizationMode::None). Only for throwaway disks that are
    /// discarded when the VM stops — never for disks read back afterwards
    /// (checkpoints).
    pub fn sync_disk(mut self, enabled: bool) -> Self {
        self.sync_disk = enabled;
        self
    }

    /// When false, serial console stdin is disconnected and stdout goes to
    /// stderr. This prevents the serial console from consuming host stdin
    /// in exec/shell mode.
    pub fn console(mut self, enabled: bool) -> Self {
        self.console = enabled;
        self
    }

    /// When true, serial console output (kernel dmesg, initramfs) is shown
    /// even in non-console mode. Default is false (quiet).
    pub fn verbose(mut self, enabled: bool) -> Self {
        self.verbose = enabled;
        self
    }

    pub fn kernel(mut self, path: impl Into<String>) -> Self {
        self.kernel = Some(path.into());
        self
    }

    pub fn rootfs(mut self, path: impl Into<String>) -> Self {
        self.rootfs = Some(path.into());
        self
    }

    pub fn initrd(mut self, path: impl Into<String>) -> Self {
        self.initrd = Some(path.into());
        self
    }

    pub fn cpus(mut self, n: usize) -> Self {
        self.cpus = n;
        self
    }

    /// Enable nested hardware virtualization (KVM inside guest) when supported by the backend.
    pub fn nested_virt(mut self, enabled: bool) -> Self {
        self.nested_virt = enabled;
        self
    }

    /// Pin each vCPU thread to a distinct allowed host CPU (Linux KVM).
    pub fn pin_cpus(mut self, enabled: bool) -> Self {
        self.pin_cpus = enabled;
        self
    }

    pub fn memory_mb(mut self, mb: u64) -> Self {
        self.memory_mb = mb;
        self
    }

    /// Enable or disable the virtio-balloon memory device (always enabled by default).
    pub fn balloon(mut self, enabled: bool) -> Self {
        self.balloon = if enabled {
            Some(BalloonConfig::default())
        } else {
            None
        };
        self
    }

    /// Set an explicit virtio-balloon configuration (`None` disables the device).
    pub fn balloon_config(mut self, config: Option<BalloonConfig>) -> Self {
        self.balloon = config;
        self
    }

    /// Attach a network device via a socketpair fd for proxy-based networking.
    pub fn network_fd(mut self, fd: i32) -> Self {
        self.network_fd = Some(fd);
        self
    }

    /// Use an NBD server for the root disk instead of a direct disk image.
    pub fn nbd_uri(mut self, uri: impl Into<String>) -> Self {
        self.nbd_uri = Some(uri.into());
        self
    }

    /// Mount the rootfs device strictly read-only (`root=/dev/vda ro`, virtio-blk RO).
    pub fn rootfs_read_only(mut self, read_only: bool) -> Self {
        self.rootfs_read_only = read_only;
        self
    }

    /// Mount the rootfs strictly read-only and instruct PID 1 to pivot onto a
    /// writable tmpfs-backed overlayfs root (`hanzo.overlay=tmpfs`). Automatically
    /// enabled for SquashFS and EROFS rootfs images.
    pub fn overlay_rootfs(mut self, enabled: bool) -> Self {
        self.overlay_rootfs = enabled;
        self
    }

    /// Attach a secondary virtio-blk disk (`/dev/vdb`, `/dev/vdc`, ...).
    pub fn disk(mut self, config: DiskConfig) -> Self {
        self.extra_disks.push(config);
        self
    }

    /// Attach a native Linux TAP interface as the guest L2 NIC.
    pub fn network_tap(mut self, config: TapConfig) -> Self {
        self.network_tap = Some(config);
        self
    }

    /// Pass the `vm-proxy` guest network CIDR to the guest via `hanzo.guest_cidr=`.
    pub fn guest_cidr(mut self, cidr: impl Into<String>) -> Self {
        self.guest_cidr = Some(cidr.into());
        self
    }

    /// Add a host directory mount (virtio-fs).
    pub fn mount(mut self, config: MountConfig) -> Self {
        self.mounts.push(config);
        self
    }

    /// Select OS-native GPU acceleration mode (default: `GpuMode::None`).
    pub fn gpu_mode(mut self, mode: GpuMode) -> Self {
        self.gpu_mode = mode;
        self
    }

    /// Override the host loopback port for the GPU vsock bridge (strictly `127.0.0.1:<port>`).
    pub fn gpu_bridge_port(mut self, port: u16) -> Self {
        self.gpu_bridge_port = Some(port);
        self
    }

    /// Supply a pre-resolved, validated [`GpuPlan`] directly.
    pub fn gpu_plan(mut self, plan: GpuPlan) -> Self {
        self.gpu_plan = Some(plan);
        self
    }

    pub fn build(mut self) -> Result<Sandbox> {
        let kernel_path = self.kernel.take().context("kernel path is required")?;
        let rootfs_path = self.rootfs.take().context("rootfs path is required")?;

        // Fail closed on unavailable GPU modes or invalid bridge ports before touching hypervisor resources.
        let gpu_plan = match self.gpu_plan.take() {
            Some(plan) => match self.gpu_bridge_port {
                Some(port) => plan
                    .with_host_bridge_port(port)
                    .map_err(|e| anyhow::anyhow!(e))?,
                None => plan,
            },
            None => {
                let cap = detect_host_gpu_capability();
                let mut plan = resolve_gpu_plan(self.gpu_mode, &cap)?;
                if let Some(port) = self.gpu_bridge_port {
                    plan = plan
                        .with_host_bridge_port(port)
                        .map_err(|e| anyhow::anyhow!(e))?;
                }
                plan
            }
        };

        let token = new_token()?;
        if !VirtualMachine::supported() {
            bail!("Virtualization is not supported on this machine");
        }

        let boot_loader = LinuxBootLoader::new_with_kernel(&kernel_path);
        if let Some(ref initrd) = self.initrd {
            boot_loader.set_initrd(initrd);
        }

        let rootfs_format = detect_rootfs_fstype(std::path::Path::new(&rootfs_path));
        let use_overlay = self.overlay_rootfs || rootfs_format.is_immutable();
        let rootfs_read_only = self.rootfs_read_only || use_overlay;

        let mut cmdline = build_rootfs_command_line(
            self.verbose,
            self.console,
            rootfs_format,
            rootfs_read_only,
            use_overlay,
        );
        if self.network_tap.is_some() {
            cmdline.push_str(" hanzo.net=tap");
        } else if let Some(ref cidr) = self.guest_cidr {
            cmdline.push_str(&format!(" hanzo.guest_cidr={cidr}"));
        }
        cmdline.push(' ');
        cmdline.push_str(&auth::cmdline_arg(&token));
        boot_loader.set_command_line(&cmdline);

        let memory_bytes = self.memory_mb * 1024 * 1024;
        let config = VirtualMachineConfiguration::new(&boot_loader, self.cpus, memory_bytes);
        if self.nested_virt {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                config.set_nested_virt(true);
            }
            #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
            {
                bail!("--nested-virt is only supported on x86_64 Linux");
            }
        }
        #[cfg(target_os = "linux")]
        if self.pin_cpus {
            config.set_pin_cpus(true);
        }

        // No console named on the cmdline means no serial port needed:
        // skipping the device saves its probe during guest boot.
        let mut shown = None;
        if self.console || self.verbose {
            let serial_attachment = if self.console {
                FileHandleSerialAttachment::new(
                    std::io::stdin().as_raw_fd(),
                    std::io::stdout().as_raw_fd(),
                )
            } else {
                // The kernel echoes its command line, which holds the token,
                // so the console goes to the terminal through a filter.
                let console = redacted_console().context("opening the verbose console")?;
                let attachment = FileHandleSerialAttachment::new_write_only(console.as_raw_fd());
                shown = Some(console);
                attachment
            };
            let serial = VirtioConsoleSerialPort::new_with_attachment(&serial_attachment);
            config.set_serial_ports(&[serial]);
        }

        let nbd_attachment;
        let disk_attachment;
        let root_device = if let Some(ref uri) = self.nbd_uri {
            nbd_attachment = NbdAttachment::new(uri, 30.0, rootfs_read_only)
                .map_err(|e| anyhow::anyhow!("Failed to create NBD attachment: {}", e))?;
            VirtioBlockDevice::new(&nbd_attachment)
        } else if rootfs_read_only {
            disk_attachment = DiskImageAttachment::new(&rootfs_path, true).map_err(|e| {
                anyhow::anyhow!("Failed to create read-only rootfs attachment: {}", e)
            })?;
            VirtioBlockDevice::new(&disk_attachment)
        } else {
            let sync_mode = if self.sync_disk {
                DiskImageSynchronizationMode::Fsync
            } else {
                DiskImageSynchronizationMode::None
            };
            disk_attachment = DiskImageAttachment::new_with_options(
                &rootfs_path,
                false,
                DiskImageCachingMode::Cached,
                sync_mode,
            )
            .map_err(|e| anyhow::anyhow!("Failed to create disk attachment: {}", e))?;
            VirtioBlockDevice::new(&disk_attachment)
        };
        let mut extra_attachments = Vec::with_capacity(self.extra_disks.len());
        for d in &self.extra_disks {
            let att = if d.read_only && d.cache_mode == DiskCacheMode::Auto {
                DiskImageAttachment::new(&d.path, true)
            } else {
                let caching_mode = match d.cache_mode {
                    DiskCacheMode::Direct => DiskImageCachingMode::Uncached,
                    DiskCacheMode::Cached => DiskImageCachingMode::Cached,
                    DiskCacheMode::Auto => DiskImageCachingMode::Automatic,
                };
                DiskImageAttachment::new_with_options(
                    &d.path,
                    d.read_only,
                    caching_mode,
                    DiskImageSynchronizationMode::Fsync,
                )
            }
            .map_err(|e| anyhow::anyhow!("Failed to attach disk '{}': {}", d.path, e))?
            .with_sparse(d.discard);
            extra_attachments.push(att);
        }
        let extra_devices: Vec<VirtioBlockDevice> = extra_attachments
            .iter()
            .map(|att| VirtioBlockDevice::new(att))
            .collect();
        let mut storage_refs: Vec<&dyn StorageDevice> = Vec::with_capacity(1 + extra_devices.len());
        storage_refs.push(&root_device);
        for dev in &extra_devices {
            storage_refs.push(dev);
        }
        config.set_storage_devices(&storage_refs);

        if let Some(ref tap) = self.network_tap {
            #[cfg(target_os = "linux")]
            {
                let tap_attachment = TapNetworkAttachment::new(&tap.iface);
                let net_device = VirtioNetworkDevice::new_with_tap(&tap_attachment);
                let mac = tap
                    .mac
                    .map(MACAddress::from_bytes)
                    .unwrap_or_else(MACAddress::random_local);
                net_device.set_mac_address(&mac);
                config.set_network_devices(&[net_device]);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = tap;
                bail!("--net-tap is only supported on Linux");
            }
        } else if let Some(fd) = self.network_fd {
            let net_attachment = FileHandleNetworkAttachment::new(fd);
            let net_device = VirtioNetworkDevice::new_with_attachment(&net_attachment);
            net_device.set_mac_address(&MACAddress::random_local());
            config.set_network_devices(&[net_device]);
        }

        // Set up directory sharing devices (virtio-fs) and mount metadata
        let mut fs_devices: Vec<VirtioFileSystemDevice> = Vec::new();
        let mut mount_requests: Vec<MountRequest> = Vec::new();

        for (i, m) in self.mounts.iter().enumerate() {
            #[cfg(not(target_os = "linux"))]
            if vm_proto::volume::socket(&m.host_path).is_some() {
                bail!("vfs+unix: mounts require the native KVM backend");
            }
            let tag = format!("mount{}", i);
            let mut shared_dir = SharedDirectory::new(&m.host_path, m.read_only);
            if let Some(cache) = m.cache_mode {
                shared_dir = shared_dir.with_cache_mode(cache.as_str());
            }
            fs_devices.push(VirtioFileSystemDevice::new(&tag, &shared_dir));
            mount_requests.push(MountRequest {
                tag,
                guest_path: m.guest_path.clone(),
                read_only: m.read_only,
            });
        }

        if !fs_devices.is_empty() {
            config.set_directory_sharing_devices(&fs_devices);
        }

        if let Some(ref balloon) = self.balloon {
            config.set_memory_balloon_devices(&[VirtioMemoryBalloonDevice::with_options(
                balloon.size_bytes,
                balloon.deflate_on_oom,
                balloon.free_page_reporting,
            )]);
        }

        let socket_device = VirtioSocketDevice::new();
        config.set_socket_devices(&[socket_device]);

        config.set_entropy_devices(&[VirtioEntropyDevice::new()]);

        config
            .validate()
            .map_err(|e| anyhow::anyhow!("VM configuration invalid: {}", e))?;

        let has_pending_mounts = !mount_requests.is_empty();
        let base_gpu_env = gpu_plan.guest_env(None);

        Ok(Sandbox {
            vm: Arc::new(VirtualMachine::new(&config)),
            token,
            has_pending_mounts: AtomicBool::new(has_pending_mounts),
            mounts: Mutex::new(mount_requests),
            _console: shown,
            base_gpu_env,
            gpu_plan,
            gpu_bridge: Mutex::new(None),
            idle_vsock: Arc::new(Mutex::new(Vec::with_capacity(MAX_IDLE_VSOCK))),
            prewarming: Arc::new(AtomicBool::new(false)),
        })
    }
}

/// A fresh secret for one run. Failing to read entropy fails the build: a guest
/// is never started with a token anyone could guess.
fn new_token() -> Result<Token> {
    let mut token = [0u8; auth::TOKEN_LEN];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut urandom| urandom.read_exact(&mut token))
        .context("reading /dev/urandom for the guest token")?;
    Ok(token)
}

/// Present the run token on a fresh connection and wait for the guest to
/// accept it. Every connection to a guest goes through here, so a guest that
/// does not check the token is an error, not an open door.
fn admit(mut stream: TcpStream, token: &Token) -> Result<TcpStream> {
    const ANSWER: Duration = Duration::from_secs(10);
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(ANSWER))?;
    auth::authenticate(&mut stream, token).context("guest authentication")?;
    stream.set_read_timeout(None)?;
    Ok(stream)
}

/// A console for the guest that prints to this process's stderr with the run
/// token hidden. The returned end is what the machine writes to; a thread
/// copies what arrives, a line at a time, until every writer has closed.
fn redacted_console() -> Result<std::io::PipeWriter> {
    const LINE: u64 = 64 * 1024;
    let (reader, writer) = std::io::pipe()?;
    std::thread::Builder::new()
        .name("hanzo-vm-console".into())
        .spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut line = Vec::new();
            loop {
                line.clear();
                match (&mut reader).take(LINE).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = std::io::stderr().write_all(&auth::redact(&line));
                    }
                }
            }
        })?;
    Ok(writer)
}

/// Write `token` into the kernel command line of the snapshot in `dir`, which
/// is where a restore reads it from.
#[cfg(target_os = "linux")]
fn record_token(dir: &std::path::Path, token: &Token) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("config.json");
    let mut config: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .with_context(|| format!("parsing {}", path.display()))?;
    let cmdline = config["payload"]["cmdline"].as_str().unwrap_or("");
    config["payload"]["cmdline"] = auth::with_token(cmdline, token).into();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(config.to_string().as_bytes())?;
    Ok(())
}

/// How long a guest may keep cutting connections off before they are
/// answered, before the host stops asking. It does so to the oldest of its
/// unproven peers whenever a newer one arrives, so a host that is not alone
/// may need a few tries.
const DROPPED: Duration = Duration::from_secs(10);

/// Whether `err` is a connection the guest cut off before it answered, and
/// the guest has not been doing so for longer than [`DROPPED`]. `since` is
/// when it first did.
fn keep_trying(err: &anyhow::Error, since: &mut Option<std::time::Instant>) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(auth::dropped)
        && since.get_or_insert_with(std::time::Instant::now).elapsed() < DROPPED
}

const MAX_IDLE_VSOCK: usize = 16;

fn is_stale_vsock_io(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io_err| {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
            )
        })
}

// --- Sandbox ---

pub struct Sandbox {
    vm: Arc<VirtualMachine>,
    /// The write end of the verbose console's filter, kept open as long as
    /// the machine may write to it.
    _console: Option<std::io::PipeWriter>,
    /// This run's secret. It lives in this process and in the guest, nowhere else.
    token: Token,
    has_pending_mounts: AtomicBool,
    mounts: Mutex<Vec<MountRequest>>,
    /// Precomputed default GPU guest env (`guest_env(None)`) to avoid per-exec allocations.
    base_gpu_env: HashMap<String, String>,
    /// Resolved OS-native GPU plan for this sandbox.
    gpu_plan: GpuPlan,
    /// Active host-side vsock→loopback GPU bridge handle, if enabled.
    gpu_bridge: Mutex<Option<GpuBridgeHandle>>,
    /// Pool of warm, pre-authenticated guest control connections reused across
    /// continuous filesystem, probe, and keep-alive exec operations.
    idle_vsock: Arc<Mutex<Vec<TcpStream>>>,
    /// Prevents concurrent background vsock pre-warm threads from piling up.
    prewarming: Arc<AtomicBool>,
}

impl Sandbox {
    pub fn builder() -> VmConfigBuilder {
        VmConfigBuilder::new()
    }

    /// Restore a live memory+device snapshot from `dir` and resume execution.
    pub fn from_snapshot(dir: &std::path::Path) -> Result<Sandbox> {
        #[cfg(target_os = "linux")]
        {
            let cfg_bytes = std::fs::read(dir.join("config.json"))
                .with_context(|| format!("reading snapshot config.json in {}", dir.display()))?;
            let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_bytes)
                .with_context(|| format!("parsing snapshot config.json in {}", dir.display()))?;
            let cmdline = cfg_json
                .get("payload")
                .and_then(|p| p.get("cmdline"))
                .and_then(|c| c.as_str())
                .unwrap_or("");
            let token = auth::from_cmdline(cmdline).ok_or_else(|| {
                anyhow::anyhow!(
                    "snapshot config.json in {} is missing guest run token (hanzo.token)",
                    dir.display()
                )
            })?;
            let vm = VirtualMachine::from_snapshot(dir)
                .map_err(|e| anyhow::anyhow!("Failed to restore snapshot: {}", e))?;
            let gpu_plan =
                GpuPlan::disabled(detect_host_gpu_capability().hypervisor, GpuMode::None);
            let base_gpu_env = gpu_plan.guest_env(None);
            let mut sandbox = Sandbox {
                vm: Arc::new(vm),
                token,
                has_pending_mounts: AtomicBool::new(false),
                mounts: Mutex::new(Vec::new()),
                _console: None,
                base_gpu_env,
                gpu_plan,
                gpu_bridge: Mutex::new(None),
                idle_vsock: Arc::new(Mutex::new(Vec::with_capacity(MAX_IDLE_VSOCK))),
                prewarming: Arc::new(AtomicBool::new(false)),
            };
            // The snapshot's token is on disk and in every copy of it; this
            // run gets its own before anything else is asked of the guest.
            if let Err(e) = sandbox.rekey() {
                let _ = sandbox.stop();
                return Err(e);
            }
            Ok(sandbox)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = dir;
            bail!("cold snapshot restore is currently supported on Linux")
        }
    }

    /// Replace the guest's run token with a fresh one, over a connection that
    /// presents the old. Afterwards only the fresh one is accepted.
    #[cfg(target_os = "linux")]
    fn rekey(&mut self) -> Result<()> {
        let fresh = new_token()?;
        self.idle_vsock.lock().unwrap().clear();
        let mut stream = self.connect_vsock_fresh()?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        auth::rekey(&mut stream, &fresh).context("rotating the run token of a restored guest")?;
        let _ = stream.set_read_timeout(None);
        self.token = fresh;
        self.recycle_vsock(stream);
        Ok(())
    }

    pub fn gpu_plan(&self) -> &GpuPlan {
        &self.gpu_plan
    }

    /// Guest environment variables for this sandbox's resolved GPU plan.
    pub fn gpu_env(&self, http_gateway_ip: Option<std::net::Ipv4Addr>) -> HashMap<String, String> {
        self.gpu_plan.guest_env(http_gateway_ip)
    }

    fn merged_env(&self, caller_env: &HashMap<String, String>) -> HashMap<String, String> {
        if caller_env.is_empty() {
            return self.base_gpu_env.clone();
        }
        if self.base_gpu_env.is_empty() {
            return caller_env.clone();
        }
        let mut merged =
            HashMap::with_capacity(self.base_gpu_env.len().saturating_add(caller_env.len()));
        merged.extend(
            self.base_gpu_env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
        merged.extend(caller_env.iter().map(|(k, v)| (k.clone(), v.clone())));
        merged
    }

    pub fn start(&self) -> Result<()> {
        self.vm
            .start()
            .map_err(|e| anyhow::anyhow!("Failed to start VM: {}", e))?;
        if self.gpu_plan.uses_vsock_bridge() {
            match GpuBridgeHandle::start(&self.vm, &self.gpu_plan) {
                Ok(handle) => {
                    *self.gpu_bridge.lock().unwrap() = Some(handle);
                }
                Err(e) => {
                    let _ = self.vm.stop();
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        self.idle_vsock.lock().unwrap().clear();
        self.gpu_bridge.lock().unwrap().take();
        self.vm
            .stop()
            .map_err(|e| anyhow::anyhow!("Failed to stop VM: {}", e))
    }

    pub fn pause(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.vm
                .pause()
                .map_err(|e| anyhow::anyhow!("Failed to pause VM: {}", e))
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("pause is not implemented on this backend")
        }
    }

    pub fn resume(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.vm
                .resume()
                .map_err(|e| anyhow::anyhow!("Failed to resume VM: {}", e))
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("resume is not implemented on this backend")
        }
    }

    pub fn can_pause(&self) -> bool {
        self.vm.can_pause()
    }

    pub fn can_resume(&self) -> bool {
        self.vm.can_resume()
    }

    pub fn state(&self) -> VmState {
        self.vm.state()
    }

    /// The guest's exclusive vsock CID while it runs, on Linux: no other guest
    /// on the host holds it while the kernel vhost-vsock claim is active.
    pub fn guest_cid(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            self.vm.guest_cid()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub fn snapshot(&self, dir: &std::path::Path) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.vm
                .snapshot(dir)
                .map_err(|e| anyhow::anyhow!("Failed to snapshot VM: {}", e))?;
            // The guest's memory holds the token it holds now, which is not
            // the one the VMM was started with if the run was restored.
            record_token(dir, &self.token)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = dir;
            bail!("live memory snapshot is currently supported on Linux (use checkpoint for disk snapshots)")
        }
    }

    /// Block until the guest control server accepts vsock connections.
    /// Block until the guest's vsock server answers.
    ///
    /// `start` returns when the VMM is running, which is earlier than the
    /// guest is reachable — kernel and guest init still have to happen. A
    /// caller that announces readiness at `start` hands its own caller a race
    /// it cannot see, and the first request pays the whole wait.
    pub fn wait_ready(&self) -> Result<()> {
        let stream = self.connect_vsock_fresh()?;
        self.recycle_vsock(stream);
        self.schedule_prewarm();
        Ok(())
    }

    pub fn state_channel(&self) -> Receiver<VmState> {
        self.vm.state_channel()
    }

    /// Send pending mount requests over an established vsock connection.
    /// Fast-paths via `has_pending_mounts` (zero mutex lock after initialization).
    fn send_mount_requests(&self, writer: &mut impl Write, reader: &mut impl Read) -> Result<()> {
        if !self.has_pending_mounts.load(Ordering::Acquire) {
            return Ok(());
        }
        let mounts = {
            let mut guard = self.mounts.lock().unwrap();
            if guard.is_empty() {
                self.has_pending_mounts.store(false, Ordering::Release);
                return Ok(());
            }
            std::mem::take(&mut *guard)
        };
        self.has_pending_mounts.store(false, Ordering::Release);
        for req in &mounts {
            frame::send_bin(writer, frame::MOUNT_REQ, req).context("sending mount request")?;
            let (_msg_type, payload) = frame::read_frame(reader)
                .context("reading mount response")?
                .context("guest closed connection during mount init")?;
            let resp = match MountResponse::from_bin_bytes(&payload) {
                Ok(r) => r,
                Err(_) => {
                    bail!(
                        "guest does not support directory mounts. \
                         Run `hanzo-vm upgrade` and recreate the checkpoint to enable --mount."
                    );
                }
            };
            if !resp.ok {
                bail!(
                    "mount failed: {} -> {}: {}",
                    req.tag,
                    req.guest_path,
                    resp.error.unwrap_or_else(|| "unknown error".into())
                );
            }
        }
        Ok(())
    }

    /// Execute a single non-streaming request over a pooled authenticated vsock
    /// connection, returning the connection to `idle_vsock` on success and
    /// transparently dialing a fresh stream if an idle stream went stale.
    fn with_pooled_vsock<T>(&self, mut op: impl FnMut(&TcpStream) -> Result<T>) -> Result<T> {
        let (stream, from_pool) = self.acquire_vsock()?;
        let mut w = &stream;
        let mut r = &stream;
        if let Err(err) = self.send_mount_requests(&mut w, &mut r) {
            if from_pool && is_stale_vsock_io(&err) {
                let fresh = self.connect_vsock_fresh()?;
                let mut fw = &fresh;
                let mut fr = &fresh;
                self.send_mount_requests(&mut fw, &mut fr)?;
                let out = op(&fresh)?;
                self.recycle_vsock(fresh);
                return Ok(out);
            }
            return Err(err);
        }
        match op(&stream) {
            Ok(out) => {
                self.recycle_vsock(stream);
                Ok(out)
            }
            Err(err) if from_pool && is_stale_vsock_io(&err) => {
                let fresh = self.connect_vsock_fresh()?;
                let mut fw = &fresh;
                let mut fr = &fresh;
                self.send_mount_requests(&mut fw, &mut fr)?;
                let out = op(&fresh)?;
                self.recycle_vsock(fresh);
                Ok(out)
            }
            Err(err) => Err(err),
        }
    }

    /// Run a command non-interactively over vsock, streaming output to the
    /// provided writers. Returns the guest process exit code.
    pub fn exec(
        &self,
        argv: &[impl AsRef<str>],
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<i32> {
        self.exec_with_env(argv, &HashMap::new(), stdout, stderr)
    }

    pub fn exec_with_env(
        &self,
        argv: &[impl AsRef<str>],
        env: &HashMap<String, String>,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<i32> {
        self.exec_iter_with_env(argv.iter().map(AsRef::as_ref), env, stdout, stderr)
    }

    /// Zero-allocation iterator `exec`: encodes `EXEC_REQ` directly from `&str`
    /// items and `(base_gpu_env, env)` without allocating `Vec<String>` or cloning `HashMap`.
    pub fn exec_iter_with_env<'a, I>(
        &self,
        argv: I,
        env: &HashMap<String, String>,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<i32>
    where
        I: IntoIterator<Item = &'a str>,
        I::IntoIter: ExactSizeIterator + Clone,
    {
        let argv_iter = argv.into_iter();
        let mut req_frame = Vec::with_capacity(256);
        vm_proto::zap::encode_vsock_exec_frame_into(
            frame::EXEC_FLAG_NO_STDIN,
            0,
            argv_iter,
            &self.base_gpu_env,
            env,
            None,
            None,
            &mut req_frame,
        )
        .context("encoding exec request")?;

        let (mut stream, mut from_pool) = self.acquire_vsock()?;
        loop {
            let mut w = &stream;
            let mut r = &stream;
            if let Err(err) = self.send_mount_requests(&mut w, &mut r) {
                if from_pool && is_stale_vsock_io(&err) {
                    stream = self.connect_vsock_fresh()?;
                    from_pool = false;
                    continue;
                }
                return Err(err);
            }
            if let Err(err) = w
                .write_all(&req_frame)
                .and_then(|()| w.flush())
                .context("sending exec request")
            {
                if from_pool && is_stale_vsock_io(&err) {
                    stream = self.connect_vsock_fresh()?;
                    from_pool = false;
                    continue;
                }
                return Err(err);
            }

            let mut reader = BufReader::with_capacity(64 * 1024, &stream);
            let mut payload = Vec::with_capacity(8192);
            let mut first_frame = true;
            let mut exit_code = 0;
            let mut keep_alive = false;

            loop {
                match frame::read_zap_frame_into(&mut reader, frame::MAX_FRAME, &mut payload)
                    .context("reading vsock response")
                {
                    Ok(Some((frame::STDOUT, _, _))) => {
                        first_frame = false;
                        stdout.write_all(&payload)?;
                    }
                    Ok(Some((frame::STDERR, _, _))) => {
                        first_frame = false;
                        stderr.write_all(&payload)?;
                    }
                    Ok(Some((frame::EXIT, exit_flags, _))) => {
                        exit_code = frame::parse_exit_code(&payload).unwrap_or(0);
                        keep_alive = (exit_flags & frame::EXIT_FLAG_KEEPALIVE) != 0
                            && reader.buffer().is_empty();
                        break;
                    }
                    Ok(Some((frame::ERROR, _, _))) => {
                        let msg = String::from_utf8_lossy(&payload);
                        write!(stderr, "guest error: {}", msg)?;
                        exit_code = 1;
                        break;
                    }
                    Ok(Some(_)) => {
                        first_frame = false;
                    }
                    Ok(None) if first_frame && from_pool => {
                        drop(reader);
                        stream = self.connect_vsock_fresh()?;
                        from_pool = false;
                        exit_code = i32::MIN;
                        break;
                    }
                    Ok(None) => break,
                    Err(err) if first_frame && from_pool && is_stale_vsock_io(&err) => {
                        drop(reader);
                        stream = self.connect_vsock_fresh()?;
                        from_pool = false;
                        exit_code = i32::MIN;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }

            if exit_code == i32::MIN && !from_pool {
                continue;
            }

            if keep_alive {
                self.recycle_vsock(stream);
            } else {
                drop(stream);
                self.schedule_prewarm();
            }
            return Ok(exit_code);
        }
    }

    /// Ask the guest's platform for a report over `bind`.
    ///
    /// The 64 bytes are what a verifier will check the report's caller field
    /// against — [`Measurement::bind`](vm_measure::Measurement::bind). A guest
    /// on ordinary hardware answers `none`, which is an answer: nothing here
    /// will sign for a measurement.
    ///
    /// The read is bounded because a guest that predates this request drops
    /// the frame in silence, and a caller must not wait out a vm's whole life
    /// on a question it was never able to hear.
    pub fn attest(&self, bind: &[u8; 64]) -> Result<vm_measure::attest::Status> {
        self.with_pooled_vsock(|stream| {
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut writer = stream;
            let mut reader = stream;
            frame::write_frame(&mut writer, frame::ATTEST_REQ, bind)?;
            match frame::read_frame(&mut reader).context("reading attest response")? {
                Some((frame::ATTEST_RESP, payload)) => {
                    let (platform, report) = frame::decode_attest_status(&payload)
                        .context("reading the guest's attestation status")?;
                    Ok(vm_measure::attest::Status { platform, report })
                }
                Some((frame::ERROR, payload)) => bail!("{}", String::from_utf8_lossy(&payload)),
                Some((other, _)) => bail!("unexpected frame type 0x{other:02x} in attest response"),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest closed connection during attest",
                )
                .into()),
            }
        })
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let req = ReadFileRequest {
            path: path.to_string(),
        };
        self.with_pooled_vsock(|stream| {
            let mut writer = stream;
            let mut reader = stream;
            frame::send_bin(&mut writer, frame::READ_FILE_REQ, &req)?;
            match frame::read_frame(&mut reader).context("reading read_file response")? {
                Some((frame::READ_FILE_RESP, payload)) => Ok(payload),
                Some((frame::ERROR, payload)) => {
                    bail!("{}", String::from_utf8_lossy(&payload));
                }
                Some((other, _)) => {
                    bail!(
                        "unexpected frame type 0x{:02x} in read_file response",
                        other
                    );
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest closed connection during read_file",
                )
                .into()),
            }
        })
    }

    pub fn write_file(&self, path: &str, content: &[u8]) -> Result<()> {
        let req = WriteFileRequest {
            path: path.to_string(),
            len: content.len() as u64,
        };
        self.with_pooled_vsock(|stream| {
            let mut writer = stream;
            let mut reader = stream;
            frame::send_bin(&mut writer, frame::WRITE_FILE_REQ, &req)?;
            frame::write_frame(&mut writer, frame::WRITE_FILE_DATA, content)?;

            let (_msg_type, payload) = frame::read_frame(&mut reader)
                .context("reading write_file response")?
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "guest closed connection during write_file",
                    )
                })?;

            let resp = WriteFileResponse::from_bin_bytes(&payload)
                .context("parsing write_file response")?;

            if !resp.ok {
                bail!(
                    "write_file failed: {}",
                    resp.error.unwrap_or_else(|| "unknown error".into())
                );
            }

            Ok(())
        })
    }

    /// Send a request and expect FS_OK_RESP or ERROR. Used by void fs ops.
    fn void_fs_op(&self, req_frame: u8, req: &impl frame::BinCodec) -> Result<()> {
        self.with_pooled_vsock(|stream| {
            let mut writer = stream;
            let mut reader = stream;
            frame::send_bin(&mut writer, req_frame, req)?;

            match frame::read_frame(&mut reader).context("reading fs op response")? {
                Some((frame::FS_OK_RESP, payload)) => {
                    let resp =
                        FsOkResponse::from_bin_bytes(&payload).context("parsing fs ok response")?;
                    if !resp.ok {
                        bail!("{}", resp.error.unwrap_or_else(|| "unknown error".into()));
                    }
                    Ok(())
                }
                Some((frame::ERROR, payload)) => {
                    bail!("{}", String::from_utf8_lossy(&payload));
                }
                Some((other, _)) => {
                    bail!("unexpected frame type 0x{:02x}", other);
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest closed connection",
                )
                .into()),
            }
        })
    }

    pub fn mkdir(&self, path: &str, recursive: bool) -> Result<()> {
        self.void_fs_op(
            frame::MKDIR_REQ,
            &MkdirRequest {
                path: path.to_string(),
                recursive,
            },
        )
    }

    /// Download a URL into the sandbox. Streams progress via the callback.
    pub fn download(
        &self,
        url: &str,
        path: &str,
        extract: bool,
        strip_components: u32,
        on_progress: impl Fn(vm_proto::DownloadProgress),
    ) -> Result<()> {
        let req = vm_proto::DownloadRequest {
            url: url.to_string(),
            path: path.to_string(),
            extract,
            strip_components,
        };
        let (stream, _) = self.acquire_vsock()?;
        let mut writer = &stream;
        let mut reader = &stream;
        self.send_mount_requests(&mut writer, &mut reader)?;
        frame::send_bin(&mut writer, frame::DOWNLOAD_REQ, &req)?;

        // Read progress frames until FS_OK_RESP or ERROR
        loop {
            match frame::read_frame(&mut reader)? {
                Some((frame::DOWNLOAD_PROGRESS, payload)) => {
                    if let Ok(progress) = vm_proto::DownloadProgress::from_bin_bytes(&payload) {
                        on_progress(progress);
                    }
                }
                Some((frame::FS_OK_RESP, payload)) => {
                    let resp = FsOkResponse::from_bin_bytes(&payload)?;
                    if !resp.ok {
                        bail!("{}", resp.error.unwrap_or_else(|| "download failed".into()));
                    }
                    self.recycle_vsock(stream);
                    return Ok(());
                }
                Some((frame::ERROR, payload)) => {
                    self.recycle_vsock(stream);
                    bail!("{}", String::from_utf8_lossy(&payload));
                }
                Some((other, _)) => {
                    bail!("unexpected frame 0x{:02x} during download", other);
                }
                None => bail!("connection closed during download"),
            }
        }
    }

    pub fn read_dir(&self, path: &str) -> Result<ReadDirResponse> {
        let req = ReadDirRequest {
            path: path.to_string(),
        };
        self.with_pooled_vsock(|stream| {
            let mut writer = stream;
            let mut reader = stream;
            frame::send_bin(&mut writer, frame::READ_DIR_REQ, &req)?;

            match frame::read_frame(&mut reader).context("reading read_dir response")? {
                Some((frame::READ_DIR_RESP, payload)) => {
                    Ok(ReadDirResponse::from_bin_bytes(&payload)
                        .context("parsing read_dir response")?)
                }
                Some((frame::ERROR, payload)) => {
                    bail!("{}", String::from_utf8_lossy(&payload));
                }
                Some((other, _)) => {
                    bail!("unexpected frame type 0x{:02x} in read_dir response", other);
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest closed connection during read_dir",
                )
                .into()),
            }
        })
    }

    pub fn stat(&self, path: &str) -> Result<StatResponse> {
        let req = StatRequest {
            path: path.to_string(),
        };
        self.with_pooled_vsock(|stream| {
            let mut writer = stream;
            let mut reader = stream;
            frame::send_bin(&mut writer, frame::STAT_REQ, &req)?;

            match frame::read_frame(&mut reader).context("reading stat response")? {
                Some((frame::STAT_RESP, payload)) => {
                    Ok(StatResponse::from_bin_bytes(&payload).context("parsing stat response")?)
                }
                Some((frame::ERROR, payload)) => {
                    bail!("{}", String::from_utf8_lossy(&payload));
                }
                Some((other, _)) => {
                    bail!("unexpected frame type 0x{:02x} in stat response", other);
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "guest closed connection during stat",
                )
                .into()),
            }
        })
    }

    pub fn remove(&self, path: &str, recursive: bool) -> Result<()> {
        self.void_fs_op(
            frame::REMOVE_REQ,
            &RemoveRequest {
                path: path.to_string(),
                recursive,
            },
        )
    }

    /// Discard overlay changes for a file: removes it from the upper dir,
    /// revealing the original host version from the lower layer.
    pub fn discard_overlay(&self, path: &str) -> Result<()> {
        self.void_fs_op(
            frame::DISCARD_REQ,
            &DiscardRequest {
                path: path.to_string(),
            },
        )
    }

    pub fn rename(&self, old_path: &str, new_path: &str) -> Result<()> {
        self.void_fs_op(
            frame::RENAME_REQ,
            &RenameRequest {
                old_path: old_path.to_string(),
                new_path: new_path.to_string(),
            },
        )
    }

    pub fn copy(&self, src: &str, dst: &str, recursive: bool) -> Result<()> {
        self.void_fs_op(
            frame::COPY_REQ,
            &CopyRequest {
                src: src.to_string(),
                dst: dst.to_string(),
                recursive,
            },
        )
    }

    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        self.void_fs_op(
            frame::CHMOD_REQ,
            &ChmodRequest {
                path: path.to_string(),
                mode,
            },
        )
    }

    /// Open a vsock connection for streaming exec. Returns the raw stream
    /// after sending mounts + ExecRequest. Caller manages I/O (reads
    /// STDOUT/STDERR/EXIT frames, writes STDIN/KILL frames).
    pub fn open_exec(
        &self,
        argv: &[impl AsRef<str>],
        env: &HashMap<String, String>,
        cwd: Option<&str>,
    ) -> Result<TcpStream> {
        self.open_exec_iter(argv.iter().map(AsRef::as_ref), env, cwd)
    }

    /// Zero-allocation iterator `open_exec`: streams `EXEC_REQ` directly from `&str` slices.
    pub fn open_exec_iter<'a, I>(
        &self,
        argv: I,
        env: &HashMap<String, String>,
        cwd: Option<&str>,
    ) -> Result<TcpStream>
    where
        I: IntoIterator<Item = &'a str>,
        I::IntoIter: ExactSizeIterator,
    {
        let stream = self.connect_vsock_single_use()?;
        let mut writer = &stream;
        let mut reader = &stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let mut req_frame = Vec::with_capacity(256);
        vm_proto::zap::encode_vsock_exec_frame_into(
            0,
            0,
            argv,
            &self.base_gpu_env,
            env,
            None,
            cwd,
            &mut req_frame,
        )?;
        writer.write_all(&req_frame)?;
        writer.flush()?;

        Ok(stream)
    }

    /// Open a vsock connection for an interactive shell with PTY support.
    /// Like `open_exec` but with `tty=true`. Returns the raw stream after
    /// sending mounts + ExecRequest. Caller manages I/O using the binary
    /// frame protocol (STDIN/STDOUT/RESIZE/EXIT frames).
    pub fn open_shell(
        &self,
        argv: &[impl AsRef<str>],
        env: &HashMap<String, String>,
        rows: u16,
        cols: u16,
    ) -> Result<TcpStream> {
        self.open_shell_with_cwd(argv, env, rows, cols, None)
    }

    pub fn open_shell_with_cwd(
        &self,
        argv: &[impl AsRef<str>],
        env: &HashMap<String, String>,
        rows: u16,
        cols: u16,
        cwd: Option<&str>,
    ) -> Result<TcpStream> {
        let stream = self.connect_vsock_single_use()?;
        let mut writer = &stream;
        let mut reader = &stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = ExecRequest {
            argv: argv.iter().map(|s| s.as_ref().to_string()).collect(),
            env: self.merged_env(env),
            tty: Some(true),
            rows: Some(rows),
            cols: Some(cols),
            cwd: cwd.map(|s| s.to_string()),
        };
        frame::send_bin(&mut writer, frame::EXEC_REQ, &req)?;

        Ok(stream)
    }

    /// Open a vsock connection for file watching. Returns a stream that
    /// emits WATCH_EVENT frames until the connection is closed.
    pub fn open_watch(&self, path: &str, recursive: bool) -> Result<TcpStream> {
        let stream = self.connect_vsock_single_use()?;
        let mut writer = &stream;
        let mut reader = &stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = WatchRequest {
            path: path.to_string(),
            recursive,
        };
        frame::send_bin(&mut writer, frame::WATCH_REQ, &req)?;

        Ok(stream)
    }

    /// Run an interactive shell session with PTY support.
    /// Puts the host terminal in raw mode, relays I/O bidirectionally over
    /// vsock, and handles SIGWINCH for window resize.
    /// Returns the guest process exit code.
    pub fn shell(&self, argv: &[impl AsRef<str>], env: &HashMap<String, String>) -> Result<i32> {
        let stdin_fd = std::io::stdin().as_raw_fd();
        let (rows, cols) = terminal::terminal_size(stdin_fd);

        let stream = self.connect_vsock_single_use()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        // Mount phase (sync, before raw mode)
        self.send_mount_requests(&mut writer, &mut reader)?;

        // Send ExecRequest with tty=true
        let req = ExecRequest {
            argv: argv.iter().map(|s| s.as_ref().to_string()).collect(),
            env: self.merged_env(env),
            tty: Some(true),
            rows: Some(rows),
            cols: Some(cols),
            cwd: None,
        };
        frame::send_bin(&mut writer, frame::EXEC_REQ, &req)?;

        // Enter raw mode - TerminalState restores on drop
        let _raw_guard = terminal::TerminalState::enter_raw_mode(stdin_fd);

        // Set up kqueue-based stdin relay (zero-latency I/O multiplexing)
        let (relay, shutdown_signal) =
            terminal::StdinRelay::new(stdin_fd).expect("failed to init stdin relay");

        let exit_code = Arc::new(Mutex::new(0i32));

        // Thread A: stdin → vsock (kqueue blocks until data/resize/shutdown)
        let mut vsock_writer = writer.try_clone()?;
        let stdin_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match relay.wait() {
                    terminal::StdinEvent::Ready => {
                        let n = terminal::read_raw(stdin_fd, &mut buf);
                        if n == 0 {
                            break;
                        }
                        if frame::write_frame(&mut vsock_writer, frame::STDIN, &buf[..n]).is_err() {
                            break;
                        }
                    }
                    terminal::StdinEvent::Resize => {
                        let (rows, cols) = terminal::terminal_size(stdin_fd);
                        let payload = frame::resize_payload(rows, cols);
                        if frame::write_frame(&mut vsock_writer, frame::RESIZE, &payload).is_err() {
                            break;
                        }
                    }
                    terminal::StdinEvent::Shutdown => break,
                }
            }
        });

        // Thread B: vsock -> stdout (read binary frames, write raw output)
        // Uses BufWriter + deferred flush to batch rapid TUI updates into
        // fewer terminal writes, preventing visible tearing/flickering.
        let exit_code_b = exit_code.clone();
        let vsock_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut stdout = BufWriter::new(std::io::stdout());
            loop {
                match frame::read_frame(&mut reader) {
                    Ok(Some((frame::STDOUT, payload))) => {
                        let _ = stdout.write_all(&payload);
                        // Only flush to the terminal when no more data is
                        // already buffered from the vsock. This batches
                        // rapid sequential messages (e.g. a full TUI
                        // screen redraw) into a single terminal write.
                        if reader.buffer().is_empty() {
                            let _ = stdout.flush();
                        }
                    }
                    Ok(Some((frame::EXIT, payload))) => {
                        let _ = stdout.flush();
                        *exit_code_b.lock().unwrap() =
                            frame::parse_exit_code(&payload).unwrap_or(0);
                        break;
                    }
                    Ok(Some((frame::ERROR, payload))) => {
                        let _ = stdout.flush();
                        let msg = String::from_utf8_lossy(&payload);
                        let _ = std::io::stderr()
                            .write_all(format!("guest error: {}\r\n", msg).as_bytes());
                        *exit_code_b.lock().unwrap() = 1;
                        break;
                    }
                    Ok(Some(_)) => {} // unknown type, skip
                    Ok(None) | Err(_) => break,
                }
            }
            let _ = stdout.flush();
            shutdown_signal.signal();
        });

        // Wait for threads
        let _ = vsock_thread.join();
        let _ = stdin_thread.join();

        // Terminal restored by _raw_guard drop
        // SIGWINCH restored by StdinRelay drop
        let code = *exit_code.lock().unwrap();
        Ok(code)
    }

    /// Start port forwarding proxies. Returns a handle that stops all
    /// listeners when dropped.
    pub fn start_port_forwarding(&self, forwards: &[PortMapping]) -> Result<PortForwardHandle> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut listeners = Vec::new();

        for mapping in forwards {
            let addr: std::net::SocketAddr = format!("127.0.0.1:{}", mapping.host_port)
                .parse()
                .with_context(|| format!("Invalid port {}", mapping.host_port))?;
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .with_context(|| {
                format!("Failed to create socket for port {}", mapping.host_port)
            })?;
            socket.set_reuse_address(true)?;
            socket
                .bind(&addr.into())
                .with_context(|| format!("Failed to bind port {}", mapping.host_port))?;
            socket
                .listen(128)
                .with_context(|| format!("Failed to listen on port {}", mapping.host_port))?;
            socket.set_nonblocking(true)?;
            let tcp_listener: TcpListener = socket.into();

            let guest_port = mapping.guest_port;
            let vm = Arc::clone(&self.vm);
            let token = self.token;
            let stop_flag = stop.clone();

            eprintln!(
                "hanzo-vm: forwarding 127.0.0.1:{} -> guest:{}",
                mapping.host_port, mapping.guest_port
            );

            let handle = std::thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match tcp_listener.accept() {
                        Ok((tcp_stream, _)) => {
                            // macOS accept() inherits non-blocking from the
                            // listener — force blocking for the relay.
                            let _ = tcp_stream.set_nonblocking(false);
                            let vm = Arc::clone(&vm);
                            std::thread::spawn(move || {
                                if let Err(e) =
                                    handle_forward_connection(tcp_stream, &vm, &token, guest_port)
                                {
                                    tracing::debug!("port forward error: {}", e);
                                }
                            });
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(e) => {
                            if !stop_flag.load(Ordering::Relaxed) {
                                tracing::debug!("accept error on port forward listener: {}", e);
                            }
                            break;
                        }
                    }
                }
            });

            listeners.push(handle);
        }

        Ok(PortForwardHandle {
            stop,
            threads: listeners,
        })
    }

    /// Open a raw bidirectional stream to a TCP port listening inside the guest.
    ///
    /// Unlike [`start_port_forwarding`](Self::start_port_forwarding), this does
    /// not bind a host listener. It completes the vsock forward handshake and
    /// hands back the connected stream directly, so callers can bridge a guest
    /// service to an arbitrary transport (e.g. a tunnel) without a local port.
    /// The returned stream talks to `127.0.0.1:guest_port` inside the guest and
    /// works whether or not networking (`--allow-net`) is enabled.
    pub fn connect_forward(&self, guest_port: u16) -> Result<TcpStream> {
        open_forward_stream(&self.vm, &self.token, guest_port)
    }

    /// How long a guest gets to answer its first connection.
    ///
    /// It is a WALL CLOCK, not a count of attempts. The budget used to be a
    /// thousand tries — a hundred at 1 ms then nine hundred at 10 ms, so about
    /// nine seconds — and a guest boots in a quarter of one on an idle
    /// machine. On a machine under real load it does not: at a load average
    /// past a hundred, the same guest took longer than the budget, and the
    /// error blamed the refusal that was still being retried rather than the
    /// wait that ran out. A minute is past the point where waiting longer
    /// tells anyone anything.
    const REACHABLE: Duration = Duration::from_secs(60);

    fn acquire_vsock(&self) -> Result<(TcpStream, bool)> {
        if let Some(stream) = self.idle_vsock.lock().unwrap().pop() {
            return Ok((stream, true));
        }
        Ok((self.connect_vsock_fresh()?, false))
    }

    fn connect_vsock_single_use(&self) -> Result<TcpStream> {
        let (stream, _) = self.acquire_vsock()?;
        self.schedule_prewarm();
        Ok(stream)
    }

    fn recycle_vsock(&self, stream: TcpStream) {
        let _ = stream.set_read_timeout(None);
        let mut pool = self.idle_vsock.lock().unwrap();
        if pool.len() < MAX_IDLE_VSOCK {
            pool.push(stream);
        }
    }

    /// Pre-warm one replacement authenticated vsock connection in the background
    /// whenever the pool runs empty so the next continuous operation skips
    /// connect + auth latency completely.
    fn schedule_prewarm(&self) {
        if self.has_pending_mounts.load(Ordering::Acquire) || self.vm.state() != VmState::Running {
            return;
        }
        if !self.idle_vsock.lock().unwrap().is_empty() {
            return;
        }
        if self.prewarming.swap(true, Ordering::AcqRel) {
            return;
        }
        let vm = Arc::clone(&self.vm);
        let token = self.token;
        let pool = Arc::clone(&self.idle_vsock);
        let prewarming = Arc::clone(&self.prewarming);
        let _ = std::thread::Builder::new()
            .name("hanzo-vsock-prewarm".into())
            .spawn(move || {
                if vm.state() == VmState::Running {
                    if let Ok(s) = vm.connect_to_vsock_port_timeout(VSOCK_PORT, 50) {
                        if let Ok(authed) = admit(s, &token) {
                            let mut g = pool.lock().unwrap();
                            if g.len() < MAX_IDLE_VSOCK && vm.state() == VmState::Running {
                                g.push(authed);
                            }
                        }
                    }
                }
                prewarming.store(false, Ordering::Release);
            });
    }

    fn connect_vsock_fresh(&self) -> Result<TcpStream> {
        let state_rx = self.vm.state_channel();
        let start = std::time::Instant::now();
        let mut last: String;
        let mut cut_off = None;
        loop {
            // Check if VM died (e.g. guest mount failure -> reboot POWER_OFF)
            if let Ok(state) = state_rx.try_recv() {
                match state {
                    VmState::Stopped => {
                        bail!("VM stopped during startup - check boot output above for errors")
                    }
                    VmState::Error => bail!("VM encountered an error during startup"),
                    _ => {}
                }
            }
            let waited = start.elapsed();
            let (timeout_ms, sleep_dur) = if waited < Duration::from_millis(50) {
                (3, Duration::from_micros(200))
            } else if waited < Duration::from_millis(250) {
                (5, Duration::from_micros(500))
            } else if waited < Duration::from_millis(1000) {
                (20, Duration::from_millis(2))
            } else {
                (100, Duration::from_millis(10))
            };
            match self
                .vm
                .connect_to_vsock_port_timeout(VSOCK_PORT, timeout_ms)
            {
                Ok(s) => match admit(s, &self.token) {
                    Err(e) if keep_trying(&e, &mut cut_off) => last = format!("{e:#}"),
                    done => return done,
                },
                Err(e) => last = e.to_string(),
            }
            if waited >= Self::REACHABLE {
                bail!(
                    "guest did not answer in {}s (last: {last})",
                    Self::REACHABLE.as_secs()
                );
            }
            tracing::debug!("vsock connect failed after {waited:?}: {last}");
            std::thread::sleep(sleep_dur);
        }
    }
}

// --- Port forwarding ---

/// Handle returned by `start_port_forwarding`. Signals all listener threads
/// to stop and joins them when dropped.
pub struct PortForwardHandle {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for PortForwardHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

fn handle_forward_connection(
    tcp_stream: TcpStream,
    vm: &VirtualMachine,
    token: &Token,
    guest_port: u16,
) -> Result<()> {
    let vsock_stream = open_forward_stream(vm, token, guest_port)?;
    // Bidirectional relay between TCP and vsock
    relay(tcp_stream, vsock_stream);
    Ok(())
}

/// Open a vsock forward channel to a TCP port inside the guest and complete
/// the forward handshake, returning the connected stream. The stream is a raw
/// bidirectional pipe to `127.0.0.1:guest_port` inside the guest.
fn open_forward_stream(vm: &VirtualMachine, token: &Token, guest_port: u16) -> Result<TcpStream> {
    let mut cut_off = None;
    let mut vsock_stream = loop {
        let vsock_stream = vm
            .connect_to_vsock_port(VSOCK_PORT_FORWARD)
            .map_err(|e| anyhow::anyhow!("vsock connect for port forward: {}", e))?;
        match admit(vsock_stream, token) {
            Err(e) if keep_trying(&e, &mut cut_off) => {
                std::thread::sleep(Duration::from_millis(2));
            }
            done => break done?,
        }
    };

    // Send forward request
    let req = ForwardRequest { port: guest_port };
    frame::send_bin(&mut vsock_stream, frame::FWD_REQ, &req)?;

    // Read response frame
    let (_msg_type, payload) = frame::read_frame(&mut vsock_stream)
        .context("reading forward response")?
        .context("guest closed connection during forward handshake")?;
    let resp = ForwardResponse::from_bin_bytes(&payload).context("parsing forward response")?;

    if resp.status != "ok" {
        bail!(
            "guest refused forward: {}",
            resp.message.unwrap_or_default()
        );
    }

    Ok(vsock_stream)
}

fn relay(a: TcpStream, b: TcpStream) {
    let mut a_read = a.try_clone().expect("clone tcp stream");
    let mut b_write = b.try_clone().expect("clone vsock stream");
    let mut b_read = b;
    let mut a_write = a;

    let t1 = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a_read, &mut b_write);
        let _ = b_write.shutdown(Shutdown::Write);
    });
    let t2 = std::thread::spawn(move || {
        let _ = std::io::copy(&mut b_read, &mut a_write);
        let _ = a_write.shutdown(Shutdown::Write);
    });
    let _ = t1.join();
    let _ = t2.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balloon_config_defaults_enable_free_page_reporting_and_deflate_on_oom() {
        let cfg = BalloonConfig::default();
        assert_eq!(cfg.size_bytes, 0);
        assert!(cfg.deflate_on_oom);
        assert!(cfg.free_page_reporting);
    }

    #[test]
    fn mount_cache_mode_strings_roundtrip() {
        assert_eq!(MountCacheMode::Auto.as_str(), "auto");
        assert_eq!(MountCacheMode::Never.as_str(), "never");
        assert_eq!(MountCacheMode::Always.as_str(), "always");
    }

    #[test]
    fn detect_rootfs_fstype_identifies_squashfs_erofs_and_ext4() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vm-fstype-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sqsh = dir.join("root.sqsh");
        std::fs::write(&sqsh, b"hsqs\x00\x00\x00\x00").unwrap();
        assert_eq!(detect_rootfs_fstype(&sqsh), RootfsFormat::Squashfs);
        assert_eq!(RootfsFormat::Squashfs.as_str(), "squashfs");

        let erofs = dir.join("root.erofs");
        let mut buf = vec![0u8; 2048];
        buf[1024..1028].copy_from_slice(&[0xe2, 0xe1, 0xf5, 0xe0]);
        std::fs::write(&erofs, &buf).unwrap();
        assert_eq!(detect_rootfs_fstype(&erofs), RootfsFormat::Erofs);
        assert_eq!(RootfsFormat::Erofs.as_str(), "erofs");

        let ext4 = dir.join("root.ext4");
        let mut f = std::fs::File::create(&ext4).unwrap();
        f.write_all(&vec![0u8; 2048]).unwrap();
        assert_eq!(detect_rootfs_fstype(&ext4), RootfsFormat::Ext4);
        assert_eq!(RootfsFormat::Ext4.as_str(), "ext4");

        // Missing or short files fall back to ext4.
        assert_eq!(
            detect_rootfs_fstype(&dir.join("missing")),
            RootfsFormat::Ext4
        );
        let short = dir.join("short");
        std::fs::write(&short, b"ab").unwrap();
        assert_eq!(detect_rootfs_fstype(&short), RootfsFormat::Ext4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn command_line_handles_immutable_and_overlay_rootfs() {
        let rw = build_rootfs_command_line(false, false, RootfsFormat::Ext4, false, false);
        assert!(rw.contains("root=/dev/vda rw rootfstype=ext4"));
        assert!(!rw.contains("hanzo.overlay=tmpfs"));

        let ro_ext4 = build_rootfs_command_line(false, false, RootfsFormat::Ext4, true, false);
        assert!(ro_ext4.contains("root=/dev/vda ro rootfstype=ext4"));
        assert!(!ro_ext4.contains("hanzo.overlay=tmpfs"));

        let ov_ext4 = build_rootfs_command_line(false, false, RootfsFormat::Ext4, false, true);
        assert!(ov_ext4.contains("root=/dev/vda ro rootfstype=ext4"));
        assert!(ov_ext4.contains("hanzo.overlay=tmpfs"));

        let sqsh = build_rootfs_command_line(false, false, RootfsFormat::Squashfs, false, false);
        assert!(sqsh.contains("root=/dev/vda ro rootfstype=squashfs"));
        assert!(sqsh.contains("hanzo.overlay=tmpfs"));

        let erofs = build_rootfs_command_line(false, true, RootfsFormat::Erofs, false, false);
        assert!(erofs.contains("root=/dev/vda ro rootfstype=erofs"));
        assert!(erofs.contains("hanzo.overlay=tmpfs"));

        let builder = Sandbox::builder().overlay_rootfs(true);
        assert!(builder.overlay_rootfs);
    }
}
