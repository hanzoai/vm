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

use vm_proto::auth::{self, Token};
use vm_proto::net::Net;
use vm_proto::{
    frame, ChmodRequest, CopyRequest, DiscardRequest, ExecRequest, ForwardRequest, ForwardResponse,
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
/// A guest attached to a TAP is told its address on the same line
/// (`hanzo.net=`, see [`vm_proto::net`]): where the guest is on the network is
/// part of what it is.
///
/// It is a function, not a literal inside the builder, because the command
/// line is part of what a guest IS: a measurement has to state the same string
/// the hypervisor is handed, and two spellings of it would be two guests.
pub fn command_line(verbose: bool, console: bool, net: Option<&Net>) -> String {
    let base = "root=/dev/vda rw init=/usr/bin/vm-guest mitigations=off printk.time=1";
    let line = if verbose {
        format!("console={} {}", CONSOLE_DEVICE, base)
    } else if console {
        format!("console={} {} quiet", CONSOLE_DEVICE, base)
    } else {
        format!("{} quiet", base)
    };
    match net {
        Some(net) => format!("{line} {}", net.arg()),
        None => line,
    }
}

// --- Mount types ---

#[derive(Debug, Clone)]
pub struct MountConfig {
    pub host_path: String,
    pub guest_path: String,
    pub read_only: bool,
}

/// A pre-created persistent TAP that is the guest's only NIC.
///
/// The interface exists before the run and is owned by the user running it
/// (`ip tuntap add dev IFACE mode tap user USER`); attaching it takes no
/// privilege. The guest's NIC has exactly `mac`, and `net` is what the guest
/// is told to configure on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tap {
    pub iface: String,
    pub mac: [u8; 6],
    pub net: Net,
}

/// An extra disk after the root disk, in the order it is attached: the guest
/// sees `/dev/vdb`, `/dev/vdc`, and so on. It is written in place, never
/// copied, and nothing deletes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub path: String,
    pub read_only: bool,
}

// --- VmConfigBuilder ---

pub struct VmConfigBuilder {
    kernel: Option<String>,
    rootfs: Option<String>,
    initrd: Option<String>,
    cpus: usize,
    memory_mb: u64,
    console: bool,
    verbose: bool,
    network_fd: Option<i32>,
    nbd_uri: Option<String>,
    mounts: Vec<MountConfig>,
    sync_disk: bool,
    tap: Option<Tap>,
    disks: Vec<Disk>,
}

impl VmConfigBuilder {
    pub(crate) fn new() -> Self {
        VmConfigBuilder {
            kernel: None,
            rootfs: None,
            initrd: None,
            cpus: 2,
            memory_mb: 2048,
            console: true,
            verbose: false,
            network_fd: None,
            nbd_uri: None,
            mounts: Vec::new(),
            sync_disk: true,
            tap: None,
            disks: Vec::new(),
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

    pub fn memory_mb(mut self, mb: u64) -> Self {
        self.memory_mb = mb;
        self
    }

    /// Attach a network device via a socketpair fd for proxy-based networking.
    pub fn network_fd(mut self, fd: i32) -> Self {
        self.network_fd = Some(fd);
        self
    }

    /// Attach the guest's only NIC to a pre-created TAP, on the LAN the TAP is on.
    pub fn tap(mut self, tap: Tap) -> Self {
        self.tap = Some(tap);
        self
    }

    /// Attach an extra disk after the root disk and any attached before it.
    pub fn attach(mut self, disk: Disk) -> Self {
        self.disks.push(disk);
        self
    }

    /// Use an NBD server for the root disk instead of a direct disk image.
    pub fn nbd_uri(mut self, uri: impl Into<String>) -> Self {
        self.nbd_uri = Some(uri.into());
        self
    }

    /// Add a host directory mount (virtio-fs).
    pub fn mount(mut self, config: MountConfig) -> Self {
        self.mounts.push(config);
        self
    }

    pub fn build(self) -> Result<Sandbox> {
        let kernel_path = self.kernel.context("kernel path is required")?;
        let rootfs_path = self.rootfs.context("rootfs path is required")?;

        if !VirtualMachine::supported() {
            bail!("Virtualization is not supported on this machine");
        }

        let boot_loader = LinuxBootLoader::new_with_kernel(&kernel_path);
        if let Some(ref initrd) = self.initrd {
            boot_loader.set_initrd(initrd);
        }

        if self.tap.is_some() && self.network_fd.is_some() {
            bail!("a TAP and the proxy cannot both be the guest's NIC");
        }

        let token = new_token()?;
        boot_loader.set_command_line(&format!(
            "{} {}",
            command_line(
                self.verbose,
                self.console,
                self.tap.as_ref().map(|tap| &tap.net)
            ),
            auth::cmdline_arg(&token)
        ));

        let memory_bytes = self.memory_mb * 1024 * 1024;
        let config = VirtualMachineConfiguration::new(&boot_loader, self.cpus, memory_bytes);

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
        let block_device = if let Some(ref uri) = self.nbd_uri {
            nbd_attachment = NbdAttachment::new(uri, 30.0, false)
                .map_err(|e| anyhow::anyhow!("Failed to create NBD attachment: {}", e))?;
            VirtioBlockDevice::new(&nbd_attachment)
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
        // The root disk is first, so it is `/dev/vda`; the rest follow in the
        // order they were attached. They are written through to the file with
        // the host's own flush behind every guest flush, whatever the root is.
        let attachments = self
            .disks
            .iter()
            .map(|disk| {
                DiskImageAttachment::new_with_options(
                    &disk.path,
                    disk.read_only,
                    DiskImageCachingMode::Cached,
                    DiskImageSynchronizationMode::Fsync,
                )
                .map_err(|e| anyhow::anyhow!("Failed to attach {}: {}", disk.path, e))
            })
            .collect::<Result<Vec<_>>>()?;
        let attached: Vec<VirtioBlockDevice> = attachments
            .iter()
            .map(|a| VirtioBlockDevice::new(a))
            .collect();
        let mut storage: Vec<&dyn StorageDevice> = vec![&block_device];
        storage.extend(attached.iter().map(|disk| disk as &dyn StorageDevice));
        config.set_storage_devices(&storage);

        #[cfg(target_os = "linux")]
        {
            if let Some(tap) = &self.tap {
                let attachment = TapNetworkAttachment::new(&tap.iface)
                    .map_err(|e| anyhow::anyhow!("Failed to attach TAP {}: {}", tap.iface, e))?;
                let net_device = VirtioNetworkDevice::new_with_tap(&attachment);
                net_device.set_mac_address(&MACAddress::new_with_bytes(tap.mac));
                config.set_network_devices(&[net_device]);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if self.tap.is_some() {
                bail!("a TAP is attached on Linux hosts only");
            }
        }

        if let Some(fd) = self.network_fd {
            let net_attachment = FileHandleNetworkAttachment::new(fd);
            let net_device = VirtioNetworkDevice::new_with_attachment(&net_attachment);
            net_device.set_mac_address(&MACAddress::random_local());
            config.set_network_devices(&[net_device]);
        }

        // Set up directory sharing devices (virtio-fs) and mount metadata
        let mut fs_devices: Vec<VirtioFileSystemDevice> = Vec::new();
        let mut mount_requests: Vec<MountRequest> = Vec::new();

        for (i, m) in self.mounts.iter().enumerate() {
            let tag = format!("mount{}", i);
            let shared_dir = SharedDirectory::new(&m.host_path, m.read_only);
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

        let socket_device = VirtioSocketDevice::new();
        config.set_socket_devices(&[socket_device]);

        config.set_entropy_devices(&[VirtioEntropyDevice::new()]);

        config
            .validate()
            .map_err(|e| anyhow::anyhow!("VM configuration invalid: {}", e))?;

        Ok(Sandbox {
            vm: Arc::new(VirtualMachine::new(&config)),
            token,
            mounts: Mutex::new(mount_requests),
            _console: shown,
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
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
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

// --- Sandbox ---

pub struct Sandbox {
    vm: Arc<VirtualMachine>,
    /// The write end of the verbose console's filter, kept open as long as
    /// the machine may write to it.
    _console: Option<std::io::PipeWriter>,
    /// This run's secret. It lives in this process and in the guest, nowhere else.
    token: Token,
    mounts: Mutex<Vec<MountRequest>>,
}

impl Sandbox {
    pub fn builder() -> VmConfigBuilder {
        VmConfigBuilder::new()
    }

    /// Restore a live memory+device snapshot from `dir` and resume execution.
    pub fn from_snapshot(dir: &std::path::Path) -> Result<Sandbox> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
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
            let mut sandbox = Sandbox {
                vm: Arc::new(vm),
                token,
                mounts: Mutex::new(Vec::new()),
                _console: None,
            };
            // The snapshot's token is on disk and in every copy of it; this
            // run gets its own before anything else is asked of the guest.
            if let Err(e) = sandbox.rekey() {
                let _ = sandbox.stop();
                return Err(e);
            }
            Ok(sandbox)
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = dir;
            bail!("cold snapshot restore is currently supported on linux x86_64")
        }
    }

    /// Replace the guest's run token with a fresh one, over a connection that
    /// presents the old. Afterwards only the fresh one is accepted.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn rekey(&mut self) -> Result<()> {
        let fresh = new_token()?;
        let mut stream = self.connect_vsock()?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        auth::rekey(&mut stream, &fresh).context("rotating the run token of a restored guest")?;
        self.token = fresh;
        Ok(())
    }

    pub fn start(&self) -> Result<()> {
        self.vm
            .start()
            .map_err(|e| anyhow::anyhow!("Failed to start VM: {}", e))
    }

    pub fn stop(&self) -> Result<()> {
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
    /// of its backend's arbiter holds it. That is every guest of the host for
    /// the KVM backend with a vhost-vsock device and the user's own guests for
    /// cloud-hypervisor.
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
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            self.vm
                .snapshot(dir)
                .map_err(|e| anyhow::anyhow!("Failed to snapshot VM: {}", e))?;
            // The guest's memory holds the token it holds now, which is not
            // the one the VMM was started with if the run was restored.
            record_token(dir, &self.token)
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = dir;
            bail!("live memory snapshot is currently supported on linux x86_64 (use checkpoint for disk snapshots)")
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
        self.connect_vsock().map(drop)
    }

    pub fn state_channel(&self) -> Receiver<VmState> {
        self.vm.state_channel()
    }

    /// Send pending mount requests over an established vsock connection.
    /// Drains the mount list so subsequent calls are no-ops.
    fn send_mount_requests(&self, writer: &mut impl Write, reader: &mut impl Read) -> Result<()> {
        let mounts = std::mem::take(&mut *self.mounts.lock().unwrap());
        for req in &mounts {
            frame::send_json(writer, frame::MOUNT_REQ, &req).context("sending mount request")?;
            let (_msg_type, payload) = frame::read_frame(reader)
                .context("reading mount response")?
                .context("guest closed connection during mount init")?;
            let resp: MountResponse = match serde_json::from_slice(&payload) {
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
        Ok(self
            .start_exec(argv, env)?
            .wait(stdout, stderr)?
            .unwrap_or(frame::LOST))
    }

    /// Run a command as [`exec`](Self::exec) does, and give up on it after
    /// `limit`: the wait ends and the command is left to the guest. `None` is
    /// no status, because the limit passed or the guest went away. A guest
    /// that has stopped answering cannot hold the caller.
    pub fn exec_within(
        &self,
        argv: &[impl AsRef<str>],
        limit: Duration,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> Result<Option<i32>> {
        use std::sync::mpsc::{self, RecvTimeoutError};

        let exec = self.start_exec(argv, &HashMap::new())?;
        let terminator = exec.terminator()?;
        let (done, finished) = mpsc::channel::<()>();
        let watchdog = std::thread::Builder::new()
            .name("hanzo-vm-limit".into())
            .spawn(move || {
                let late = finished.recv_timeout(limit) == Err(RecvTimeoutError::Timeout);
                if late {
                    terminator.abandon();
                }
                late
            })
            .context("start the command's time limit")?;
        let ended = exec.wait(stdout, stderr);
        drop(done);
        let late = watchdog.join().unwrap_or(false);
        match ended {
            Ok(Some(code)) => Ok(Some(code)),
            _ if late => Ok(None),
            other => other,
        }
    }

    /// Start a command in the guest and return before it finishes, so that
    /// something else can end it: see [`Exec::terminator`].
    pub fn start_exec(
        &self,
        argv: &[impl AsRef<str>],
        env: &HashMap<String, String>,
    ) -> Result<Exec> {
        Ok(Exec(self.open_exec(argv, env, None)?))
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
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;
        reader.set_read_timeout(Some(Duration::from_secs(5)))?;

        self.send_mount_requests(&mut writer, &mut reader)?;

        frame::write_frame(&mut writer, frame::ATTEST_REQ, bind)?;
        match frame::read_frame(&mut reader).context("reading attest response")? {
            Some((frame::ATTEST_RESP, payload)) => {
                serde_json::from_slice(&payload).context("reading the guest's attestation status")
            }
            Some((frame::ERROR, payload)) => bail!("{}", String::from_utf8_lossy(&payload)),
            Some((other, _)) => bail!("unexpected frame type 0x{other:02x} in attest response"),
            None => bail!("guest closed connection during attest"),
        }
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = ReadFileRequest {
            path: path.to_string(),
        };
        frame::send_json(&mut writer, frame::READ_FILE_REQ, &req)?;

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
            None => bail!("guest closed connection during read_file"),
        }
    }

    pub fn write_file(&self, path: &str, content: &[u8]) -> Result<()> {
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = WriteFileRequest {
            path: path.to_string(),
            len: content.len() as u64,
        };
        frame::send_json(&mut writer, frame::WRITE_FILE_REQ, &req)?;
        frame::write_frame(&mut writer, frame::WRITE_FILE_DATA, content)?;

        let (_msg_type, payload) = frame::read_frame(&mut reader)
            .context("reading write_file response")?
            .context("guest closed connection during write_file")?;

        let resp: WriteFileResponse =
            serde_json::from_slice(&payload).context("parsing write_file response")?;

        if !resp.ok {
            bail!(
                "write_file failed: {}",
                resp.error.unwrap_or_else(|| "unknown error".into())
            );
        }

        Ok(())
    }

    /// Send a request and expect FS_OK_RESP or ERROR. Used by void fs ops.
    fn void_fs_op(&self, req_frame: u8, req: &impl serde::Serialize) -> Result<()> {
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        frame::send_json(&mut writer, req_frame, req)?;

        match frame::read_frame(&mut reader).context("reading fs op response")? {
            Some((frame::FS_OK_RESP, payload)) => {
                let resp: FsOkResponse =
                    serde_json::from_slice(&payload).context("parsing fs ok response")?;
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
            None => bail!("guest closed connection"),
        }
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
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = vm_proto::DownloadRequest {
            url: url.to_string(),
            path: path.to_string(),
            extract,
            strip_components,
        };
        frame::send_json(&mut writer, frame::DOWNLOAD_REQ, &req)?;

        // Read progress frames until FS_OK_RESP or ERROR
        loop {
            match frame::read_frame(&mut reader)? {
                Some((frame::DOWNLOAD_PROGRESS, payload)) => {
                    if let Ok(progress) =
                        serde_json::from_slice::<vm_proto::DownloadProgress>(&payload)
                    {
                        on_progress(progress);
                    }
                }
                Some((frame::FS_OK_RESP, payload)) => {
                    let resp: FsOkResponse = serde_json::from_slice(&payload)?;
                    if !resp.ok {
                        bail!("{}", resp.error.unwrap_or_else(|| "download failed".into()));
                    }
                    return Ok(());
                }
                Some((frame::ERROR, payload)) => {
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
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = ReadDirRequest {
            path: path.to_string(),
        };
        frame::send_json(&mut writer, frame::READ_DIR_REQ, &req)?;

        match frame::read_frame(&mut reader).context("reading read_dir response")? {
            Some((frame::READ_DIR_RESP, payload)) => {
                Ok(serde_json::from_slice(&payload).context("parsing read_dir response")?)
            }
            Some((frame::ERROR, payload)) => {
                bail!("{}", String::from_utf8_lossy(&payload));
            }
            Some((other, _)) => {
                bail!("unexpected frame type 0x{:02x} in read_dir response", other);
            }
            None => bail!("guest closed connection during read_dir"),
        }
    }

    pub fn stat(&self, path: &str) -> Result<StatResponse> {
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = StatRequest {
            path: path.to_string(),
        };
        frame::send_json(&mut writer, frame::STAT_REQ, &req)?;

        match frame::read_frame(&mut reader).context("reading stat response")? {
            Some((frame::STAT_RESP, payload)) => {
                Ok(serde_json::from_slice(&payload).context("parsing stat response")?)
            }
            Some((frame::ERROR, payload)) => {
                bail!("{}", String::from_utf8_lossy(&payload));
            }
            Some((other, _)) => {
                bail!("unexpected frame type 0x{:02x} in stat response", other);
            }
            None => bail!("guest closed connection during stat"),
        }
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
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream.try_clone()?;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = ExecRequest {
            argv: argv.iter().map(|s| s.as_ref().to_string()).collect(),
            env: env.clone(),
            tty: None,
            rows: None,
            cols: None,
            cwd: cwd.map(|s| s.to_string()),
        };
        frame::send_json(&mut writer, frame::EXEC_REQ, &req)?;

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
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream.try_clone()?;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = ExecRequest {
            argv: argv.iter().map(|s| s.as_ref().to_string()).collect(),
            env: env.clone(),
            tty: Some(true),
            rows: Some(rows),
            cols: Some(cols),
            cwd: cwd.map(|s| s.to_string()),
        };
        frame::send_json(&mut writer, frame::EXEC_REQ, &req)?;

        Ok(stream)
    }

    /// Open a vsock connection for file watching. Returns a stream that
    /// emits WATCH_EVENT frames until the connection is closed.
    pub fn open_watch(&self, path: &str, recursive: bool) -> Result<TcpStream> {
        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream.try_clone()?;

        self.send_mount_requests(&mut writer, &mut reader)?;

        let req = WatchRequest {
            path: path.to_string(),
            recursive,
        };
        frame::send_json(&mut writer, frame::WATCH_REQ, &req)?;

        Ok(stream)
    }

    /// Run an interactive shell session with PTY support.
    /// Puts the host terminal in raw mode, relays I/O bidirectionally over
    /// vsock, and handles SIGWINCH for window resize.
    /// Returns the guest process exit code.
    pub fn shell(&self, argv: &[impl AsRef<str>], env: &HashMap<String, String>) -> Result<i32> {
        let stdin_fd = std::io::stdin().as_raw_fd();
        let (rows, cols) = terminal::terminal_size(stdin_fd);

        let stream = self.connect_vsock()?;
        let mut writer = stream.try_clone()?;
        let mut reader = stream;

        // Mount phase (sync, before raw mode)
        self.send_mount_requests(&mut writer, &mut reader)?;

        // Send ExecRequest with tty=true
        let req = ExecRequest {
            argv: argv.iter().map(|s| s.as_ref().to_string()).collect(),
            env: env.clone(),
            tty: Some(true),
            rows: Some(rows),
            cols: Some(cols),
            cwd: None,
        };
        frame::send_json(&mut writer, frame::EXEC_REQ, &req)?;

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
                        *exit_code_b.lock().unwrap() = frame::exit_status(&payload);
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

    fn connect_vsock(&self) -> Result<TcpStream> {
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
            match self.vm.connect_to_vsock_port(VSOCK_PORT) {
                Ok(s) => match admit(s, &self.token) {
                    Err(e) if keep_trying(&e, &mut cut_off) => last = format!("{e:#}"),
                    done => return done,
                },
                Err(e) => last = e.to_string(),
            }
            let waited = start.elapsed();
            if waited >= Self::REACHABLE {
                bail!(
                    "guest did not answer in {}s (last: {last})",
                    Self::REACHABLE.as_secs()
                );
            }
            tracing::debug!("vsock connect failed after {waited:?}: {last}");
            // Fine-grained polling while the guest is expected any millisecond
            // now; back off once it is clearly slow.
            let interval = if waited < Duration::from_millis(400) {
                1
            } else {
                10
            };
            std::thread::sleep(Duration::from_millis(interval));
        }
    }
}

// --- Exec ---

/// A command running in the guest, its output not yet read.
pub struct Exec(TcpStream);

/// What ends a running command from another thread.
pub struct Terminator(TcpStream);

impl Exec {
    /// A handle that can end this command while [`wait`](Self::wait) blocks.
    pub fn terminator(&self) -> Result<Terminator> {
        Ok(Terminator(self.0.try_clone()?))
    }

    /// Relay the command's output until it exits. `Some(code)` is its exit
    /// status ([`frame::exit_status`]: a command killed by a signal is 137);
    /// `None` means the connection ended without one, because the guest went
    /// away or the wait was [abandoned](Terminator::abandon), and whoever
    /// hands on a status for it hands on [`frame::LOST`].
    /// A writer that fails (a closed pipe, a full disk) loses the output and
    /// nothing else: the wait goes on, so the command's status still arrives.
    pub fn wait(mut self, stdout: &mut impl Write, stderr: &mut impl Write) -> Result<Option<i32>> {
        loop {
            match frame::read_frame(&mut self.0).context("reading vsock response")? {
                Some((frame::STDOUT, payload)) => {
                    let _ = stdout.write_all(&payload);
                }
                Some((frame::STDERR, payload)) => {
                    let _ = stderr.write_all(&payload);
                }
                Some((frame::EXIT, payload)) => return Ok(Some(frame::exit_status(&payload))),
                Some((frame::ERROR, payload)) => {
                    let msg = String::from_utf8_lossy(&payload);
                    let _ = write!(stderr, "guest error: {}", msg);
                    return Ok(Some(1));
                }
                Some(_) => {}            // unknown type, skip
                None => return Ok(None), // EOF
            }
        }
    }
}

impl Terminator {
    /// Send SIGTERM to the command's process group, the way the guest
    /// answers a kill request. The command decides what to do with it.
    pub fn terminate(&self) -> std::io::Result<()> {
        frame::write_frame(&mut &self.0, frame::KILL, &[])
    }

    /// Stop waiting for the command: the connection is cut and `wait`
    /// returns without an exit status. The command itself is not touched.
    pub fn abandon(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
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
    frame::send_json(&mut vsock_stream, frame::FWD_REQ, &req)?;

    // Read response frame
    let (_msg_type, payload) = frame::read_frame(&mut vsock_stream)
        .context("reading forward response")?
        .context("guest closed connection during forward handshake")?;
    let resp: ForwardResponse =
        serde_json::from_slice(&payload).context("parsing forward response")?;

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
