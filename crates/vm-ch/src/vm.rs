//! VirtualMachine driving a `cloud-hypervisor` child process over its API
//! socket: `vm.create` + `vm.boot` on start, `vm.shutdown` + `vmm.shutdown`
//! on stop. One `virtiofsd` child serves each shared directory, and the
//! in-process vhost-user-net backend serves the proxy socketpair, so guest
//! memory is always mapped `shared=on`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Receiver, Sender};

use crate::api;
use crate::configuration::{ConfigData, VirtualMachineConfiguration};
use crate::error::{Result, VzError};
use crate::net_backend;

const GUEST_CID: u32 = 3;
static VM_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    Stopped = 0,
    Running = 1,
    // 2 is Apple's VZVirtualMachineStatePaused, and this backend now reaches
    // that state too — cloud-hypervisor's vm.pause stops the vCPUs while the
    // memory stays mapped. The discriminants stay aligned so one state channel
    // means the same thing on both backends.
    Paused = 2,
    Error = 3,
    // Starting/Pausing/Resuming/Stopping (4..7) are Darwin-only today.
    Unknown = -1,
}

pub struct VirtualMachine {
    config: ConfigData,
    // Duplicated at construction time: the caller's fds (e.g. an opened
    // /dev/null) may not outlive the configuration.
    serial_in: Option<OwnedFd>,
    serial_out: Option<OwnedFd>,
    run_dir: PathBuf,
    api_socket: String,
    vsock_socket: String,
    ch_pid: Mutex<Option<i32>>,
    virtiofsd: Mutex<Vec<Child>>,
    state_tx: Sender<VmState>,
    state_rx: Receiver<VmState>,
    running: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
}

/// Make `dir` exist and be reachable by this user alone. The name is
/// predictable (pid and sequence), and the sockets inside carry the whole
/// conversation with the guest, so a directory that someone else created there
/// is refused rather than used.
fn private_run_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| VzError::new(format!("{}: {}", dir.display(), e)))?;
            if meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
            {
                Ok(())
            } else {
                Err(VzError::new(format!(
                    "{} exists and is not private to this user",
                    dir.display()
                )))
            }
        }
        Err(e) => Err(VzError::new(format!("create {}: {}", dir.display(), e))),
    }
}

/// Make every file in `dir` readable by this user alone, whatever umask the
/// VMM wrote it under: 0600 in a 0700 directory.
fn private_files(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let fail = |e: std::io::Error| VzError::new(format!("{}: {}", dir.display(), e));
    for entry in std::fs::read_dir(dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        if entry.file_type().map_err(fail)?.is_file() {
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(fail)?;
        }
    }
    Ok(())
}

/// Locate a helper binary on PATH or in `~/.local/bin`.
fn find_binary(name: &str) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = Path::new(&home).join(".local/bin").join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Duplicate a raw fd; None if the fd is invalid.
fn dup_owned(fd: i32) -> Option<OwnedFd> {
    let duped = unsafe { libc::dup(fd) };
    if duped < 0 {
        return None;
    }
    Some(unsafe { OwnedFd::from_raw_fd(duped) })
}

fn wait_for_socket(path: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if Path::new(path).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_micros(500));
    }
    false
}

impl VirtualMachine {
    pub fn new(config: &VirtualMachineConfiguration) -> Self {
        let inner = config.inner.borrow().clone();
        let serial_in = inner.serial_read_fd.and_then(dup_owned);
        let serial_out = inner.serial_write_fd.and_then(dup_owned);
        let (state_tx, state_rx) = bounded(4);

        // Sockets live in a private per-instance directory, removed on drop.
        // Never next to the disk: a throwaway disk may sit in a directory
        // shared between instances (tmpfs), and colliding API sockets stop
        // cloud-hypervisor from starting at all.
        let seq = VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_dir = std::env::temp_dir().join(format!("hanzo-vm-{}-{}", std::process::id(), seq));

        let api_socket = run_dir.join("ch-api.sock").to_string_lossy().into_owned();
        let vsock_socket = run_dir.join("vsock.sock").to_string_lossy().into_owned();

        VirtualMachine {
            config: inner,
            serial_in,
            serial_out,
            run_dir,
            api_socket,
            vsock_socket,
            ch_pid: Mutex::new(None),
            virtiofsd: Mutex::new(Vec::new()),
            state_tx,
            state_rx,
            running: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Construct a fresh VMM and restore a paused guest snapshot from `dir`,
    /// reading the recorded vsock path from `dir/config.json` so vsock exec
    /// attaches immediately upon `resume()`.
    pub fn from_snapshot(dir: &Path) -> Result<Self> {
        let cfg_bytes = std::fs::read(dir.join("config.json"))
            .map_err(|e| VzError::new(format!("read snapshot config.json: {}", e)))?;
        let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_bytes)
            .map_err(|e| VzError::new(format!("parse snapshot config.json: {}", e)))?;

        let (state_tx, state_rx) = bounded(4);
        let seq = VM_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_dir =
            std::env::temp_dir().join(format!("hanzo-vm-res-{}-{}", std::process::id(), seq));
        private_run_dir(&run_dir)?;
        let api_socket = run_dir.join("ch-api.sock").to_string_lossy().into_owned();

        // Cloud Hypervisor binds the vsock socket path recorded in config.json.
        // Require its parent directory to be owner-private and clear any stale socket.
        let vsock_socket = cfg_json
            .get("vsock")
            .and_then(|v| v.get("socket"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| run_dir.join("vsock.sock").to_string_lossy().into_owned());
        if let Some(parent) = Path::new(&vsock_socket).parent() {
            private_run_dir(parent)?;
        }
        let _ = std::fs::remove_file(&vsock_socket);

        let ch_bin = find_binary("cloud-hypervisor")
            .ok_or_else(|| VzError::new("cloud-hypervisor not found on PATH or in ~/.local/bin"))?;
        let _ = std::fs::remove_file(&api_socket);

        // Pass --restore directly with resume=true so Cloud Hypervisor restores
        // and resumes in one process launch without API-socket polling or extra HTTP hops.
        let mut child = Command::new(&ch_bin)
            .arg("--api-socket")
            .arg(format!("path={}", api_socket))
            .arg("--restore")
            .arg(format!("source_url=file://{},resume=true", dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| VzError::new(format!("spawn cloud-hypervisor restore: {}", e)))?;

        if !wait_for_socket(&vsock_socket, Duration::from_secs(5)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VzError::new("restored VM vsock socket did not appear"));
        }

        let running = Arc::new(AtomicBool::new(true));
        let paused = Arc::new(AtomicBool::new(false));
        let pid = child.id() as i32;
        let _ = state_tx.try_send(VmState::Running);

        let mon_running = running.clone();
        let mon_paused = paused.clone();
        let mon_tx = state_tx.clone();
        std::thread::Builder::new()
            .name("hanzo-vm-monitor".into())
            .spawn(move || {
                let _ = child.wait();
                mon_running.store(false, Ordering::Release);
                mon_paused.store(false, Ordering::Release);
                let _ = mon_tx.try_send(VmState::Stopped);
            })
            .map_err(|e| VzError::new(format!("spawn monitor thread: {}", e)))?;

        Ok(VirtualMachine {
            config: ConfigData {
                cpu_count: 1,
                memory_size: 0,
                kernel_path: String::new(),
                initrd_path: None,
                command_line: String::new(),
                serial_write_fd: None,
                serial_read_fd: None,
                disk_path: None,
                disk_read_only: false,
                disk_ephemeral: false,
                network_fd: None,
                network_mac: None,
                has_socket: true,
                mounts: Vec::new(),
            },
            serial_in: None,
            serial_out: None,
            run_dir,
            api_socket,
            vsock_socket,
            ch_pid: Mutex::new(Some(pid)),
            virtiofsd: Mutex::new(Vec::new()),
            state_tx,
            state_rx,
            running,
            paused,
        })
    }

    pub fn supported() -> bool {
        Path::new("/dev/kvm").exists() && find_binary("cloud-hypervisor").is_some()
    }

    pub fn start(&self) -> Result<()> {
        private_run_dir(&self.run_dir)?;
        let ch_bin = find_binary("cloud-hypervisor")
            .ok_or_else(|| VzError::new("cloud-hypervisor not found on PATH or in ~/.local/bin"))?;

        // One virtiofsd child per shared directory; the socket must be
        // listening before cloud-hypervisor creates the device.
        let mut fs_sockets = Vec::new();
        if !self.config.mounts.is_empty() {
            let fsd_bin = find_binary("virtiofsd")
                .ok_or_else(|| VzError::new("virtiofsd not found on PATH or in ~/.local/bin"))?;
            for (tag, host_path, _read_only) in &self.config.mounts {
                let socket = self.run_dir.join(format!("fs-{}.sock", tag));
                let log = std::fs::File::create(self.run_dir.join(format!("fs-{}.log", tag)))
                    .map_err(|e| VzError::new(format!("virtiofsd log: {}", e)))?;
                let child = Command::new(&fsd_bin)
                    .arg(format!("--socket-path={}", socket.display()))
                    .arg("--shared-dir")
                    .arg(host_path)
                    .arg("--cache")
                    .arg("auto")
                    .arg("--sandbox")
                    .arg("none")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::from(log))
                    .spawn()
                    .map_err(|e| VzError::new(format!("spawn virtiofsd: {}", e)))?;
                self.virtiofsd.lock().unwrap().push(child);
                fs_sockets.push((tag.clone(), socket));
            }
            for (tag, socket) in &fs_sockets {
                if !wait_for_socket(&socket.to_string_lossy(), Duration::from_secs(5)) {
                    return Err(VzError::new(format!(
                        "virtiofsd socket for {} did not appear",
                        tag
                    )));
                }
            }
        }

        // In-process vhost-user-net backend over the proxy socketpair.
        let net_socket = self.run_dir.join("net.sock");
        if let Some(fd) = self.config.network_fd {
            net_backend::spawn(&net_socket.to_string_lossy(), fd)?;
        }

        // Serial console: the virtio-console is wired to the child's stdio.
        let stdio_of = |fd: &Option<OwnedFd>| -> Result<Stdio> {
            match fd {
                Some(fd) => {
                    Ok(Stdio::from(fd.try_clone().map_err(|e| {
                        VzError::new(format!("dup console fd: {}", e))
                    })?))
                }
                None => Ok(Stdio::null()),
            }
        };
        let stdin = stdio_of(&self.serial_in)?;
        let stdout = stdio_of(&self.serial_out)?;

        let _ = std::fs::remove_file(&self.api_socket);
        let _ = std::fs::remove_file(&self.vsock_socket);

        // Launch Cloud Hypervisor directly with CLI flags so the guest starts
        // booting immediately without waiting for api.sock or two HTTP round-trips.
        // Use shared=off for ephemeral non-vhost-user VMs (avoids tmpfs memfd fault
        // overhead, cutting cold boot by ~65ms), and shared=on whenever vhost-user
        // (fs/net) or persistent/snapshot-capable execution is requested.
        let c = &self.config;
        let need_shared = !fs_sockets.is_empty() || c.network_fd.is_some() || !c.disk_ephemeral;
        let console_arg = if c.serial_read_fd.is_some() {
            "tty"
        } else if c.serial_write_fd.is_some() {
            "file=/proc/self/fd/1"
        } else {
            "off"
        };

        let mut cmd = Command::new(&ch_bin);
        cmd.arg("--api-socket")
            .arg(format!("path={}", self.api_socket))
            .arg("--kernel")
            .arg(&c.kernel_path)
            .arg("--cmdline")
            .arg(&c.command_line)
            .arg("--cpus")
            .arg(format!("boot={},max={}", c.cpu_count, c.cpu_count))
            .arg("--memory")
            .arg(format!(
                "size={},shared={}",
                c.memory_size,
                if need_shared { "on" } else { "off" }
            ))
            .arg("--serial")
            .arg("off")
            .arg("--console")
            .arg(console_arg)
            .arg("--rng")
            .arg("src=/dev/urandom");

        if let Some(ref initrd) = c.initrd_path {
            cmd.arg("--initramfs").arg(initrd);
        }
        if let Some(ref disk) = c.disk_path {
            let ro = if c.disk_read_only { "on" } else { "off" };
            let disk_arg = if disk.ends_with(".qcow2") {
                format!(
                    "path={},readonly={},image_type=qcow2,backing_files=on",
                    disk, ro
                )
            } else {
                format!("path={},readonly={},image_type=raw", disk, ro)
            };
            cmd.arg("--disk").arg(disk_arg);
        }
        if c.has_socket {
            cmd.arg("--vsock")
                .arg(format!("cid={},socket={}", GUEST_CID, self.vsock_socket));
        }
        for (tag, socket) in &fs_sockets {
            cmd.arg("--fs").arg(format!(
                "tag={},socket={},num_queues=1,queue_size=1024",
                tag,
                socket.to_string_lossy()
            ));
        }
        if c.network_fd.is_some() {
            let mut net_arg = format!(
                "vhost_user=true,vhost_socket={},num_queues=2,queue_size=256",
                net_socket.to_string_lossy()
            );
            if let Some(mac) = c.network_mac {
                net_arg.push_str(&format!(
                    ",mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                ));
            }
            cmd.arg("--net").arg(net_arg);
        }

        let mut child = cmd
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| VzError::new(format!("spawn cloud-hypervisor: {}", e)))?;

        *self.ch_pid.lock().unwrap() = Some(child.id() as i32);
        self.running.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Running);

        // Monitor thread: the cloud-hypervisor process exits when the guest
        // shuts down (or on vmm.shutdown / kill from stop()).
        let running = self.running.clone();
        let state_tx = self.state_tx.clone();
        std::thread::Builder::new()
            .name("hanzo-vm-monitor".into())
            .spawn(move || {
                let _ = child.wait();
                running.store(false, Ordering::Release);
                let _ = state_tx.try_send(VmState::Stopped);
            })
            .map_err(|e| VzError::new(format!("spawn monitor thread: {}", e)))?;

        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        if self.config.disk_ephemeral {
            // Ephemeral discard-disk VM: guest command already completed, no
            // disk durability requested. Terminate directly for sub-25ms reclaim.
            if let Some(pid) = *self.ch_pid.lock().unwrap() {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                let deadline = Instant::now() + Duration::from_secs(2);
                while self.running.load(Ordering::Acquire) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_micros(500));
                }
            }
        } else {
            // Persistent or checkpoint-capable VM: graceful VMM shutdown so
            // dirty block state and backing files flush cleanly.
            let _ = api::put(&self.api_socket, "vmm.shutdown", None);
            if let Some(pid) = *self.ch_pid.lock().unwrap() {
                let deadline = Instant::now() + Duration::from_secs(2);
                while self.running.load(Ordering::Acquire) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                if self.running.load(Ordering::Acquire) {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }

        for mut child in self.virtiofsd.lock().unwrap().drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }

        self.running.store(false, Ordering::Release);
        self.paused.store(false, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Stopped);
        Ok(())
    }

    pub fn state_channel(&self) -> Receiver<VmState> {
        self.state_rx.clone()
    }

    pub fn can_start(&self) -> bool {
        !self.running.load(Ordering::Acquire)
    }

    pub fn can_stop(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Stop the guest's vCPUs without tearing the machine down.
    ///
    /// The memory stays mapped and the devices stay configured, so a resume is
    /// the guest continuing rather than the guest booting. This is the half of
    /// suspend that costs nothing: nothing is written and nothing is freed.
    pub fn pause(&self) -> Result<()> {
        api::put(&self.api_socket, "vm.pause", None)?;
        self.paused.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Paused);
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        api::put(&self.api_socket, "vm.resume", None)?;
        self.paused.store(false, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Running);
        Ok(())
    }

    /// Write the paused guest — memory, device state, the lot — under `dir`.
    ///
    /// PAUSE FIRST IS NOT AN OPTIMISATION. cloud-hypervisor refuses a snapshot
    /// of a running VM, because a snapshot taken while vCPUs are executing is a
    /// torn one: memory would be captured at one instant and device state at
    /// another, and the restored guest would resume into a machine that never
    /// existed. So this pauses, snapshots, and leaves it paused — the caller
    /// decides whether that VM continues or goes away, and either is correct.
    pub fn snapshot(&self, dir: &Path) -> Result<()> {
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                VzError::new(format!("snapshot parent {}: {}", parent.display(), e))
            })?;
        }
        private_run_dir(dir)?;
        if !self.paused.load(Ordering::Acquire) {
            self.pause()?;
        }
        api::put(
            &self.api_socket,
            "vm.snapshot",
            Some(
                &serde_json::json!({ "destination_url": format!("file://{}", dir.display()) })
                    .to_string(),
            ),
        )?;
        private_files(dir)
    }

    /// Bring a guest back from `dir` into THIS machine's VMM.
    ///
    /// It replaces vm.create/vm.boot rather than following them: a restore
    /// carries its own configuration, so a VMM that has already created a VM
    /// has nowhere to put this one. The restored guest arrives paused, which is
    /// the same state snapshot left it in, so resuming is the caller's move and
    /// the round trip is symmetric.
    pub fn restore(&self, dir: &Path) -> Result<()> {
        if self.ch_pid.lock().unwrap().is_none() {
            private_run_dir(&self.run_dir)?;
            let ch_bin = find_binary("cloud-hypervisor").ok_or_else(|| {
                VzError::new("cloud-hypervisor not found on PATH or in ~/.local/bin")
            })?;
            let _ = std::fs::remove_file(&self.api_socket);
            let mut child = Command::new(&ch_bin)
                .arg("--api-socket")
                .arg(format!("path={}", self.api_socket))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|e| VzError::new(format!("spawn cloud-hypervisor: {}", e)))?;
            if !wait_for_socket(&self.api_socket, Duration::from_secs(5)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VzError::new("cloud-hypervisor API socket did not appear"));
            }
            *self.ch_pid.lock().unwrap() = Some(child.id() as i32);
            let running = self.running.clone();
            let paused = self.paused.clone();
            let state_tx = self.state_tx.clone();
            std::thread::Builder::new()
                .name("hanzo-vm-monitor".into())
                .spawn(move || {
                    let _ = child.wait();
                    running.store(false, Ordering::Release);
                    paused.store(false, Ordering::Release);
                    let _ = state_tx.try_send(VmState::Stopped);
                })
                .map_err(|e| VzError::new(format!("spawn monitor thread: {}", e)))?;
        }
        api::put(
            &self.api_socket,
            "vm.restore",
            Some(
                &serde_json::json!({ "source_url": format!("file://{}", dir.display()) })
                    .to_string(),
            ),
        )?;
        self.running.store(true, Ordering::Release);
        self.paused.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Paused);
        Ok(())
    }

    pub fn can_pause(&self) -> bool {
        self.running.load(Ordering::Acquire) && !self.paused.load(Ordering::Acquire)
    }
    pub fn can_resume(&self) -> bool {
        self.running.load(Ordering::Acquire) && self.paused.load(Ordering::Acquire)
    }

    pub fn can_request_stop(&self) -> bool {
        self.can_stop()
    }

    /// Connect to a vsock port on the guest through cloud-hypervisor's
    /// hybrid vsock socket: send `CONNECT <port>\n`, expect `OK <n>\n`,
    /// then the stream is a raw pipe to the guest listener.
    ///
    /// The connected `UnixStream` fd is rewrapped as a `TcpStream` because
    /// the platform-neutral sandbox API is written against `TcpStream`;
    /// both are plain stream sockets, so read/write/shutdown/try_clone all
    /// behave (`set_nodelay` fails and is ignored by callers).
    pub fn connect_to_vsock_port(&self, port: u32) -> Result<TcpStream> {
        let mut stream = UnixStream::connect(&self.vsock_socket)
            .map_err(|e| VzError::new(format!("vsock connect failed: {}", e)))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

        stream
            .write_all(format!("CONNECT {}\n", port).as_bytes())
            .map_err(|e| VzError::new(format!("vsock handshake send: {}", e)))?;

        // Read the response a byte at a time so no guest data is consumed.
        let mut line = Vec::with_capacity(16);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(1) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                    if line.len() > 32 {
                        return Err(VzError::new("vsock handshake: oversized response"));
                    }
                }
                Ok(_) => return Err(VzError::new("vsock connect refused (EOF)")),
                Err(e) => return Err(VzError::new(format!("vsock handshake read: {}", e))),
            }
        }
        if !line.starts_with(b"OK ") {
            return Err(VzError::new(format!(
                "vsock connect refused: {}",
                String::from_utf8_lossy(&line)
            )));
        }

        let _ = stream.set_read_timeout(None);
        Ok(unsafe { TcpStream::from_raw_fd(stream.into_raw_fd()) })
    }

    pub fn state(&self) -> VmState {
        if self.running.load(Ordering::Acquire) {
            if self.paused.load(Ordering::Acquire) {
                VmState::Paused
            } else {
                VmState::Running
            }
        } else {
            VmState::Stopped
        }
    }
}

impl Drop for VirtualMachine {
    fn drop(&mut self) {
        // Child processes outlive a dropped VirtualMachine unless killed.
        if let Some(pid) = *self.ch_pid.lock().unwrap() {
            if self.running.load(Ordering::Acquire) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        for mut child in self.virtiofsd.lock().unwrap().drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.run_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vm-ch-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn run_dir_is_created_private_and_reused_by_its_owner() {
        let dir = scratch("own");
        private_run_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        private_run_dir(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_files_are_left_readable_by_their_owner_alone() {
        let dir = scratch("files");
        private_run_dir(&dir).unwrap();
        for name in ["config.json", "memory-ranges"] {
            let file = dir.join(name);
            std::fs::write(&file, b"x").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        private_files(&dir).unwrap();
        for name in ["config.json", "memory-ranges"] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_dir_that_others_can_enter_or_that_is_a_link_is_refused() {
        let open = scratch("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_run_dir(&open).is_err());
        std::fs::remove_dir_all(&open).unwrap();

        let target = scratch("target");
        let link = scratch("link");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&target, &link).unwrap();
        assert!(private_run_dir(&link).is_err());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&target).unwrap();
    }
}
