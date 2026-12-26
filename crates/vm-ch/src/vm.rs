//! VirtualMachine driving a `cloud-hypervisor` child process over its API
//! socket: `vm.create` + `vm.boot` on start, `vm.shutdown` + `vmm.shutdown`
//! on stop. One `virtiofsd` child serves each shared directory, and the
//! in-process vhost-user-net backend serves the proxy socketpair, so guest
//! memory is always mapped `shared=on`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Receiver, Sender};

use crate::api;
use crate::cid::GuestCid;
use crate::configuration::{ConfigData, VirtualMachineConfiguration};
use crate::error::{Result, VzError};
use crate::net_backend;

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
    /// The guest's vsock address, held from before the VMM boots until stop.
    /// Held until the VMM process is reaped, by whichever thread reaps it.
    guest_cid: Arc<Mutex<Option<GuestCid>>>,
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

/// Remove what a finished run left at `path`, if it is a socket. A path in a
/// snapshot's `config.json` is not trusted to name anything else, and is never
/// followed through a link.
fn remove_stale_socket(path: &str) {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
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

/// Where this user's VMs hold their guest addresses.
fn cid_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("hanzo-vm-cid-{}", unsafe { libc::geteuid() }));
    private_run_dir(&dir)?;
    Ok(dir)
}

/// The VM configuration a snapshot recorded.
fn snapshot_config(dir: &Path) -> Result<serde_json::Value> {
    let bytes = std::fs::read(dir.join("config.json"))
        .map_err(|e| VzError::new(format!("read snapshot config.json: {}", e)))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| VzError::new(format!("parse snapshot config.json: {}", e)))
}

/// The address a snapshot's guest has, if it has a vsock. The guest kernel read
/// it at boot, so a restore keeps it.
fn snapshot_cid(config: &serde_json::Value) -> Result<Option<u32>> {
    let Some(cid) = config.get("vsock").and_then(|v| v.get("cid")) else {
        return Ok(None);
    };
    cid.as_u64()
        .and_then(|cid| u32::try_from(cid).ok())
        .map(Some)
        .ok_or_else(|| VzError::new("snapshot config.json has a vsock cid that is no CID"))
}

/// Hold the address a snapshot's guest has. A restore that could not hold it
/// would share it. A snapshot from before addresses were allocated records the
/// fixed address every guest then had, below the pool, which no guest was ever
/// exclusive in: it holds nothing.
fn hold_snapshot_cid(config: &serde_json::Value) -> Result<Option<GuestCid>> {
    match snapshot_cid(config)? {
        Some(cid) if cid >= vm_proto::cid::POOL_START => GuestCid::hold(&cid_dir()?, cid)
            .map(Some)
            .map_err(|e| VzError::new(format!("hold the snapshot's guest CID {cid}: {e}"))),
        _ => Ok(None),
    }
}

/// Target `RLIMIT_NOFILE` passed to `virtiofsd --rlimit-nofile`: bounded by
/// this process's hard limit (and 1_048_576) so unprivileged `virtiofsd` raises
/// its soft limit to the full allowed ceiling without hitting `EPERM`.
fn clamp_virtiofsd_nofile_limit(hard_limit: u64, nr_open: Option<u64>) -> u64 {
    const TARGET_NOFILE: u64 = 1_048_576;
    let ceiling = match nr_open {
        Some(n) if n > 0 => n.min(TARGET_NOFILE),
        _ => TARGET_NOFILE,
    };
    if hard_limit == 0 {
        65_536.min(ceiling)
    } else {
        hard_limit.min(ceiling)
    }
}

fn virtiofsd_nofile_limit() -> u64 {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let hard = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        if lim.rlim_max == libc::RLIM_INFINITY {
            u64::MAX
        } else {
            lim.rlim_max as u64
        }
    } else {
        0
    };
    let nr_open = std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    clamp_virtiofsd_nofile_limit(hard, nr_open)
}

/// The user and group workloads in a guest run as. Files of whoever runs the VM
/// appear under these ids, so a database finds its own files no matter which
/// host account owns them.
const GUEST_OWNER: u32 = 1000;

/// The translation for shared files of host user `uid`:`gid`, or none when the
/// ids already agree or root serves every owner as it is.
fn share_owner(uid: u32, gid: u32) -> Option<[String; 4]> {
    if uid == 0 || (uid == GUEST_OWNER && gid == GUEST_OWNER) {
        return None;
    }
    Some([
        "--translate-uid".to_string(),
        format!("map:{GUEST_OWNER}:{uid}:1"),
        "--translate-gid".to_string(),
        format!("map:{GUEST_OWNER}:{gid}:1"),
    ])
}

/// Whether this `virtiofsd` translates owners itself (1.13 and newer).
fn translates_owners(fsd_bin: &Path) -> bool {
    Command::new(fsd_bin)
        .arg("--help")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--translate-uid"))
}

/// Resolve the `virtiofsd --cache` mode for one mount.
///
/// Uses explicit per-mount override (`--mount HOST:GUEST:...:nocache|cache=...`),
/// defaulting to `"auto"` (commit `3efeaf2`: `--cache never` forces
/// `FOPEN_DIRECT_IO` which breaks `MAP_SHARED` mmap with `ENODEV` for guest
/// databases like zapdb/Badger/SQLite).
fn resolve_virtiofs_cache_mode(per_mount: Option<&str>) -> &'static str {
    match per_mount {
        Some("never") => "never",
        Some("always") => "always",
        Some("metadata") => "metadata",
        _ => "auto",
    }
}

/// Build the `virtiofsd` launch command for one shared directory.
/// Always uses `--sandbox none` so rootless hosts (e.g. `evo` or Ubuntu hosts
/// with `apparmor_restrict_unprivileged_userns=1`) work out of the box,
/// `--inode-file-handles=prefer` to avoid pinning host `O_PATH` FDs,
/// `--no-readdirplus` to prevent multi-million-file directory scans from
/// bloating `virtiofsd`'s private inode map (`RssAnon`), `--log-level warn`,
/// and `MALLOC_ARENA_MAX=2` to bound glibc per-thread heap arenas.
fn virtiofsd_command(
    fsd_bin: &Path,
    socket: &Path,
    host_path: &str,
    cache_mode: &str,
    nofile_limit: u64,
    owner: Option<&[String; 4]>,
) -> Command {
    let mut cmd = Command::new(fsd_bin);
    cmd.arg(format!("--socket-path={}", socket.display()))
        .arg("--shared-dir")
        .arg(host_path)
        .arg("--cache")
        .arg(cache_mode)
        .arg("--sandbox")
        .arg("none")
        .arg("--inode-file-handles=prefer")
        .arg("--no-readdirplus")
        .arg("--log-level")
        .arg("warn")
        .arg("--rlimit-nofile")
        .arg(nofile_limit.to_string())
        .args(owner.into_iter().flatten());
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        cmd.env("MALLOC_ARENA_MAX", "2");
    }
    cmd
}

/// The command that starts the VMM with nothing to do: its configuration is
/// sent afterwards over the API socket.
fn launch_command(ch_bin: &Path, api_socket: &str) -> Command {
    let mut cmd = Command::new(ch_bin);
    cmd.arg("--api-socket").arg(format!("path={}", api_socket));
    cmd
}

/// The body of `vm.create`: the whole machine, in the VMM's JSON.
fn boot_config(
    c: &ConfigData,
    guest_cid: Option<u32>,
    vsock_socket: &str,
    fs_sockets: &[(String, PathBuf)],
    net_socket: &Path,
    shared: bool,
) -> serde_json::Value {
    use serde_json::json;
    let mut cpus = json!({ "boot_vcpus": c.cpu_count, "max_vcpus": c.cpu_count });
    if c.nested_virt {
        cpus["nested"] = json!(true);
    }
    let mut cfg = json!({
        "cpus": cpus,
        "memory": { "size": c.memory_size, "shared": shared },
        "payload": { "kernel": c.kernel_path, "cmdline": c.command_line },
        "serial": { "mode": "Off" },
        "rng": { "src": "/dev/urandom" },
    });
    // Interactive consoles need a tty for input; verbose writes console output
    // through the VMM's own stdout (a tty console fails on a non-terminal
    // stdout). With no serial port configured the console device is off.
    cfg["console"] = if c.serial_read_fd.is_some() {
        json!({ "mode": "Tty" })
    } else if c.serial_write_fd.is_some() {
        json!({ "mode": "File", "file": "/proc/self/fd/1" })
    } else {
        json!({ "mode": "Off" })
    };
    if let Some(initrd) = &c.initrd_path {
        cfg["payload"]["initramfs"] = json!(initrd);
    }
    if let Some(ref balloon) = c.balloon {
        cfg["balloon"] = json!({
            "size": balloon.size,
            "deflate_on_oom": balloon.deflate_on_oom,
            "free_page_reporting": balloon.free_page_reporting,
        });
    }
    if !c.disks.is_empty() {
        let disks: Vec<serde_json::Value> = c
            .disks
            .iter()
            .map(|disk| {
                let mut d = json!({ "path": disk.path, "readonly": disk.read_only });
                if disk.direct {
                    d["direct"] = json!(true);
                }
                if !disk.read_only {
                    d["sparse"] = json!(disk.sparse);
                }
                if disk.path.ends_with(".qcow2") {
                    d["image_type"] = json!("Qcow2");
                    d["backing_files"] = json!(true);
                } else {
                    d["image_type"] = json!("Raw");
                }
                d
            })
            .collect();
        cfg["disks"] = json!(disks);
    }
    if let Some(cid) = guest_cid {
        cfg["vsock"] = json!({ "cid": cid, "socket": vsock_socket });
    }
    if !fs_sockets.is_empty() {
        cfg["fs"] = fs_sockets
            .iter()
            .map(|(tag, socket)| {
                json!({
                    "tag": tag,
                    "socket": socket.to_string_lossy(),
                    "num_queues": 1,
                    "queue_size": 1024,
                })
            })
            .collect();
    }
    if let Some(ref tap) = c.network_tap {
        let mut net = json!({
            "tap": tap,
            "num_queues": 2,
        });
        if let Some(mac) = c.network_mac {
            net["mac"] = json!(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ));
        }
        cfg["net"] = json!([net]);
    } else if c.network_fd.is_some() {
        let mut net = json!({
            "vhost_user": true,
            "vhost_socket": net_socket.to_string_lossy(),
            "num_queues": 2,
            "queue_size": 256,
        });
        if let Some(mac) = c.network_mac {
            net["mac"] = json!(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            ));
        }
        cfg["net"] = json!([net]);
    }
    cfg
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
    // Where distributions put helpers that are not commands, `virtiofsd` among them.
    let candidate = Path::new("/usr/libexec").join(name);
    candidate.is_file().then_some(candidate)
}

/// Duplicate a raw fd; None if the fd is invalid.
fn dup_owned(fd: i32) -> Option<OwnedFd> {
    let duped = unsafe { libc::dup(fd) };
    if duped < 0 {
        return None;
    }
    Some(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Wait until something accepts connections at `path`. The VMM's API socket
/// appears when it is bound, a moment before it is listening, and a request
/// sent in between is refused.
fn wait_for_listener(path: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(path).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_micros(500));
    }
    false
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
            guest_cid: Arc::new(Mutex::new(None)),
            state_tx,
            state_rx,
            running: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether each VM of this backend holds an address no other VM does.
    pub const EXCLUSIVE_GUEST_CID: bool = true;

    /// The guest's vsock address while this VM runs, if it has a vsock.
    pub fn guest_cid(&self) -> Option<u32> {
        if !self.running.load(Ordering::Acquire) {
            return None;
        }
        self.guest_cid.lock().unwrap().as_ref().map(GuestCid::cid)
    }

    /// Hold a free address for this VM's guest, returning it. A VM without a
    /// vsock has none.
    fn claim_guest_cid(&self, seed: u32) -> Result<Option<u32>> {
        if !self.config.has_socket {
            return Ok(None);
        }
        let held = GuestCid::claim(&cid_dir()?, seed)
            .map_err(|e| VzError::new(format!("claim a guest CID: {e}")))?;
        let cid = held.cid();
        *self.guest_cid.lock().unwrap() = Some(held);
        Ok(Some(cid))
    }

    fn release_guest_cid(&self) {
        *self.guest_cid.lock().unwrap() = None;
    }

    /// Construct a fresh VMM and restore a paused guest snapshot from `dir`,
    /// reading the recorded vsock path from `dir/config.json` so vsock exec
    /// attaches immediately upon `resume()`.
    pub fn from_snapshot(dir: &Path) -> Result<Self> {
        let cfg_json = snapshot_config(dir)?;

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
        let guest_cid = hold_snapshot_cid(&cfg_json)?;
        remove_stale_socket(&vsock_socket);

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

        let guest_cid_slot = Arc::new(Mutex::new(guest_cid));
        let mon_cid = guest_cid_slot.clone();
        let mon_running = running.clone();
        let mon_paused = paused.clone();
        let mon_tx = state_tx.clone();
        std::thread::Builder::new()
            .name("hanzo-vm-monitor".into())
            .spawn(move || {
                let _ = child.wait();
                *mon_cid.lock().unwrap() = None;
                mon_running.store(false, Ordering::Release);
                mon_paused.store(false, Ordering::Release);
                let _ = mon_tx.try_send(VmState::Stopped);
            })
            .map_err(|e| VzError::new(format!("spawn monitor thread: {}", e)))?;

        Ok(VirtualMachine {
            config: ConfigData {
                cpu_count: 1,
                nested_virt: false,
                memory_size: 0,
                balloon: None,
                kernel_path: String::new(),
                initrd_path: None,
                command_line: String::new(),
                serial_write_fd: None,
                serial_read_fd: None,
                disks: Vec::new(),
                network_fd: None,
                network_tap: None,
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
            guest_cid: guest_cid_slot,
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
            let nofile_limit = virtiofsd_nofile_limit();
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            let mut owner = share_owner(uid, gid);
            if owner.is_some() && !translates_owners(&fsd_bin) {
                eprintln!(
                    "hanzo-vm: {} is older than 1.13: shared files keep owner {uid}:{gid} in the guest",
                    fsd_bin.display()
                );
                owner = None;
            }
            for mount in &self.config.mounts {
                let socket = self.run_dir.join(format!("fs-{}.sock", mount.tag));
                let log = std::fs::File::create(self.run_dir.join(format!("fs-{}.log", mount.tag)))
                    .map_err(|e| VzError::new(format!("virtiofsd log: {}", e)))?;
                let cache_mode = resolve_virtiofs_cache_mode(mount.cache_mode.as_deref());
                let child = virtiofsd_command(
                    &fsd_bin,
                    &socket,
                    &mount.host_path,
                    cache_mode,
                    nofile_limit,
                    owner.as_ref(),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(log))
                .spawn()
                .map_err(|e| VzError::new(format!("spawn virtiofsd: {}", e)))?;
                self.virtiofsd.lock().unwrap().push(child);
                fs_sockets.push((mount.tag.clone(), socket));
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

        // The VM's configuration, which carries the run token on its kernel
        // command line, goes to the VMM over its API socket in the private run
        // directory. It never goes on the VMM's argument list, which any user
        // of the host can read from /proc.
        //
        // Guest memory is shared only when something outside the VMM maps it
        // (vhost-user fs/net) or the run is persistent or checkpoint-capable;
        // a discard-disk run keeps it private, which boots faster.
        let c = &self.config;
        let all_ephemeral = c.disks.first().is_some_and(|d| d.ephemeral)
            && c.disks.iter().skip(1).all(|d| d.read_only || d.ephemeral);
        let shared = !fs_sockets.is_empty() || c.network_fd.is_some() || !all_ephemeral;
        let mut child = launch_command(&ch_bin, &self.api_socket)
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| VzError::new(format!("spawn cloud-hypervisor: {}", e)))?;

        let created = if wait_for_listener(&self.api_socket, Duration::from_secs(5)) {
            self.claim_guest_cid(vm_proto::cid::seed()).and_then(|cid| {
                let body =
                    boot_config(c, cid, &self.vsock_socket, &fs_sockets, &net_socket, shared);
                api::put(&self.api_socket, "vm.create", Some(&body.to_string()))
                    .and_then(|_| api::put(&self.api_socket, "vm.boot", None))
            })
        } else {
            Err(VzError::new("cloud-hypervisor API socket did not appear"))
        };
        if let Err(e) = created {
            let _ = child.kill();
            let _ = child.wait();
            self.release_guest_cid();
            return Err(e);
        }

        *self.ch_pid.lock().unwrap() = Some(child.id() as i32);
        self.running.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Running);

        // Monitor thread: the cloud-hypervisor process exits when the guest
        // shuts down (or on vmm.shutdown / kill from stop()).
        let running = self.running.clone();
        let state_tx = self.state_tx.clone();
        let guest_cid = self.guest_cid.clone();
        std::thread::Builder::new()
            .name("hanzo-vm-monitor".into())
            .spawn(move || {
                let _ = child.wait();
                *guest_cid.lock().unwrap() = None;
                running.store(false, Ordering::Release);
                let _ = state_tx.try_send(VmState::Stopped);
            })
            .map_err(|e| VzError::new(format!("spawn monitor thread: {}", e)))?;

        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        let all_ephemeral = self.config.disks.first().is_some_and(|d| d.ephemeral)
            && self
                .config
                .disks
                .iter()
                .skip(1)
                .all(|d| d.read_only || d.ephemeral);
        if all_ephemeral {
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
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while self.running.load(Ordering::Acquire) && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_micros(500));
                    }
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
        let config = snapshot_config(dir)?;
        // The guest this VM may already hold an address for keeps it until the
        // restore has happened. The snapshot's address is held before it, and
        // a snapshot of this very VM has the address this VM holds already.
        let recorded = snapshot_cid(&config)?;
        let own = self.guest_cid.lock().unwrap().as_ref().map(GuestCid::cid);
        let taken = if recorded == own {
            None
        } else {
            hold_snapshot_cid(&config)?
        };
        self.restore_from(dir)?;
        if recorded != own {
            *self.guest_cid.lock().unwrap() = taken;
        }
        Ok(())
    }

    fn restore_from(&self, dir: &Path) -> Result<()> {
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
            if !wait_for_listener(&self.api_socket, Duration::from_secs(5)) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VzError::new("cloud-hypervisor API socket did not appear"));
            }
            *self.ch_pid.lock().unwrap() = Some(child.id() as i32);
            let running = self.running.clone();
            let paused = self.paused.clone();
            let state_tx = self.state_tx.clone();
            let guest_cid = self.guest_cid.clone();
            std::thread::Builder::new()
                .name("hanzo-vm-monitor".into())
                .spawn(move || {
                    let _ = child.wait();
                    *guest_cid.lock().unwrap() = None;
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

    /// Register a host-side listener for guest→host vsock connections on `port`.
    /// Cloud Hypervisor's hybrid vsock connects to `<vsock_socket>_<port>` whenever
    /// the guest dials `(VMADDR_CID_HOST=2, port)`.
    pub fn listen_on_vsock_port(&self, port: u32) -> Result<VsockListener> {
        use std::os::unix::fs::PermissionsExt;

        let listen_path = format!("{}_{}", self.vsock_socket, port);
        remove_stale_socket(&listen_path);
        let listener = UnixListener::bind(&listen_path).map_err(|e| {
            VzError::new(format!("bind hybrid vsock listener {}: {}", listen_path, e))
        })?;
        let _ = std::fs::set_permissions(&listen_path, std::fs::Permissions::from_mode(0o600));
        listener
            .set_nonblocking(true)
            .map_err(|e| VzError::new(format!("vsock listener nonblocking: {}", e)))?;

        let (tx, rx) = crossbeam_channel::unbounded::<TcpStream>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let thread = std::thread::Builder::new()
            .name(format!("hanzo-vsock-listen-{port}"))
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((unix_stream, _)) => {
                            let _ = unix_stream.set_nonblocking(false);
                            let tcp = unsafe { TcpStream::from_raw_fd(unix_stream.into_raw_fd()) };
                            if tx.send(tcp).is_err() {
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| VzError::new(format!("spawn vsock listener thread: {}", e)))?;

        Ok(VsockListener {
            rx,
            stop,
            socket_path: listen_path,
            thread: Some(thread),
        })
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

/// Active host-side hybrid vsock listener for guest→host connections.
pub struct VsockListener {
    rx: Receiver<TcpStream>,
    stop: Arc<AtomicBool>,
    socket_path: String,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl VsockListener {
    pub fn incoming(&self) -> &Receiver<TcpStream> {
        &self.rx
    }
}

impl Drop for VsockListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        remove_stale_socket(&self.socket_path);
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

    #[test]
    fn only_a_stale_socket_is_removed_from_a_path_a_snapshot_names() {
        let dir = scratch("stale");
        private_run_dir(&dir).unwrap();
        let socket = dir.join("vsock.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        remove_stale_socket(socket.to_str().unwrap());
        assert!(!socket.exists());

        let file = dir.join("id_ed25519");
        std::fs::write(&file, b"key").unwrap();
        remove_stale_socket(file.to_str().unwrap());
        assert!(file.exists(), "a regular file is not removed");

        let link = dir.join("link");
        symlink(&file, &link).unwrap();
        remove_stale_socket(link.to_str().unwrap());
        assert!(link.exists() && file.exists(), "a link is not followed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_socket_that_is_bound_but_not_yet_listening_is_not_ready() {
        let dir = scratch("listener");
        private_run_dir(&dir).unwrap();
        let path = dir.join("api.sock");
        let path_str = path.to_str().unwrap().to_string();
        assert!(!wait_for_listener(&path_str, Duration::from_millis(20)));
        // A plain file at the path is not a listener either.
        std::fs::write(&path, b"").unwrap();
        assert!(!wait_for_listener(&path_str, Duration::from_millis(20)));
        std::fs::remove_file(&path).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(wait_for_listener(&path_str, Duration::from_secs(2)));
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn machine(disk: &str) -> ConfigData {
        ConfigData {
            cpu_count: 2,
            nested_virt: false,
            memory_size: 512 << 20,
            balloon: None,
            kernel_path: "/k/Image".into(),
            initrd_path: Some("/k/initramfs".into()),
            command_line: "console=hvc0 hanzo.token=abcd quiet".into(),
            serial_read_fd: None,
            serial_write_fd: Some(1),
            disks: vec![crate::configuration::DiskConfig {
                path: disk.into(),
                read_only: true,
                ephemeral: true,
                direct: false,
                sparse: false,
            }],
            network_fd: None,
            network_tap: None,
            network_mac: None,
            has_socket: true,
            mounts: Vec::new(),
        }
    }

    #[test]
    fn the_vmm_is_started_with_its_api_socket_and_nothing_else() {
        let cmd = launch_command(Path::new("/bin/ch"), "/run/x/api.sock");
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["--api-socket", "path=/run/x/api.sock"]);
    }

    #[test]
    fn virtiofsd_command_passes_rlimit_nofile_and_sandbox() {
        let cmd = virtiofsd_command(
            Path::new("/usr/libexec/virtiofsd"),
            Path::new("/run/x/fs-data.sock"),
            "/var/lib/data",
            "auto",
            500_000,
            None,
        );
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            [
                "--socket-path=/run/x/fs-data.sock",
                "--shared-dir",
                "/var/lib/data",
                "--cache",
                "auto",
                "--sandbox",
                "none",
                "--inode-file-handles=prefer",
                "--no-readdirplus",
                "--log-level",
                "warn",
                "--rlimit-nofile",
                "500000",
            ]
        );
        assert!(virtiofsd_nofile_limit() >= 1024);
    }

    #[test]
    fn a_guest_sees_the_files_of_whoever_runs_the_vm_as_its_own() {
        assert_eq!(share_owner(1000, 1000), None);
        assert_eq!(share_owner(0, 0), None);
        let owner = share_owner(996, 980).unwrap();
        let cmd = virtiofsd_command(
            Path::new("/usr/libexec/virtiofsd"),
            Path::new("/run/x/fs-data.sock"),
            "/var/lib/data",
            "auto",
            500_000,
            Some(&owner),
        );
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args[args.len() - 4..],
            [
                "--translate-uid",
                "map:1000:996:1",
                "--translate-gid",
                "map:1000:980:1"
            ]
        );
        // The group alone may differ.
        assert_eq!(share_owner(1000, 985).unwrap()[1], "map:1000:1000:1");
    }

    #[test]
    fn virtiofsd_nofile_clamp_and_cache_modes() {
        assert_eq!(resolve_virtiofs_cache_mode(Some("metadata")), "metadata");
        assert_eq!(clamp_virtiofsd_nofile_limit(u64::MAX, Some(524_288)), 524_288);
        assert_eq!(clamp_virtiofsd_nofile_limit(4_194_304, Some(4_194_304)), 1_048_576);
        assert_eq!(clamp_virtiofsd_nofile_limit(65_536, Some(1_048_576)), 65_536);
    }

    #[test]
    fn the_command_line_with_the_token_goes_in_the_body_of_vm_create() {
        let cfg = boot_config(
            &machine("/d/rootfs.ext4"),
            Some(0x8000_1000),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            false,
        );
        assert_eq!(
            cfg["payload"]["cmdline"],
            "console=hvc0 hanzo.token=abcd quiet"
        );
        assert_eq!(cfg["payload"]["kernel"], "/k/Image");
        assert_eq!(cfg["payload"]["initramfs"], "/k/initramfs");
        assert_eq!(cfg["memory"]["shared"], false);
        assert_eq!(cfg["console"]["mode"], "File");
        assert_eq!(cfg["vsock"]["socket"], "/run/x/vsock.sock");
        assert_eq!(cfg["vsock"]["cid"], 0x8000_1000u32);
        assert_eq!(cfg["disks"][0]["image_type"], "Raw");
        assert_eq!(cfg["disks"][0]["readonly"], true);
        assert!(cfg.get("net").is_none() && cfg.get("fs").is_none());
    }

    #[test]
    fn a_vm_without_a_vsock_has_no_address_in_its_configuration() {
        let mut c = machine("/d/rootfs.ext4");
        c.has_socket = false;
        let cfg = boot_config(
            &c,
            None,
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            false,
        );
        assert!(cfg.get("vsock").is_none());
    }

    fn vm_with(config: ConfigData) -> VirtualMachine {
        VirtualMachine::new(&VirtualMachineConfiguration {
            inner: std::cell::RefCell::new(config),
        })
    }

    #[test]
    fn two_concurrent_vms_hold_distinct_guest_cids() {
        let (a, b) = (vm_with(machine("/d/a.ext4")), vm_with(machine("/d/b.ext4")));
        // The same seed sends both to the same first candidate, which one holds.
        let cid_a = a.claim_guest_cid(100_000).unwrap().unwrap();
        let cid_b = b.claim_guest_cid(100_000).unwrap().unwrap();
        assert_ne!(cid_a, cid_b);
        for cid in [cid_a, cid_b] {
            assert!((vm_proto::cid::POOL_START..vm_proto::cid::POOL_END).contains(&cid));
            assert!(GuestCid::hold(&cid_dir().unwrap(), cid).is_err());
        }
        a.release_guest_cid();
        assert!(GuestCid::hold(&cid_dir().unwrap(), cid_a).is_ok());
        assert!(GuestCid::hold(&cid_dir().unwrap(), cid_b).is_err());
    }

    #[test]
    fn a_vm_reports_its_guest_cid_only_while_it_runs() {
        let vm = vm_with(machine("/d/rootfs.ext4"));
        let cid = vm.claim_guest_cid(200_000).unwrap().unwrap();
        assert_eq!(vm.guest_cid(), None);
        vm.running.store(true, Ordering::Release);
        assert_eq!(vm.guest_cid(), Some(cid));
        vm.running.store(false, Ordering::Release);
        assert_eq!(vm.guest_cid(), None);
    }

    #[test]
    fn a_vm_without_a_vsock_claims_no_address() {
        let mut c = machine("/d/rootfs.ext4");
        c.has_socket = false;
        let vm = vm_with(c);
        assert_eq!(vm.claim_guest_cid(1).unwrap(), None);
        vm.running.store(true, Ordering::Release);
        assert_eq!(vm.guest_cid(), None);
    }

    /// An address in the pool that no other test of this process uses.
    fn pool_cid(offset: u32) -> u32 {
        vm_proto::cid::POOL_START + 0x1000_0000 + std::process::id() + offset
    }

    #[test]
    fn a_snapshots_guest_cid_is_held_by_its_restore_and_refused_to_a_second() {
        let cid = pool_cid(0);
        let config = serde_json::json!({ "vsock": { "cid": cid, "socket": "/x" } });
        let held = hold_snapshot_cid(&config).unwrap().unwrap();
        assert_eq!(held.cid(), cid);
        assert!(hold_snapshot_cid(&config).is_err());
        drop(held);
        assert!(hold_snapshot_cid(&config).unwrap().is_some());
        assert!(hold_snapshot_cid(&serde_json::json!({})).unwrap().is_none());
        let bad = serde_json::json!({ "vsock": { "cid": u64::MAX } });
        assert!(hold_snapshot_cid(&bad).is_err());
    }

    #[test]
    fn snapshots_from_before_allocation_hold_no_address_and_do_not_exclude_each_other() {
        for cid in [3u32, 0x8000_0402] {
            let config = serde_json::json!({ "vsock": { "cid": cid, "socket": "/x" } });
            assert!(hold_snapshot_cid(&config).unwrap().is_none());
            assert!(hold_snapshot_cid(&config).unwrap().is_none());
        }
    }

    #[test]
    fn a_failed_restore_leaves_the_vm_its_address_and_takes_none_of_the_snapshots() {
        let vm = vm_with(machine("/d/rootfs.ext4"));
        let own = vm.claim_guest_cid(300_000).unwrap().unwrap();
        // A VMM that is there but has no API socket: the restore cannot reach it.
        *vm.ch_pid.lock().unwrap() = Some(1);
        let theirs = pool_cid(1);
        let dir = scratch("failed-restore");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.json"),
            serde_json::json!({ "vsock": { "cid": theirs, "socket": "/x" } }).to_string(),
        )
        .unwrap();
        assert!(vm.restore(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        let cids = cid_dir().unwrap();
        assert!(GuestCid::hold(&cids, own).is_err());
        assert!(GuestCid::hold(&cids, theirs).is_ok());
    }

    #[test]
    fn a_qcow2_disk_keeps_its_backing_files_and_shared_memory_is_asked_for() {
        let mut c = machine("/d/overlay.qcow2");
        c.network_fd = Some(5);
        c.network_mac = Some([2, 0, 0, 0, 0, 1]);
        let fs = [("work".to_string(), PathBuf::from("/run/x/fs-work.sock"))];
        let cfg = boot_config(
            &c,
            Some(0x8000_1001),
            "/run/x/vsock.sock",
            &fs,
            Path::new("/run/x/net.sock"),
            true,
        );
        assert_eq!(cfg["disks"][0]["image_type"], "Qcow2");
        assert_eq!(cfg["disks"][0]["backing_files"], true);
        assert_eq!(cfg["memory"]["shared"], true);
        assert_eq!(cfg["net"][0]["mac"], "02:00:00:00:00:01");
        assert_eq!(cfg["net"][0]["vhost_user"], true);
        assert_eq!(cfg["fs"][0]["tag"], "work");
    }

    #[test]
    fn boot_config_emits_nested_cpu_flag_only_when_enabled() {
        let default_cfg = boot_config(
            &machine("/d/rootfs.ext4"),
            Some(42),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            false,
        );
        assert!(default_cfg["cpus"].get("nested").is_none());

        let mut nested = machine("/d/rootfs.ext4");
        nested.nested_virt = true;
        let nested_cfg = boot_config(
            &nested,
            Some(42),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            false,
        );
        assert_eq!(nested_cfg["cpus"]["boot_vcpus"], 2);
        assert_eq!(nested_cfg["cpus"]["max_vcpus"], 2);
        assert_eq!(nested_cfg["cpus"]["nested"], true);
    }

    #[test]
    fn boot_config_emits_multiple_disks_and_native_tap_nic() {
        use crate::configuration::DiskConfig;
        let cfg_data = ConfigData {
            cpu_count: 4,
            nested_virt: false,
            memory_size: 4096 * 1024 * 1024,
            balloon: None,
            kernel_path: "/boot/vmlinux".into(),
            initrd_path: None,
            command_line: "root=/dev/vda ro hanzo.net=tap".into(),
            serial_read_fd: None,
            serial_write_fd: None,
            disks: vec![
                DiskConfig {
                    path: "/var/lib/hanzo/rootfs.ext4".into(),
                    read_only: true,
                    ephemeral: false,
                    direct: false,
                    sparse: false,
                },
                DiskConfig {
                    path: "/var/lib/hanzo/k3s-data.raw".into(),
                    read_only: false,
                    ephemeral: false,
                    direct: true,
                    sparse: true,
                },
                DiskConfig {
                    path: "/dev/nvme0n1p3".into(),
                    read_only: true,
                    ephemeral: false,
                    direct: false,
                    sparse: false,
                },
            ],
            network_fd: None,
            network_tap: Some("tap-k3s0".into()),
            network_mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            has_socket: true,
            mounts: Vec::new(),
        };
        let body = boot_config(
            &cfg_data,
            Some(42),
            "/tmp/vsock.sock",
            &[],
            Path::new("/tmp/net.sock"),
            false,
        );
        let disks = body["disks"].as_array().expect("disks array");
        assert_eq!(disks.len(), 3);
        assert_eq!(disks[0]["path"], "/var/lib/hanzo/rootfs.ext4");
        assert_eq!(disks[0]["readonly"], true);
        assert!(disks[0].get("direct").is_none());
        assert!(disks[0].get("sparse").is_none());
        assert_eq!(disks[1]["path"], "/var/lib/hanzo/k3s-data.raw");
        assert_eq!(disks[1]["readonly"], false);
        assert_eq!(disks[1]["direct"], true);
        assert_eq!(disks[1]["sparse"], true);
        assert_eq!(disks[1]["image_type"], "Raw");
        assert_eq!(disks[2]["path"], "/dev/nvme0n1p3");
        assert_eq!(disks[2]["readonly"], true);

        let nets = body["net"].as_array().expect("net array");
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0]["tap"], "tap-k3s0");
        assert_eq!(nets[0]["num_queues"], 2);
        assert_eq!(nets[0]["mac"], "02:aa:bb:cc:dd:ee");
        assert!(nets[0].get("vhost_user").is_none());
    }

    #[test]
    fn boot_config_serializes_virtio_balloon_schema_and_opt_out() {
        use crate::bootloader::LinuxBootLoader;
        use crate::memory_balloon::VirtioMemoryBalloonDevice;

        // Default on (via VirtualMachineConfiguration + VirtioMemoryBalloonDevice::new())
        let bl = LinuxBootLoader::new_with_kernel("/k/Image");
        let vmc = VirtualMachineConfiguration::new(&bl, 2, 2048 << 20);
        vmc.set_memory_balloon_devices(&[VirtioMemoryBalloonDevice::new()]);
        vmc.validate().unwrap();
        let cfg = boot_config(
            &vmc.inner.borrow(),
            Some(42),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            true,
        );
        assert_eq!(
            cfg["balloon"],
            serde_json::json!({
                "size": 0,
                "deflate_on_oom": true,
                "free_page_reporting": true,
            })
        );

        // Explicit target balloon size
        vmc.set_memory_balloon_devices(&[VirtioMemoryBalloonDevice::with_options(
            512 << 20,
            true,
            true,
        )]);
        vmc.validate().unwrap();
        let sized = boot_config(
            &vmc.inner.borrow(),
            Some(42),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            true,
        );
        assert_eq!(sized["balloon"]["size"], 512u64 << 20);
        assert_eq!(sized["balloon"]["deflate_on_oom"], true);
        assert_eq!(sized["balloon"]["free_page_reporting"], true);

        // Balloon >= memory_size is rejected by validate()
        vmc.set_memory_balloon_devices(&[VirtioMemoryBalloonDevice::with_options(
            2048 << 20,
            true,
            true,
        )]);
        assert!(vmc.validate().is_err());

        // Opt-out (empty slice clears balloon)
        vmc.set_memory_balloon_devices(&[]);
        vmc.validate().unwrap();
        let disabled = boot_config(
            &vmc.inner.borrow(),
            Some(42),
            "/run/x/vsock.sock",
            &[],
            Path::new("/run/x/net.sock"),
            false,
        );
        assert!(disabled.get("balloon").is_none());
    }

    #[test]
    fn virtiofs_cache_mode_preserves_auto_default_and_honors_per_mount_override() {
        // Safe default (commit 3efeaf2): MAP_SHARED mmap requires --cache auto
        assert_eq!(resolve_virtiofs_cache_mode(None), "auto");
        assert_eq!(resolve_virtiofs_cache_mode(Some("bogus")), "auto");
        assert_eq!(resolve_virtiofs_cache_mode(Some("never")), "never");
        assert_eq!(resolve_virtiofs_cache_mode(Some("auto")), "auto");
        assert_eq!(resolve_virtiofs_cache_mode(Some("always")), "always");
    }

    #[test]
    fn boot_config_emits_disk_direct_and_sparse_flags_for_db_disks() {
        use crate::configuration::DiskConfig;

        let mut c = machine("/d/rootfs.ext4");
        c.disks.push(DiskConfig {
            path: "/var/lib/hanzo/sql.raw".into(),
            read_only: false,
            ephemeral: false,
            direct: true,
            sparse: true,
        });
        c.disks.push(DiskConfig {
            path: "/var/lib/hanzo/cached-nodiscard.raw".into(),
            read_only: false,
            ephemeral: false,
            direct: false,
            sparse: false,
        });
        let body = boot_config(
            &c,
            Some(42),
            "/tmp/vsock.sock",
            &[],
            Path::new("/tmp/net.sock"),
            false,
        );
        let disks = body["disks"].as_array().unwrap();
        assert_eq!(disks[1]["path"], "/var/lib/hanzo/sql.raw");
        assert_eq!(disks[1]["direct"], true);
        assert_eq!(disks[1]["sparse"], true);
        assert_eq!(disks[1]["image_type"], "Raw");

        assert_eq!(disks[2]["path"], "/var/lib/hanzo/cached-nodiscard.raw");
        assert!(disks[2].get("direct").is_none());
        assert_eq!(disks[2]["sparse"], false);
        assert_eq!(disks[2]["image_type"], "Raw");
    }
}
