//! Pod Sandbox & Multi-Container Lifecycle Manager.
//!
//! Manages the CRI Pod Sandbox state machine backed by `hanzoai/vm`:
//! - A **sandbox** container boots the microVM (with `vm-measure` SHA-384 digest
//!   verification, exclusive guest CID on Linux, optional warm restore from
//!   local memory snapshot or `vm-store` AES-256-GCM sealed checkpoint).
//! - **Workload** containers attach/exec inside their parent sandbox's running
//!   microVM over `vm-proto` vsock with isolated process tracking, stdio pipes,
//!   exit-code capture, signal forwarding (`kill`), PTY resize, pause/resume,
//!   and clean teardown.
//! - Native `checkpoint` / `restore` hooks integrate directly with `vm-store`
//!   (`seal_manifest` / `unseal_manifest`, `CompatSpec`, `SuspendKind`),
//!   delivering a strict feature superset over Kata Containers.

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use vm::Sandbox;
use vm_measure::{Cache, Measurement};
use vm_proto::frame;
use vm_store::cas::CHUNK_SIZE;
use vm_store::portable::DiskArtifact;
use vm_store::{
    compute_disk_root, seal_manifest, unseal_manifest, CompatSpec, ManifestBindings,
    PortableManifest, SealedManifestEnvelope, SealingKey, SuspendKind,
};

use crate::capabilities::{host_exclusive_guest_cid, VmmBackend};
use crate::netns::NetworkTeardownPlan;
use crate::oci::{ContainerRole, ProcessPlan, SecurityPolicy, VmAssets, VmPlan};

// ---------------------------------------------------------------------------
// State machine enums & DTOs
// ---------------------------------------------------------------------------

/// Lifecycle states of a Pod Sandbox microVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxState {
    Created,
    Running,
    Paused,
    Checkpointed,
    Stopped,
}

/// Lifecycle states of a container or exec process (aligned with containerd Task API).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Unknown,
    Created,
    Running,
    Stopped,
    Paused,
    Pausing,
}

/// Stdio FIFO/file paths supplied by containerd/CRI on Create/Exec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioSpec {
    #[serde(default)]
    pub stdin: String,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub terminal: bool,
    /// When true, format container stdout/stderr lines in Kubernetes CRI log format
    /// (`<RFC3339Nano> <stdout|stderr> F <line>\n`) for `kubectl logs`.
    #[serde(default)]
    pub cri_log_format: bool,
}

/// Parameters for `RuntimeManager::create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateParams {
    pub id: String,
    pub bundle: PathBuf,
    #[serde(default)]
    pub stdio: StdioSpec,
    /// Optional local snapshot directory to warm-restore the sandbox microVM from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_snapshot_dir: Option<PathBuf>,
    /// Optional path to a sealed `vm-store` checkpoint envelope to restore from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_checkpoint_path: Option<PathBuf>,
    /// Optional sealing key passphrase/hex for restoring an encrypted checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing_key: Option<String>,
}

/// Parameters for `RuntimeManager::exec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecParams {
    pub container_id: String,
    pub exec_id: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub stdio: StdioSpec,
}

/// Parameters for `RuntimeManager::checkpoint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointParams {
    pub id: String,
    /// Output directory where snapshot artifacts and `manifest.sealed.json` are written.
    pub checkpoint_dir: PathBuf,
    /// Tenant / owner identity cryptographically bound into AES-256-GCM AAD.
    #[serde(default = "default_owner")]
    pub owner: String,
    /// Optional sealing key (passphrase or 64-hex); falls back to `HANZO_VM_SEAL_KEY` or `VM_SEAL_KEY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing_key: Option<String>,
    /// Whether to attempt full live memory snapshot (native KVM `vm-linux`) vs disk-only checkpoint.
    #[serde(default = "default_true")]
    pub include_memory: bool,
}

/// Parameters for `RuntimeManager::restore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreParams {
    pub id: String,
    pub checkpoint_dir: PathBuf,
    #[serde(default = "default_owner")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing_key: Option<String>,
}

/// Result returned by `checkpoint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointReceipt {
    pub sandbox_id: String,
    pub generation: u64,
    pub round: u64,
    pub kind: SuspendKind,
    pub manifest_digest: String,
    pub disk_root: String,
    pub sealed_manifest_path: PathBuf,
    pub memory_snapshot_dir: Option<PathBuf>,
}

/// Runtime state snapshot returned by `RuntimeManager::state`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskState {
    pub id: String,
    pub bundle: PathBuf,
    pub pid: u32,
    pub status: TaskStatus,
    pub stdin: String,
    pub stdout: String,
    pub stderr: String,
    pub terminal: bool,
    pub exit_status: u32,
    pub exited_at_unix_ns: u64,
    pub exec_id: String,
    pub role: ContainerRole,
    pub sandbox_id: String,
    pub vmm_backend: VmmBackend,
    pub launch_digest: String,
    pub pty_rows: u16,
    pub pty_cols: u16,
    pub io_closed: bool,
}

/// Result returned by `delete` or `wait`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitOutcome {
    pub pid: u32,
    pub exit_status: u32,
    pub exited_at_unix_ns: u64,
}

/// Process summary returned by `pids`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exec_id: String,
    pub status: TaskStatus,
}

/// Resource update parameters for `RuntimeManager::update`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateResourcesParams {
    pub id: String,
    #[serde(default)]
    pub cpus: Option<usize>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
}

/// Metrics returned by `RuntimeManager::stats`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerStats {
    pub id: String,
    pub sandbox_id: String,
    pub vmm_backend: VmmBackend,
    pub sandbox_state: SandboxState,
    pub cpus: usize,
    pub memory_mb: u64,
    pub active_processes: usize,
    pub checkpoints_taken: u64,
    pub generation: u64,
    pub exclusive_guest_cid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_cid: Option<u32>,
    pub launch_digest: String,
}

fn default_owner() -> String {
    "hanzo-default".to_string()
}

fn default_true() -> bool {
    true
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Pluggable Hypervisor Backend Trait
// ---------------------------------------------------------------------------

/// Handle to a running process inside a microVM (control plane for signals & PTY resize).
pub trait GuestProcessHandle: Send + Sync {
    fn reopen_container_log(&self) -> Result<()> {
        bail!("backend does not support reopening CRI logs")
    }
    /// Start ticks of a real local Linux process only. Synthetic and remote
    /// process IDs must never index the runtime host procfs.
    fn local_start_ticks(&self) -> Option<u64> {
        None
    }
    fn pid(&self) -> u32;
    fn send_signal(&self, signal: u32) -> Result<()>;
    fn resize_pty(&self, rows: u16, cols: u16) -> Result<()>;
    fn close_stdin(&self) -> Result<()>;
    fn try_exit_status(&self) -> Option<(u32, u64)>;
    fn exit_lost(&self) -> bool {
        false
    }
    /// Wait for the guest process to exit (blocking for real microVM processes;
    /// non-blocking default for simulated processes).
    fn wait_exit(&self) -> Option<(u32, u64)> {
        self.wait_exit_for(Duration::from_secs(60))
    }
    fn wait_exit_for(&self, _budget: Duration) -> Option<(u32, u64)> {
        self.try_exit_status()
    }
}

/// Live microVM instance managed by a Pod Sandbox.
pub trait MicroVmInstance: Send + Sync {
    fn start(&self) -> Result<()>;
    fn wait_ready(&self) -> Result<()>;
    fn pause(&self) -> Result<()>;
    fn resume(&self) -> Result<()>;
    fn snapshot(&self, dir: &Path) -> Result<bool>;
    fn stop(&self) -> Result<()>;
    fn guest_cid(&self) -> Option<u32> {
        None
    }
    /// Forward task identity to backends that can account for local processes.
    fn spawn_task(
        &self,
        _id: &str,
        _exec: bool,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_process(process, stdio)
    }
    /// Timed CRI execs only. A backend needs its own cancellation primitive.
    /// A host timer cannot safely stop a process inside another VM.
    fn spawn_timed_exec(
        &self,
        id: &str,
        process: &ProcessPlan,
        stdio: &StdioSpec,
        _deadline: std::time::Instant,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_task(id, true, process, stdio)
    }
    fn spawn_process(
        &self,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>>;
}

/// Factory that creates or restores [`MicroVmInstance`]s from a validated [`VmPlan`].
pub trait SandboxHypervisor: Send + Sync {
    fn create_vm(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
    ) -> Result<Arc<dyn MicroVmInstance>>;

    /// Only the CRI sandbox entry point supplies the kubelet's (UID, cgroup
    /// parent). A raw OCI bundle and user annotations cannot opt into it.
    fn create_vm_for_pod(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
        _pod: Option<(&str, &str)>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        self.create_vm(plan, assets, restore_snapshot_dir)
    }
}

// ---------------------------------------------------------------------------
// Production Hypervisor: `NativeVmHypervisor` backed by `vm::Sandbox` + `vm-proto`
// ---------------------------------------------------------------------------

/// Production hypervisor backed directly by `hanzoai/vm` (`vm::Sandbox`).
#[derive(Debug, Default)]
pub struct NativeVmHypervisor {
    next_pid: AtomicU32,
}

impl NativeVmHypervisor {
    pub fn new() -> Self {
        Self {
            next_pid: AtomicU32::new(100),
        }
    }
}

struct NativeVmInstance {
    sandbox: Arc<Sandbox>,
    next_pid: Arc<AtomicU32>,
    #[cfg(target_os = "linux")]
    _tap_fd: Option<std::os::fd::OwnedFd>,
}

/// Build the vsock [`vm_proto::ExecRequest`] from a validated [`ProcessPlan`],
/// propagating guest UID/GID/supplementary groups, `no_new_privileges`, and `rlimits`.
fn build_guest_exec_request(process: &ProcessPlan, stdio: &StdioSpec) -> vm_proto::ExecRequest {
    let is_tty = process.terminal || stdio.terminal;
    vm_proto::ExecRequest {
        argv: process.args.clone(),
        env: process.env.clone(),
        tty: is_tty.then_some(true),
        rows: is_tty.then_some(24),
        cols: is_tty.then_some(80),
        cwd: (!process.cwd.is_empty()).then(|| process.cwd.clone()),
        uid: Some(process.user.uid),
        gid: Some(process.user.gid),
        additional_gids: process.user.additional_gids.clone(),
        no_new_privileges: process.no_new_privileges,
        rlimits: process
            .rlimits
            .iter()
            .map(|r| vm_proto::ExecRlimit {
                resource: r.rlimit_type.clone(),
                soft: r.soft,
                hard: r.hard,
            })
            .collect(),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum GuestExit {
    Running,
    Lost,
    Exited(u32, u64),
}

impl GuestExit {
    pub(crate) fn status(self) -> Option<(u32, u64)> {
        match self {
            Self::Exited(code, at) => Some((code, at)),
            Self::Running | Self::Lost => None,
        }
    }

    fn reported(payload: &[u8]) -> Self {
        match frame::parse_exit_code(payload) {
            Some(code) if payload.len() == 4 && code >= 0 => {
                Self::Exited(code as u32, now_unix_ns())
            }
            _ => Self::Lost,
        }
    }
}

pub(crate) type SharedExitState = Arc<(Mutex<GuestExit>, Condvar)>;

struct NativeGuestProcess {
    #[cfg(target_os = "linux")]
    rotation: Option<crate::linux_process::LogRotation>,
    pid: u32,
    writer: Mutex<Option<Arc<TcpStream>>>,
    exit_state: SharedExitState,
}

impl GuestProcessHandle for NativeGuestProcess {
    #[cfg(target_os = "linux")]
    fn reopen_container_log(&self) -> Result<()> {
        ensure!(
            matches!(*self.exit_state.0.lock().unwrap(), GuestExit::Running),
            "process not running"
        );
        self.rotation.as_ref().context("no CRI writer")?.reopen()
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn send_signal(&self, signal: u32) -> Result<()> {
        let guard = self.writer.lock().unwrap();
        match *self.exit_state.0.lock().unwrap() {
            GuestExit::Exited(..) => return Ok(()),
            GuestExit::Lost => bail!("guest process exit unconfirmed"),
            GuestExit::Running => {}
        }
        let mut stream = guard.as_deref().context("guest control channel closed")?;
        // A delivered signal is not an acknowledgment of process exit.
        frame::write_frame(&mut stream, frame::KILL, &signal.to_be_bytes())
            .context("sending signal over vsock")
    }

    fn resize_pty(&self, rows: u16, cols: u16) -> Result<()> {
        let guard = self.writer.lock().unwrap();
        if let Some(mut stream) = guard.as_deref() {
            let payload = frame::resize_payload(rows, cols);
            frame::write_frame(&mut stream, frame::RESIZE, &payload)
                .context("sending PTY resize over vsock")?;
        }
        Ok(())
    }

    fn close_stdin(&self) -> Result<()> {
        let guard = self.writer.lock().unwrap();
        if let Some(mut stream) = guard.as_deref() {
            let _ = frame::write_frame(&mut stream, frame::STDIN, &[]);
        }
        Ok(())
    }

    fn try_exit_status(&self) -> Option<(u32, u64)> {
        self.exit_state.0.lock().unwrap().status()
    }

    fn exit_lost(&self) -> bool {
        matches!(*self.exit_state.0.lock().unwrap(), GuestExit::Lost)
    }

    fn wait_exit_for(&self, budget: Duration) -> Option<(u32, u64)> {
        let (lock, cvar) = &*self.exit_state;
        let guard = lock.lock().unwrap();
        let (guard, _) = cvar
            .wait_timeout_while(guard, budget, |st| matches!(st, GuestExit::Running))
            .unwrap();
        guard.status()
    }
}

impl MicroVmInstance for NativeVmInstance {
    fn start(&self) -> Result<()> {
        self.sandbox.start()
    }

    fn wait_ready(&self) -> Result<()> {
        self.sandbox.wait_ready()
    }

    fn pause(&self) -> Result<()> {
        self.sandbox.pause()
    }

    fn resume(&self) -> Result<()> {
        self.sandbox.resume()
    }

    fn snapshot(&self, dir: &Path) -> Result<bool> {
        if VmmBackend::host_default().supports_memory_snapshot_restore() {
            std::fs::create_dir_all(dir)?;
            self.sandbox.snapshot(dir)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn stop(&self) -> Result<()> {
        self.sandbox.stop()
    }

    fn guest_cid(&self) -> Option<u32> {
        self.sandbox.guest_cid()
    }

    fn spawn_process(
        &self,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        ensure!(!crate::checks::requested(process), "this adapter cannot enforce private checks mounts");
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let req = build_guest_exec_request(process, stdio);
        NativeGuestProcess::spawn(pid, stdio, || self.sandbox.open_exec_request(&req))
    }
}

impl NativeGuestProcess {
    fn spawn(
        pid: u32,
        stdio: &StdioSpec,
        open: impl FnOnce() -> Result<TcpStream>,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        // Kubelet may read the log as soon as StartContainer returns, even
        // for a silent process. Fail before sending the guest any work.
        #[cfg(target_os = "linux")]
        let (rotation, cri_log) = if stdio.cri_log_format {
            let (rotation, writer) =
                crate::linux_process::LogRotation::open(Path::new(&stdio.stdout))?;
            (Some(rotation), Some(writer))
        } else {
            (None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let cri_log: Option<Arc<Mutex<std::fs::File>>> = None;
        // Opening the stream submits EXEC_REQ. Reserve its reader first and
        // share the socket so no fallible fd clone follows guest launch.
        let handoff = Arc::new(Mutex::new(None::<Arc<TcpStream>>));
        let receiver = Arc::clone(&handoff);
        let mut slot = handoff.lock().unwrap();
        let exit_state = Arc::new((Mutex::new(GuestExit::Running), Condvar::new()));
        let exit_state_bg = Arc::clone(&exit_state);
        let stdout_path = stdio.stdout.clone();
        let stderr_path = stdio.stderr.clone();

        std::thread::Builder::new()
            .name(format!("hc-exec-{pid}"))
            .spawn(move || {
                let Some(stream) = receiver.lock().unwrap().take() else {
                    return;
                };
                let mut reader = BufReader::with_capacity(16 * 1024, stream.as_ref());
                let mut stdout_file = if cri_log.is_none() && !stdout_path.is_empty() {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(&stdout_path)
                        .ok()
                } else {
                    None
                };
                let mut stderr_file = if cri_log.is_none() && !stderr_path.is_empty() {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(&stderr_path)
                        .ok()
                } else {
                    None
                };

                let mut frame_buf = Vec::with_capacity(4096);
                let exit = loop {
                    match frame::read_zap_frame_into(&mut reader, frame::MAX_FRAME, &mut frame_buf)
                    {
                        Ok(Some((kind @ (frame::STDOUT | frame::STDERR | frame::ERROR), _, _))) => {
                            let (stream, raw) = if kind == frame::STDOUT {
                                ("stdout", &mut stdout_file)
                            } else {
                                ("stderr", &mut stderr_file)
                            };
                            if let Some(file) = &cri_log {
                                if let Err(err) = crate::linux_process::write_cri_log(
                                    file,
                                    stream,
                                    &frame_buf,
                                    kind == frame::ERROR,
                                ) {
                                    tracing::warn!(%err, "writing guest CRI log");
                                }
                            } else if let Some(file) = raw {
                                let _ = file.write_all(&frame_buf);
                            }
                            if kind == frame::ERROR {
                                break GuestExit::Lost;
                            }
                        }
                        Ok(Some((frame::EXIT, _, _))) => {
                            break GuestExit::reported(&frame_buf);
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break GuestExit::Lost,
                    }
                };
                drop(stdout_file);
                drop(stderr_file);
                let (lock, cvar) = &*exit_state_bg;
                *lock.lock().unwrap() = exit;
                cvar.notify_all();
            })?;

        let writer = Arc::new(open()?);
        let _ = writer.set_nodelay(true);
        *slot = Some(Arc::clone(&writer));
        Ok(Arc::new(NativeGuestProcess {
            #[cfg(target_os = "linux")]
            rotation,
            pid,
            writer: Mutex::new(Some(writer)),
            exit_state,
        }))
    }
}

impl SandboxHypervisor for NativeVmHypervisor {
    fn create_vm(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        #[cfg(target_os = "linux")]
        let tap_fd = if let Some(ref net) = plan.network {
            net.verify_live_netns()?;
            net.open_netns_tap_fd()?
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        if let Some(ref net) = plan.network {
            net.verify_live_netns()?;
        }

        #[cfg(target_os = "linux")]
        let network_fd = tap_fd.as_ref().map(std::os::fd::AsRawFd::as_raw_fd);
        #[cfg(not(target_os = "linux"))]
        let network_fd: Option<i32> = None;

        let sandbox = if let Some(snap_dir) = restore_snapshot_dir {
            Sandbox::from_snapshot(snap_dir)?
        } else {
            plan.to_vm_config_builder(assets, network_fd)?.build()?
        };

        let base = self.next_pid.fetch_add(100, Ordering::Relaxed);
        Ok(Arc::new(NativeVmInstance {
            sandbox: Arc::new(sandbox),
            next_pid: Arc::new(AtomicU32::new(base + 1)),
            #[cfg(target_os = "linux")]
            _tap_fd: tap_fd,
        }))
    }
}

/// A node that is itself a guest: a pod that asks for its own kernel gets a
/// nested microVM, every other pod shares the node's.
pub struct SplitHypervisor {
    pub own: Arc<dyn SandboxHypervisor>,
    pub shared: Arc<dyn SandboxHypervisor>,
}

impl SandboxHypervisor for SplitHypervisor {
    fn create_vm(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        self.create_vm_for_pod(plan, assets, restore_snapshot_dir, None)
    }

    fn create_vm_for_pod(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
        pod: Option<(&str, &str)>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        let backend = if plan.own_kernel() { &self.own } else { &self.shared };
        backend.create_vm_for_pod(plan, assets, restore_snapshot_dir, pod)
    }
}

// ---------------------------------------------------------------------------
// Simulated Hypervisor for deterministic testing & non-KVM validation
// ---------------------------------------------------------------------------

/// Deterministic in-memory hypervisor exercising the entire lifecycle state
/// machine, `vm-measure`, `vm-store` AES-256-GCM sealing, multi-container exec,
/// signals, and PTY resizing without requiring `/dev/kvm`.
#[derive(Debug)]
pub struct SimulatedHypervisor {
    next_pid: AtomicU32,
    simulate_memory_snapshot: bool,
}

impl Default for SimulatedHypervisor {
    fn default() -> Self {
        Self::new(true)
    }
}

impl SimulatedHypervisor {
    pub fn new(simulate_memory_snapshot: bool) -> Self {
        Self {
            next_pid: AtomicU32::new(1000),
            simulate_memory_snapshot,
        }
    }
}

struct SimulatedVmInstance {
    state: Mutex<SandboxState>,
    next_pid: Arc<AtomicU32>,
    simulate_memory_snapshot: bool,
}

struct SimulatedProcess {
    pid: u32,
    exit_status: Mutex<Option<(u32, u64)>>,
    signals: Mutex<Vec<u32>>,
    pty_size: Mutex<(u16, u16)>,
    stdin_closed: Mutex<bool>,
}

impl GuestProcessHandle for SimulatedProcess {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn send_signal(&self, signal: u32) -> Result<()> {
        self.signals.lock().unwrap().push(signal);
        // Fatal signals transition process to stopped with standard 128+sig exit code.
        if matches!(signal, 2 | 9 | 15) {
            let mut ex = self.exit_status.lock().unwrap();
            if ex.is_none() {
                *ex = Some((128 + signal, now_unix_ns()));
            }
        }
        Ok(())
    }

    fn resize_pty(&self, rows: u16, cols: u16) -> Result<()> {
        *self.pty_size.lock().unwrap() = (rows, cols);
        Ok(())
    }

    fn close_stdin(&self) -> Result<()> {
        *self.stdin_closed.lock().unwrap() = true;
        Ok(())
    }

    fn try_exit_status(&self) -> Option<(u32, u64)> {
        *self.exit_status.lock().unwrap()
    }
}

impl MicroVmInstance for SimulatedVmInstance {
    fn start(&self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        ensure!(
            matches!(*st, SandboxState::Created | SandboxState::Checkpointed),
            "cannot start sandbox VM from state {:?}",
            *st
        );
        *st = SandboxState::Running;
        Ok(())
    }

    fn wait_ready(&self) -> Result<()> {
        let st = *self.state.lock().unwrap();
        ensure!(
            st == SandboxState::Running,
            "sandbox VM is not running (state={:?})",
            st
        );
        Ok(())
    }

    fn pause(&self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        ensure!(
            *st == SandboxState::Running,
            "cannot pause sandbox VM from state {:?}",
            *st
        );
        *st = SandboxState::Paused;
        Ok(())
    }

    fn resume(&self) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        ensure!(
            *st == SandboxState::Paused,
            "cannot resume sandbox VM from state {:?}",
            *st
        );
        *st = SandboxState::Running;
        Ok(())
    }

    fn snapshot(&self, dir: &Path) -> Result<bool> {
        if !self.simulate_memory_snapshot {
            return Ok(false);
        }
        std::fs::create_dir_all(dir)?;
        let meta = format!(
            r#"{{"backend":"{}","simulated":true}}"#,
            VmmBackend::host_default().as_str()
        );
        std::fs::write(dir.join("memory-snapshot.meta.json"), meta.as_bytes())?;
        Ok(true)
    }

    fn stop(&self) -> Result<()> {
        *self.state.lock().unwrap() = SandboxState::Stopped;
        Ok(())
    }

    fn spawn_process(
        &self,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_task("", false, process, stdio)
    }

    fn spawn_task(
        &self,
        _id: &str,
        exec: bool,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        let st = *self.state.lock().unwrap();
        ensure!(
            st == SandboxState::Running,
            "cannot spawn process when sandbox VM is in state {:?}",
            st
        );
        ensure!(!crate::checks::requested(process), "this adapter cannot enforce private checks mounts");
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        if !stdio.stdout.is_empty() {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&stdio.stdout)
                .and_then(|mut f| writeln!(f, "exec:{}", process.args.join(" ")));
        }
        // Model completed built-in commands in the simulator itself. Main
        // processes and other execs remain running until explicitly signalled.
        let completed = match (exec, process.args.first().map(String::as_str)) {
            (true, Some("echo" | "true")) => Some((0, now_unix_ns())),
            (true, Some("false")) => Some((1, now_unix_ns())),
            _ => None,
        };
        Ok(Arc::new(SimulatedProcess {
            pid,
            exit_status: Mutex::new(completed),
            signals: Mutex::new(Vec::new()),
            pty_size: Mutex::new((24, 80)),
            stdin_closed: Mutex::new(false),
        }))
    }
}

impl SandboxHypervisor for SimulatedHypervisor {
    fn create_vm(
        &self,
        _plan: &VmPlan,
        _assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        if let Some(dir) = restore_snapshot_dir {
            ensure!(
                dir.exists(),
                "restore snapshot directory does not exist: {}",
                dir.display()
            );
        }
        let base = self.next_pid.fetch_add(100, Ordering::Relaxed);
        Ok(Arc::new(SimulatedVmInstance {
            state: Mutex::new(SandboxState::Created),
            next_pid: Arc::new(AtomicU32::new(base + 1)),
            simulate_memory_snapshot: self.simulate_memory_snapshot,
        }))
    }
}

// ---------------------------------------------------------------------------
// Internal runtime records
// ---------------------------------------------------------------------------

struct ProcessRecord {
    exec_id: String,
    plan: ProcessPlan,
    stdio: StdioSpec,
    status: TaskStatus,
    pid: u32,
    exit_status: u32,
    exited_at_unix_ns: u64,
    pty_rows: u16,
    pty_cols: u16,
    io_closed: bool,
    handle: Option<Arc<dyn GuestProcessHandle>>,
}

impl ProcessRecord {
    fn refresh_exit(&mut self) {
        if let Some(ref handle) = self.handle {
            if let Some((code, ts)) = handle.try_exit_status() {
                self.status = TaskStatus::Stopped;
                self.exit_status = code;
                self.exited_at_unix_ns = ts;
            } else if handle.exit_lost() {
                self.status = TaskStatus::Unknown;
            }
        }
    }
}

struct ContainerRecord {
    id: String,
    bundle: PathBuf,
    role: ContainerRole,
    sandbox_id: String,
    main_process: ProcessRecord,
    execs: HashMap<String, ProcessRecord>,
}

struct SandboxRecord {
    id: String,
    state: SandboxState,
    plan: VmPlan,
    #[allow(dead_code)]
    measurement: Measurement,
    launch_digest: String,
    network_teardown: Option<NetworkTeardownPlan>,
    vm: Arc<dyn MicroVmInstance>,
    containers: Vec<String>,
    generation: u64,
    round: u64,
    checkpoints_taken: u64,
    last_manifest_digest: Option<String>,
}

/// Configuration options for [`RuntimeManager`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub policy: SecurityPolicy,
    pub assets: VmAssets,
    /// Optional pinned SHA-384 hex launch measurement digest (HIP-1146 §R2/§R3).
    pub expected_launch_digest: Option<String>,
    /// Optional measurement digest cache file.
    pub digest_cache_path: Option<PathBuf>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let data_dir = PathBuf::from(vm::default_data_dir());
        Self {
            policy: SecurityPolicy::hip1146_strict(),
            assets: VmAssets::default_from_data_dir(),
            expected_launch_digest: None,
            digest_cache_path: Some(data_dir.join("digests.json")),
        }
    }
}

struct RuntimeInner {
    sandboxes: HashMap<String, SandboxRecord>,
    containers: HashMap<String, ContainerRecord>,
    starting: HashSet<(String, String)>,
    checkpointing: HashSet<String>,
    shutdown_requested: bool,
    interrupted_tasks: bool,
    // One reference per admitted operation or retained CRI record. Admission
    // and shutdown share this lock. Releasing a reference never takes it.
    active: Arc<()>,
}

impl RuntimeInner {
    fn admit(&self) -> Result<Arc<()>> {
        ensure!(!self.shutdown_requested, "runtime is shutting down");
        Ok(Arc::clone(&self.active))
    }

    fn ensure_stopped(&mut self, id: &str) -> Result<()> {
        let ctr = self
            .containers
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
        for proc in std::iter::once(&mut ctr.main_process).chain(ctr.execs.values_mut()) {
            proc.refresh_exit();
            ensure!(
                matches!(proc.status, TaskStatus::Created | TaskStatus::Stopped)
                    && !self
                        .starting
                        .contains(&(id.to_owned(), proc.exec_id.clone())),
                "cannot delete container '{}' with active process '{}' ({:?})",
                id,
                proc.exec_id,
                proc.status
            );
        }
        Ok(())
    }
}

struct StartGuard<'a> {
    inner: &'a Mutex<RuntimeInner>,
    key: Option<(String, String)>,
}

impl<'a> StartGuard<'a> {
    fn disarm(&mut self) {
        self.key = None;
    }
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            if let Ok(mut inner) = self.inner.lock() {
                inner.starting.remove(&key);
            }
        }
    }
}

struct CheckpointGuard<'a> {
    inner: &'a Mutex<RuntimeInner>,
    sandbox_id: Option<String>,
}

impl<'a> CheckpointGuard<'a> {
    fn disarm(&mut self) {
        self.sandbox_id = None;
    }
}

impl Drop for CheckpointGuard<'_> {
    fn drop(&mut self) {
        if let Some(sb_id) = self.sandbox_id.take() {
            if let Ok(mut inner) = self.inner.lock() {
                inner.checkpointing.remove(&sb_id);
            }
        }
    }
}

/// Thread-safe Pod Sandbox and multi-container lifecycle manager.
pub struct RuntimeManager {
    config: RuntimeConfig,
    hypervisor: Arc<dyn SandboxHypervisor>,
    inner: Mutex<RuntimeInner>,
    state_notify: Condvar,
    shutdown: AtomicBool,
    shutdown_wakers: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
    next_placeholder_pid: AtomicU32,
    total_checkpoints: AtomicU64,
}

impl RuntimeManager {
    pub fn new(config: RuntimeConfig, hypervisor: Arc<dyn SandboxHypervisor>) -> Self {
        Self {
            config,
            hypervisor,
            inner: Mutex::new(RuntimeInner {
                sandboxes: HashMap::new(),
                containers: HashMap::new(),
                starting: HashSet::new(),
                checkpointing: HashSet::new(),
                shutdown_requested: false,
                interrupted_tasks: false,
                active: Arc::new(()),
            }),
            state_notify: Condvar::new(),
            shutdown: AtomicBool::new(false),
            shutdown_wakers: Mutex::new(Vec::new()),
            next_placeholder_pid: AtomicU32::new(50_000),
            total_checkpoints: AtomicU64::new(0),
        }
    }

    pub fn native(config: RuntimeConfig) -> Self {
        Self::new(config, Arc::new(NativeVmHypervisor::new()))
    }

    pub fn simulated(config: RuntimeConfig) -> Self {
        Self::new(config, Arc::new(SimulatedHypervisor::default()))
    }

    pub fn linux_process(config: RuntimeConfig) -> Self {
        Self::new(config, Arc::new(crate::linux_process::LinuxProcessHypervisor::new()))
    }

    /// Nested microVMs for the pods that ask, the node's kernel for the rest.
    pub fn split(config: RuntimeConfig) -> Self {
        Self::new(
            config,
            Arc::new(SplitHypervisor {
                own: Arc::new(NativeVmHypervisor::new()),
                shared: Arc::new(crate::linux_process::LinuxProcessHypervisor::new()),
            }),
        )
    }

    #[inline]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    pub(crate) fn admit(&self) -> Result<Arc<()>> {
        self.inner.lock().unwrap().admit()
    }

    /// Cleanup that cannot be retried through a retained CRI record requires
    /// reconciliation even if the task table is now empty.
    pub(crate) fn cleanup_failed(&self) {
        self.inner.lock().unwrap().interrupted_tasks = true;
    }

    /// Clearing the task table on forced shutdown does not prove that orphan
    /// processes, mounts, or network attachments have gone away.
    pub(crate) fn clean_shutdown(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.shutdown_requested && !inner.interrupted_tasks
    }

    /// Register a one-shot callback invoked immediately when [`Self::shutdown`] completes.
    /// Used by blocking ZAP listeners to wake up cleanly with zero idle polling.
    pub(crate) fn on_shutdown(&self, waker: impl FnOnce() + Send + 'static) {
        let mut wakers = self.shutdown_wakers.lock().unwrap();
        if self.shutdown.load(Ordering::Acquire) {
            drop(wakers);
            waker();
        } else {
            wakers.push(Box::new(waker));
        }
    }

    /// Create a Pod Sandbox or attach a workload container to an existing sandbox.
    pub fn create(&self, params: CreateParams) -> Result<u32> {
        self.create_for_pod(params, None)
    }

    pub(crate) fn create_for_pod(&self, params: CreateParams, pod: Option<(&str, &str)>) -> Result<u32> {
        let plan = VmPlan::from_bundle_dir(&params.id, &params.bundle, &self.config.policy)?;
        let placeholder_pid = self.next_placeholder_pid.fetch_add(1, Ordering::Relaxed);

        match plan.role {
            ContainerRole::Sandbox => {
                // Retain ownership through measurement and out-of-lock VM creation.
                let _creating = {
                    let inner = self.inner.lock().unwrap();
                    let active = inner.admit()?;
                    ensure!(
                        !inner.containers.contains_key(&params.id),
                        "container '{}' already exists",
                        params.id
                    );
                    ensure!(
                        !inner.sandboxes.contains_key(&plan.sandbox_id),
                        "sandbox '{}' already exists",
                        plan.sandbox_id
                    );
                    active
                };

                // Verify sealed checkpoint outside the runtime mutex if requested on create.
                let mut effective_snap_dir = params.restore_snapshot_dir.clone();
                let mut restored_gen = 1u64;
                let mut restored_round = 1u64;
                if let Some(ref ckpt_path) = params.restore_checkpoint_path {
                    let raw = std::fs::read(ckpt_path).with_context(|| {
                        format!("reading checkpoint manifest {}", ckpt_path.display())
                    })?;
                    let envelope: SealedManifestEnvelope = serde_json::from_slice(&raw)?;
                    let key = resolve_sealing_key(params.sealing_key.as_deref())?;
                    let manifest = unseal_manifest(
                        &envelope,
                        &key,
                        &envelope.bindings.owner,
                        &envelope.bindings.workload_id,
                        None,
                        None,
                    )?;
                    restored_gen = manifest.bindings.generation + 1;
                    restored_round = manifest.bindings.round + 1;
                    if effective_snap_dir.is_none() {
                        if let Some(parent) = ckpt_path.parent() {
                            let candidate = parent.join("memory-snapshot");
                            if candidate.exists() {
                                effective_snap_dir = Some(candidate);
                            }
                        }
                    }
                }

                // Compute & verify `vm-measure` SHA-384 launch measurement outside the lock.
                let mut cache = match &self.config.digest_cache_path {
                    Some(p) => Cache::open(p),
                    None => Cache::none(),
                };
                let measurement = plan.measure(&self.config.assets, &mut cache)?;
                let launch_digest = measurement.launch.register().hex();
                if let Some(ref expected) = self.config.expected_launch_digest {
                    ensure!(
                        launch_digest == *expected,
                        "HIP-1146 measured boot mismatch: expected launch digest {expected}, got {launch_digest}"
                    );
                }

                let vm_instance = self.hypervisor.create_vm_for_pod(
                    &plan,
                    &self.config.assets,
                    effective_snap_dir.as_deref(),
                    pod,
                )?;
                let net_teardown = plan.network.as_ref().map(|n| n.teardown_plan());

                let sandbox_id = plan.sandbox_id.clone();
                let process_plan = plan.process.clone();

                let mut inner = self.inner.lock().unwrap();
                // Shutdown can release the listener while the VM is being built.
                if inner.shutdown_requested
                    || inner.containers.contains_key(&params.id)
                    || inner.sandboxes.contains_key(&sandbox_id)
                {
                    let stopping = inner.shutdown_requested;
                    drop(inner);
                    if let Err(err) = vm_instance.stop() {
                        self.cleanup_failed();
                        return Err(err.context("stopping unregistered VM"));
                    }
                    ensure!(!stopping, "runtime is shutting down");
                    bail!(
                        "container '{}' or sandbox '{}' already exists",
                        params.id,
                        sandbox_id
                    );
                }

                inner.sandboxes.insert(
                    sandbox_id.clone(),
                    SandboxRecord {
                        id: sandbox_id.clone(),
                        state: SandboxState::Created,
                        plan,
                        measurement,
                        launch_digest,
                        network_teardown: net_teardown,
                        vm: vm_instance,
                        containers: vec![params.id.clone()],
                        generation: restored_gen,
                        round: restored_round,
                        checkpoints_taken: 0,
                        last_manifest_digest: None,
                    },
                );

                inner.containers.insert(
                    params.id.clone(),
                    ContainerRecord {
                        id: params.id,
                        bundle: params.bundle,
                        role: ContainerRole::Sandbox,
                        sandbox_id,
                        main_process: ProcessRecord {
                            exec_id: String::new(),
                            plan: process_plan,
                            stdio: params.stdio,
                            status: TaskStatus::Created,
                            pid: placeholder_pid,
                            exit_status: 0,
                            exited_at_unix_ns: 0,
                            pty_rows: 24,
                            pty_cols: 80,
                            io_closed: false,
                            handle: None,
                        },
                        execs: HashMap::new(),
                    },
                );
            }
            ContainerRole::Workload => {
                let mut inner = self.inner.lock().unwrap();
                ensure!(
                    !inner.containers.contains_key(&params.id),
                    "container '{}' already exists",
                    params.id
                );
                let sandbox = inner.sandboxes.get_mut(&plan.sandbox_id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "parent sandbox '{}' not found for workload container '{}'",
                        plan.sandbox_id,
                        params.id
                    )
                })?;
                ensure!(
                    matches!(sandbox.state, SandboxState::Created | SandboxState::Running),
                    "cannot attach workload container '{}' to sandbox '{}' in state {:?}",
                    params.id,
                    sandbox.id,
                    sandbox.state
                );
                sandbox.containers.push(params.id.clone());

                inner.containers.insert(
                    params.id.clone(),
                    ContainerRecord {
                        id: params.id,
                        bundle: params.bundle,
                        role: ContainerRole::Workload,
                        sandbox_id: plan.sandbox_id,
                        main_process: ProcessRecord {
                            exec_id: String::new(),
                            plan: plan.process,
                            stdio: params.stdio,
                            status: TaskStatus::Created,
                            pid: placeholder_pid,
                            exit_status: 0,
                            exited_at_unix_ns: 0,
                            pty_rows: 24,
                            pty_cols: 80,
                            io_closed: false,
                            handle: None,
                        },
                        execs: HashMap::new(),
                    },
                );
            }
        }

        Ok(placeholder_pid)
    }

    /// Start a sandbox microVM, workload container, or exec process.
    ///
    /// Never holds `self.inner` across blocking hypervisor operations (`vm.start()`,
    /// `vm.wait_ready()`, or `vm.spawn_process()`), so concurrent status/create/start
    /// RPCs on other sandboxes and containers never stall.
    pub fn start(&self, id: &str, exec_id: &str) -> Result<u32> {
        self.start_inner(id, exec_id, None)
    }

    pub(crate) fn start_inner(
        &self,
        id: &str,
        exec_id: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<u32> {
        ensure!(deadline.is_none() || !exec_id.is_empty(), "deadline requires exec");
        let start_key = (id.to_string(), exec_id.to_string());
        let (role, sandbox_id, vm, plan, stdio) = {
            let mut inner = self.inner.lock().unwrap();
            ensure!(
                !inner.starting.contains(&start_key),
                "process '{}' (exec='{}') is already starting",
                id,
                exec_id
            );
            let (role, sandbox_id) = {
                let ctr = inner
                    .containers
                    .get(id)
                    .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
                (ctr.role, ctr.sandbox_id.clone())
            };

            let (vm, plan, stdio) = if !exec_id.is_empty() {
                let vm = {
                    let sb = inner
                        .sandboxes
                        .get(&sandbox_id)
                        .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
                    ensure!(
                        sb.state == SandboxState::Running,
                        "cannot start exec '{}' when sandbox '{}' is {:?}",
                        exec_id,
                        sandbox_id,
                        sb.state
                    );
                    Arc::clone(&sb.vm)
                };
                let ctr = inner.containers.get_mut(id).unwrap();
                ctr.main_process.refresh_exit();
                ensure!(
                    ctr.main_process.status == TaskStatus::Running,
                    "cannot start exec in non-running container '{id}'"
                );
                let proc = ctr
                    .execs
                    .get(exec_id)
                    .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?;
                ensure!(
                    proc.status == TaskStatus::Created,
                    "exec '{}' is in state {:?}, expected CREATED",
                    exec_id,
                    proc.status
                );
                (vm, proc.plan.clone(), proc.stdio.clone())
            } else {
                match role {
                    ContainerRole::Sandbox => {
                        let sb = inner
                            .sandboxes
                            .get(&sandbox_id)
                            .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
                        ensure!(
                            matches!(sb.state, SandboxState::Created | SandboxState::Checkpointed),
                            "sandbox '{}' cannot start from state {:?}",
                            sandbox_id,
                            sb.state
                        );
                        let vm = Arc::clone(&sb.vm);
                        let ctr = inner.containers.get(id).unwrap();
                        (
                            vm,
                            ctr.main_process.plan.clone(),
                            ctr.main_process.stdio.clone(),
                        )
                    }
                    ContainerRole::Workload => {
                        let vm = {
                            let sb = inner
                                .sandboxes
                                .get(&sandbox_id)
                                .ok_or_else(|| {
                                    anyhow::anyhow!("sandbox '{}' not found", sandbox_id)
                                })?;
                            ensure!(
                                sb.state == SandboxState::Running,
                                "parent sandbox '{}' must be RUNNING before starting workload container '{}' (state={:?})",
                                sandbox_id,
                                id,
                                sb.state
                            );
                            Arc::clone(&sb.vm)
                        };
                        let ctr = inner.containers.get(id).unwrap();
                        ensure!(
                            ctr.main_process.status == TaskStatus::Created,
                            "workload container '{}' is in state {:?}, expected CREATED",
                            id,
                            ctr.main_process.status
                        );
                        (
                            vm,
                            ctr.main_process.plan.clone(),
                            ctr.main_process.stdio.clone(),
                        )
                    }
                }
            };

            inner.starting.insert(start_key.clone());
            (role, sandbox_id, vm, plan, stdio)
        };

        let mut start_guard = StartGuard {
            inner: &self.inner,
            key: Some(start_key.clone()),
        };

        // Execute blocking hypervisor boot/ready/spawn outside the runtime mutex.
        if exec_id.is_empty() && role == ContainerRole::Sandbox {
            vm.start()?;
            vm.wait_ready()?;
        }
        let handle = match deadline {
            Some(deadline) => vm.spawn_timed_exec(id, &plan, &stdio, deadline)?,
            None => vm.spawn_task(id, !exec_id.is_empty(), &plan, &stdio)?,
        };
        let pid = handle.pid();

        let mut inner = self.inner.lock().unwrap();
        inner.starting.remove(&start_key);
        start_guard.disarm();

        if !exec_id.is_empty() {
            let Some(ctr) = inner.containers.get_mut(id) else {
                drop(inner);
                let _ = handle.send_signal(9);
                bail!("container '{}' removed while starting exec '{}'", id, exec_id);
            };
            let Some(proc) = ctr.execs.get_mut(exec_id) else {
                drop(inner);
                let _ = handle.send_signal(9);
                bail!("exec '{}' removed while starting in '{}'", exec_id, id);
            };
            proc.pid = pid;
            proc.status = TaskStatus::Running;
            proc.handle = Some(handle);
            self.state_notify.notify_all();
            return Ok(pid);
        }

        if role == ContainerRole::Sandbox {
            let Some(sb) = inner.sandboxes.get_mut(&sandbox_id) else {
                drop(inner);
                let _ = handle.send_signal(9);
                let _ = vm.stop();
                bail!("sandbox '{}' removed while starting", sandbox_id);
            };
            sb.state = SandboxState::Running;
        }
        let Some(ctr) = inner.containers.get_mut(id) else {
            drop(inner);
            let _ = handle.send_signal(9);
            if role == ContainerRole::Sandbox {
                let _ = vm.stop();
            }
            bail!("container '{}' removed while starting", id);
        };
        ctr.main_process.pid = pid;
        ctr.main_process.status = TaskStatus::Running;
        ctr.main_process.handle = Some(handle);
        self.state_notify.notify_all();
        Ok(pid)
    }

    /// Query state of a container or exec process.
    pub fn state(&self, id: &str, exec_id: &str) -> Result<TaskState> {
        let mut inner = self.inner.lock().unwrap();
        let sandbox_id = inner
            .containers
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?
            .sandbox_id
            .clone();

        let (backend, launch_digest) = {
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            (sb.plan.backend, sb.launch_digest.clone())
        };

        let ctr = inner.containers.get_mut(id).unwrap();
        let proc = if exec_id.is_empty() {
            &mut ctr.main_process
        } else {
            ctr.execs
                .get_mut(exec_id)
                .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?
        };
        proc.refresh_exit();

        Ok(TaskState {
            id: ctr.id.clone(),
            bundle: ctr.bundle.clone(),
            pid: proc.pid,
            status: proc.status,
            stdin: proc.stdio.stdin.clone(),
            stdout: proc.stdio.stdout.clone(),
            stderr: proc.stdio.stderr.clone(),
            terminal: proc.stdio.terminal || proc.plan.terminal,
            exit_status: proc.exit_status,
            exited_at_unix_ns: proc.exited_at_unix_ns,
            exec_id: proc.exec_id.clone(),
            role: ctr.role,
            sandbox_id,
            vmm_backend: backend,
            launch_digest,
            pty_rows: proc.pty_rows,
            pty_cols: proc.pty_cols,
            io_closed: proc.io_closed,
        })
    }

    /// List all PIDs belonging to a container (main process + exec processes).
    pub fn pids(&self, id: &str) -> Result<Vec<ProcessInfo>> {
        let mut inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;

        ctr.main_process.refresh_exit();
        let mut list = vec![ProcessInfo {
            pid: ctr.main_process.pid,
            exec_id: String::new(),
            status: ctr.main_process.status,
        }];
        for proc in ctr.execs.values_mut() {
            proc.refresh_exit();
            list.push(ProcessInfo {
                pid: proc.pid,
                exec_id: proc.exec_id.clone(),
                status: proc.status,
            });
        }
        list.sort_by_key(|p| p.pid);
        Ok(list)
    }

    /// Pause the sandbox microVM vCPUs and mark attached running containers PAUSED.
    pub fn pause(&self, id: &str) -> Result<()> {
        let (sandbox_id, vm) = {
            let inner = self.inner.lock().unwrap();
            let sandbox_id = inner
                .containers
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?
                .sandbox_id
                .clone();
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            ensure!(
                sb.state == SandboxState::Running,
                "cannot pause sandbox '{}' from state {:?}",
                sandbox_id,
                sb.state
            );
            (sandbox_id, Arc::clone(&sb.vm))
        };

        vm.pause()?;

        let mut inner = self.inner.lock().unwrap();
        let attached = {
            let sb = inner
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            sb.state = SandboxState::Paused;
            sb.containers.clone()
        };

        for cid in attached {
            if let Some(ctr) = inner.containers.get_mut(&cid) {
                if ctr.main_process.status == TaskStatus::Running {
                    ctr.main_process.status = TaskStatus::Paused;
                }
                for proc in ctr.execs.values_mut() {
                    if proc.status == TaskStatus::Running {
                        proc.status = TaskStatus::Paused;
                    }
                }
            }
        }
        Ok(())
    }

    /// Resume a paused sandbox microVM and restore attached containers to RUNNING.
    pub fn resume(&self, id: &str) -> Result<()> {
        let (sandbox_id, vm) = {
            let inner = self.inner.lock().unwrap();
            let sandbox_id = inner
                .containers
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?
                .sandbox_id
                .clone();
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            ensure!(
                sb.state == SandboxState::Paused,
                "cannot resume sandbox '{}' from state {:?}",
                sandbox_id,
                sb.state
            );
            (sandbox_id, Arc::clone(&sb.vm))
        };

        vm.resume()?;

        let mut inner = self.inner.lock().unwrap();
        let attached = {
            let sb = inner
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            sb.state = SandboxState::Running;
            sb.containers.clone()
        };

        for cid in attached {
            if let Some(ctr) = inner.containers.get_mut(&cid) {
                if ctr.main_process.status == TaskStatus::Paused {
                    ctr.main_process.status = TaskStatus::Running;
                }
                for proc in ctr.execs.values_mut() {
                    if proc.status == TaskStatus::Paused {
                        proc.status = TaskStatus::Running;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn reopen_container_log(&self, id: &str) -> Result<()> {
        // Clone only the main handle. Never block the inventory on filesystem I/O.
        let handle = self
            .inner
            .lock()
            .unwrap()
            .containers
            .get(id)
            .and_then(|ctr| ctr.main_process.handle.clone())
            .ok_or_else(|| anyhow::anyhow!("no running process for CRI log"))?;
        handle.reopen_container_log()
    }

    /// Forward a POSIX signal to a container process or exec process (or all processes in container).
    pub fn kill(&self, id: &str, exec_id: &str, signal: u32, all: bool) -> Result<()> {
        let (primary_handle, extra_handles) = {
            let inner = self.inner.lock().unwrap();
            let ctr = inner
                .containers
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;

            if !exec_id.is_empty() {
                let proc = ctr
                    .execs
                    .get(exec_id)
                    .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?;
                (proc.handle.clone(), Vec::new())
            } else {
                let extras = if all {
                    ctr.execs
                        .values()
                        .filter_map(|p| p.handle.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                (ctr.main_process.handle.clone(), extras)
            }
        };

        let mut delivered = Ok(());
        for handle in primary_handle.iter().chain(&extra_handles) {
            delivered = delivered.and(handle.send_signal(signal));
        }

        let mut inner = self.inner.lock().unwrap();
        if let Some(ctr) = inner.containers.get_mut(id) {
            if !exec_id.is_empty() {
                if let Some(proc) = ctr.execs.get_mut(exec_id) {
                    proc.refresh_exit();
                }
            } else {
                ctr.main_process.refresh_exit();
                if all {
                    for proc in ctr.execs.values_mut() {
                        proc.refresh_exit();
                    }
                }
            }
        }
        self.state_notify.notify_all();
        delivered
    }

    /// Register a new exec process inside an existing container (started via `start(id, exec_id)`).
    pub fn exec(&self, params: ExecParams) -> Result<()> {
        ensure!(!params.exec_id.is_empty(), "exec_id must not be empty");
        ensure!(!params.args.is_empty(), "exec args must not be empty");

        let mut inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get_mut(&params.container_id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", params.container_id))?;
        ensure!(
            !ctr.execs.contains_key(&params.exec_id),
            "exec '{}' already exists in container '{}'",
            params.exec_id,
            params.container_id
        );

        ensure!(!crate::checks::requested(&ctr.main_process.plan), "exec disabled for private checks");
        let mut exec_plan = ctr.main_process.plan.clone();
        exec_plan.args = params.args;
        for (k, v) in params.env {
            exec_plan.env.insert(k, v);
        }
        if let Some(cwd) = params.cwd {
            exec_plan.cwd = cwd;
        }
        exec_plan.terminal = params.stdio.terminal;

        let placeholder_pid = self.next_placeholder_pid.fetch_add(1, Ordering::Relaxed);
        ctr.execs.insert(
            params.exec_id.clone(),
            ProcessRecord {
                exec_id: params.exec_id,
                plan: exec_plan,
                stdio: params.stdio,
                status: TaskStatus::Created,
                pid: placeholder_pid,
                exit_status: 0,
                exited_at_unix_ns: 0,
                pty_rows: 24,
                pty_cols: 80,
                io_closed: false,
                handle: None,
            },
        );
        Ok(())
    }

    /// Resize the PTY for a container or exec process.
    pub fn resize_pty(&self, id: &str, exec_id: &str, width: u32, height: u32) -> Result<()> {
        let cols = u16::try_from(width.clamp(1, u16::MAX as u32)).unwrap_or(80);
        let rows = u16::try_from(height.clamp(1, u16::MAX as u32)).unwrap_or(24);

        let mut inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
        let proc = if exec_id.is_empty() {
            &mut ctr.main_process
        } else {
            ctr.execs
                .get_mut(exec_id)
                .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?
        };

        proc.pty_rows = rows;
        proc.pty_cols = cols;
        if let Some(ref handle) = proc.handle {
            handle.resize_pty(rows, cols)?;
        }
        Ok(())
    }

    /// Close the stdin I/O stream of a container or exec process.
    pub fn close_io(&self, id: &str, exec_id: &str, stdin: bool) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
        let proc = if exec_id.is_empty() {
            &mut ctr.main_process
        } else {
            ctr.execs
                .get_mut(exec_id)
                .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?
        };
        if stdin {
            proc.io_closed = true;
            if let Some(ref handle) = proc.handle {
                handle.close_stdin()?;
            }
        }
        Ok(())
    }

    /// Update resource bounds for a sandbox (validated against HIP-1146 policy maxima).
    pub fn update(&self, params: UpdateResourcesParams) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let sandbox_id = inner
            .containers
            .get(&params.id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", params.id))?
            .sandbox_id
            .clone();

        let sb = inner
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;

        if let Some(cpus) = params.cpus {
            ensure!(
                cpus >= 1 && cpus <= self.config.policy.max_vcpus,
                "updated vCPUs {} out of allowed range 1..={}",
                cpus,
                self.config.policy.max_vcpus
            );
            sb.plan.cpus = cpus;
        }
        if let Some(mem) = params.memory_mb {
            ensure!(
                mem >= crate::oci::MIN_MEMORY_MB && mem <= self.config.policy.max_memory_mb,
                "updated memory {} MiB out of allowed range {}..={}",
                mem,
                crate::oci::MIN_MEMORY_MB,
                self.config.policy.max_memory_mb
            );
            sb.plan.memory_mb = mem;
        }
        Ok(())
    }

    /// Return the exit outcome for a container or exec process.
    pub fn wait(&self, id: &str, exec_id: &str) -> Result<ExitOutcome> {
        let handle_to_wait = {
            let mut inner = self.inner.lock().unwrap();
            let ctr = inner
                .containers
                .get_mut(id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
            let proc = if exec_id.is_empty() {
                &mut ctr.main_process
            } else {
                ctr.execs
                    .get_mut(exec_id)
                    .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?
            };
            proc.refresh_exit();
            if proc.status == TaskStatus::Stopped {
                return Ok(ExitOutcome {
                    pid: proc.pid,
                    exit_status: proc.exit_status,
                    exited_at_unix_ns: proc.exited_at_unix_ns,
                });
            }
            proc.handle.clone()
        };

        if let Some(handle) = handle_to_wait {
            let _ = handle.wait_exit();
            ensure!(!handle.exit_lost(), "process exit unconfirmed");
        }

        let mut inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
        let proc = if exec_id.is_empty() {
            &mut ctr.main_process
        } else {
            ctr.execs
                .get_mut(exec_id)
                .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?
        };
        proc.refresh_exit();
        ensure!(
            proc.status == TaskStatus::Stopped,
            "process '{}' (exec='{}') is still {:?}",
            id,
            exec_id,
            proc.status
        );
        Ok(ExitOutcome {
            pid: proc.pid,
            exit_status: proc.exit_status,
            exited_at_unix_ns: proc.exited_at_unix_ns,
        })
    }

    /// Block until a container or exec process exits (supporting containerd `Task.Wait`
    /// semantics where `Wait` may be invoked while the task is `CREATED` or long-running).
    pub fn wait_blocking(&self, id: &str, exec_id: &str) -> Result<ExitOutcome> {
        loop {
            let handle_to_wait = {
                let mut inner = self.inner.lock().unwrap();
                if inner.shutdown_requested {
                    bail!("runtime is shutting down");
                }
                let ctr = inner
                    .containers
                    .get_mut(id)
                    .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
                let proc = if exec_id.is_empty() {
                    &mut ctr.main_process
                } else {
                    ctr.execs.get_mut(exec_id).ok_or_else(|| {
                        anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id)
                    })?
                };
                proc.refresh_exit();
                if proc.status == TaskStatus::Stopped {
                    return Ok(ExitOutcome {
                        pid: proc.pid,
                        exit_status: proc.exit_status,
                        exited_at_unix_ns: proc.exited_at_unix_ns,
                    });
                }
                if let Some(handle) = proc.handle.clone() {
                    Some(handle)
                } else {
                    // Process is still CREATED (not yet started); wait for start/delete/shutdown.
                    let (_guard, _) = self
                        .state_notify
                        .wait_timeout(inner, std::time::Duration::from_millis(250))
                        .unwrap();
                    continue;
                }
            };

            if let Some(handle) = handle_to_wait {
                if handle.wait_exit().is_some() {
                    continue;
                }
                ensure!(!handle.exit_lost(), "process exit unconfirmed");
                // `SimulatedHypervisor::wait_exit` returns `None` immediately when running;
                // yield briefly on `state_notify` so kill/delete/shutdown wakes us without spinning.
                let inner = self.inner.lock().unwrap();
                let (_guard, _) = self
                    .state_notify
                    .wait_timeout(inner, std::time::Duration::from_millis(25))
                    .unwrap();
            }
        }
    }

    // Snapshot process handles without holding the runtime lock during procfs I/O.
    fn local_roots(&self, id: &str, pid: u32) -> Option<Vec<(u32, u64)>> {
        let inner = self.inner.lock().unwrap();
        let ctr = inner.containers.get(id)?;
        if ctr.role != ContainerRole::Workload || ctr.main_process.status != TaskStatus::Running {
            return None;
        }
        let main = ctr.main_process.handle.as_ref()?;
        if main.pid() != pid || main.try_exit_status().is_some() {
            return None;
        }
        let mut roots = vec![(pid, main.local_start_ticks()?)];
        for task in ctr.execs.values() {
            if task.status != TaskStatus::Running {
                continue;
            }
            let handle = task.handle.as_ref()?;
            if handle.try_exit_status().is_none() {
                roots.push((handle.pid(), handle.local_start_ticks()?));
            }
        }
        roots.sort_unstable();
        Some(roots)
    }

    pub(crate) fn process_memory(
        &self,
        id: &str,
        pid: u32,
    ) -> Option<(crate::process_memory::Footprint, u64)> {
        let roots = self.local_roots(id, pid)?;
        let sample = crate::process_memory::sample(Path::new("/proc"), &roots)?;
        (roots == self.local_roots(id, pid)?).then(|| (sample, now_unix_ns()))
    }

    /// Collect sandbox & container runtime metrics.
    pub fn stats(&self, id: &str) -> Result<ContainerStats> {
        let inner = self.inner.lock().unwrap();
        let ctr = inner
            .containers
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
        let sb = inner
            .sandboxes
            .get(&ctr.sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", ctr.sandbox_id))?;

        let mut active_processes = 0usize;
        for cid in &sb.containers {
            if let Some(c) = inner.containers.get(cid) {
                if matches!(
                    c.main_process.status,
                    TaskStatus::Running | TaskStatus::Paused
                ) {
                    active_processes += 1;
                }
                active_processes += c
                    .execs
                    .values()
                    .filter(|p| matches!(p.status, TaskStatus::Running | TaskStatus::Paused))
                    .count();
            }
        }

        Ok(ContainerStats {
            id: ctr.id.clone(),
            sandbox_id: sb.id.clone(),
            vmm_backend: sb.plan.backend,
            sandbox_state: sb.state,
            cpus: sb.plan.cpus,
            memory_mb: sb.plan.memory_mb,
            active_processes,
            checkpoints_taken: sb.checkpoints_taken,
            generation: sb.generation,
            exclusive_guest_cid: host_exclusive_guest_cid(),
            guest_cid: sb.vm.guest_cid(),
            launch_digest: sb.launch_digest.clone(),
        })
    }

    /// Seal a Pod Sandbox checkpoint using `vm-store` AES-256-GCM authenticated
    /// manifests plus optional live memory snapshot (strict superset over Kata).
    ///
    /// Releases `self.inner` before memory snapshot, disk hashing, and manifest I/O.
    pub fn checkpoint(&self, params: CheckpointParams) -> Result<CheckpointReceipt> {
        let (sandbox_id, vm, was_running, cpus, memory_mb, launch_digest, next_gen, next_round, parent_manifest_digest) = {
            let mut inner = self.inner.lock().unwrap();
            let sandbox_id = inner
                .containers
                .get(&params.id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", params.id))?
                .sandbox_id
                .clone();

            ensure!(
                !inner.checkpointing.contains(&sandbox_id),
                "sandbox '{}' already has a checkpoint in progress",
                sandbox_id
            );
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            ensure!(
                matches!(sb.state, SandboxState::Running | SandboxState::Paused),
                "cannot checkpoint sandbox '{}' from state {:?}",
                sandbox_id,
                sb.state
            );
            let snapshot = (
                sandbox_id.clone(),
                Arc::clone(&sb.vm),
                sb.state == SandboxState::Running,
                sb.plan.cpus,
                sb.plan.memory_mb,
                sb.launch_digest.clone(),
                sb.generation + 1,
                sb.round + 1,
                sb.last_manifest_digest.clone(),
            );
            inner.checkpointing.insert(sandbox_id);
            snapshot
        };

        let mut ckpt_guard = CheckpointGuard {
            inner: &self.inner,
            sandbox_id: Some(sandbox_id.clone()),
        };

        std::fs::create_dir_all(&params.checkpoint_dir).with_context(|| {
            format!(
                "creating checkpoint dir {}",
                params.checkpoint_dir.display()
            )
        })?;

        if was_running {
            vm.pause()?;
            if let Some(sb) = self.inner.lock().unwrap().sandboxes.get_mut(&sandbox_id) {
                sb.state = SandboxState::Paused;
            }
        }

        let mem_dir = params.checkpoint_dir.join("memory-snapshot");
        let took_memory_snapshot = if params.include_memory {
            vm.snapshot(&mem_dir)?
        } else {
            false
        };

        let kind = if took_memory_snapshot {
            SuspendKind::FullSuspend
        } else {
            SuspendKind::DiskOnly
        };

        // Compute deterministic disk chunk root over rootfs state (or logical disk descriptor).
        let (disk_size, chunk_hashes) = hash_rootfs_or_descriptor(&self.config.assets, &sandbox_id)?;
        let disk_root = compute_disk_root(disk_size, &chunk_hashes);
        let compat = CompatSpec::current_host(cpus, memory_mb * 1024 * 1024);

        let bindings = ManifestBindings {
            owner: params.owner.clone(),
            workload_id: sandbox_id.clone(),
            generation: next_gen,
            round: next_round,
            image_digest: launch_digest,
            compat,
            parent_manifest_digest,
            disk_root: disk_root.clone(),
            kind: kind.clone(),
        };

        let manifest = PortableManifest {
            bindings,
            disk: DiskArtifact {
                disk_size,
                chunk_size: CHUNK_SIZE,
                chunk_hashes,
            },
            memory_state: None,
            created_at_unix: now_unix_secs(),
        };

        let key = resolve_sealing_key(params.sealing_key.as_deref())?;
        let envelope = seal_manifest(&manifest, &key)?;
        let manifest_path = params.checkpoint_dir.join("manifest.sealed.json");
        std::fs::write(&manifest_path, serde_json::to_vec(&envelope)?)?;

        let mut inner = self.inner.lock().unwrap();
        inner.checkpointing.remove(&sandbox_id);
        ckpt_guard.disarm();
        let sb = inner
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or_else(|| anyhow::anyhow!("sandbox '{}' removed during checkpoint", sandbox_id))?;
        sb.generation = next_gen;
        sb.round = next_round;
        sb.checkpoints_taken += 1;
        sb.last_manifest_digest = Some(envelope.manifest_digest.clone());
        sb.state = SandboxState::Checkpointed;
        self.total_checkpoints.fetch_add(1, Ordering::Relaxed);

        Ok(CheckpointReceipt {
            sandbox_id,
            generation: next_gen,
            round: next_round,
            kind,
            manifest_digest: envelope.manifest_digest,
            disk_root,
            sealed_manifest_path: manifest_path,
            memory_snapshot_dir: took_memory_snapshot.then_some(mem_dir),
        })
    }

    /// Verify an AES-256-GCM sealed `vm-store` checkpoint and thaw the sandbox.
    pub fn restore(&self, params: RestoreParams) -> Result<PortableManifest> {
        let manifest_path = params.checkpoint_dir.join("manifest.sealed.json");
        let raw = std::fs::read(&manifest_path)
            .with_context(|| format!("reading sealed manifest {}", manifest_path.display()))?;
        let envelope: SealedManifestEnvelope = serde_json::from_slice(&raw)?;
        let key = resolve_sealing_key(params.sealing_key.as_deref())?;

        let (sandbox_id, expected_compat, expected_digest) = {
            let inner = self.inner.lock().unwrap();
            let sandbox_id = inner
                .containers
                .get(&params.id)
                .ok_or_else(|| anyhow::anyhow!("container '{}' not found", params.id))?
                .sandbox_id
                .clone();
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            (
                sandbox_id,
                CompatSpec::current_host(sb.plan.cpus, sb.plan.memory_mb * 1024 * 1024),
                sb.launch_digest.clone(),
            )
        };

        let manifest = unseal_manifest(
            &envelope,
            &key,
            &params.owner,
            &sandbox_id,
            Some(&expected_digest),
            Some(&expected_compat),
        )?;

        let vm_to_resume = {
            let inner = self.inner.lock().unwrap();
            let sb = inner
                .sandboxes
                .get(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            ensure!(
                manifest.bindings.round >= sb.round,
                "fencing violation: checkpoint round {} is older than active round {}",
                manifest.bindings.round,
                sb.round
            );
            matches!(sb.state, SandboxState::Checkpointed | SandboxState::Paused)
                .then(|| Arc::clone(&sb.vm))
        };

        if let Some(vm) = vm_to_resume {
            vm.resume()?;
        }

        let mut inner = self.inner.lock().unwrap();
        let attached = {
            let sb = inner
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or_else(|| anyhow::anyhow!("sandbox '{}' not found", sandbox_id))?;
            if matches!(sb.state, SandboxState::Checkpointed | SandboxState::Paused) {
                sb.state = SandboxState::Running;
            }
            sb.round = manifest.bindings.round + 1;
            sb.containers.clone()
        };

        for cid in attached {
            if let Some(ctr) = inner.containers.get_mut(&cid) {
                if ctr.main_process.status == TaskStatus::Paused {
                    ctr.main_process.status = TaskStatus::Running;
                }
            }
        }

        Ok(manifest)
    }

    /// A failed start can release its name only if the runtime still has
    /// the original unstarted task, with no launch in progress.
    pub(crate) fn never_started(&self, id: &str) -> bool {
        let inner = self.inner.lock().unwrap();
        !inner.starting.contains(&(id.to_owned(), String::new()))
            && inner.containers.get(id).is_some_and(|c| {
                c.main_process.status == TaskStatus::Created && c.main_process.handle.is_none()
            })
    }

    // A placeholder with no live handle is removable but has not exited.
    pub(crate) fn ensure_exited(&self, id: &str) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        inner.ensure_stopped(id)?;
        ensure!(
            inner.containers[id].main_process.status == TaskStatus::Stopped,
            "container '{id}' exit unconfirmed"
        );
        Ok(())
    }

    pub(crate) fn stop_workload(&self, id: &str, grace: Duration) -> Result<TaskState> {
        let handles = {
            let inner = self.inner.lock().unwrap();
            let ctr = inner.containers.get(id).context("container not found")?;
            ensure!(ctr.role == ContainerRole::Workload, "not a workload");
            std::iter::once(&ctr.main_process)
                .chain(ctr.execs.values())
                .filter_map(|p| p.handle.clone())
                .collect::<Vec<_>>()
        };

        // One budget for all processes. Never wait with the inventory locked.
        let signal = |sig, budget: Duration| -> Result<bool> {
            self.kill(id, "", sig, true)?;
            let until = Instant::now() + budget;
            for handle in &handles {
                let remaining = until.saturating_duration_since(Instant::now());
                if handle.wait_exit_for(remaining).is_none() {
                    ensure!(!handle.exit_lost(), "container '{id}' exit unconfirmed");
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if grace.is_zero() || !signal(15, grace)? {
            ensure!(
                signal(9, Duration::from_secs(2))?,
                "container '{id}' did not exit after KILL"
            );
        }
        self.ensure_exited(id)?;
        self.state(id, "")
    }

    /// CRI removal may be retried after a failed DEL. Never free networking
    /// or mounts until both the task and its execs have actually exited.
    pub(crate) fn stop_cri(&self, id: &str, remove: bool) -> Result<()> {
        if !self.inner.lock().unwrap().containers.contains_key(id) {
            return Ok(());
        }
        self.kill(id, "", 9, true)?;
        if remove {
            self.delete(id, "")?;
        } else {
            self.inner.lock().unwrap().ensure_stopped(id)?;
        }
        Ok(())
    }

    /// Delete a stopped workload container, exec process, or Pod Sandbox (reclaiming VM & netns).
    pub fn delete(&self, id: &str, exec_id: &str) -> Result<ExitOutcome> {
        let (outcome, removed_sb, _teardown) = {
            let mut inner = self.inner.lock().unwrap();

            if !exec_id.is_empty() {
                ensure!(
                    !inner
                        .starting
                        .contains(&(id.to_owned(), exec_id.to_owned())),
                    "cannot delete starting exec '{}' in '{}'",
                    exec_id,
                    id
                );
                let ctr = inner
                    .containers
                    .get_mut(id)
                    .ok_or_else(|| anyhow::anyhow!("container '{}' not found", id))?;
                if let Some(proc) = ctr.execs.get_mut(exec_id) {
                    proc.refresh_exit();
                    ensure!(
                        matches!(proc.status, TaskStatus::Created | TaskStatus::Stopped),
                        "cannot delete running exec '{}' in '{}'",
                        exec_id,
                        id
                    );
                }
                let proc = ctr
                    .execs
                    .remove(exec_id)
                    .ok_or_else(|| anyhow::anyhow!("exec '{}' not found in '{}'", exec_id, id))?;
                return Ok(ExitOutcome {
                    pid: proc.pid,
                    exit_status: proc.exit_status,
                    exited_at_unix_ns: proc.exited_at_unix_ns,
                });
            }

            inner.ensure_stopped(id)?;
            let ctr = &inner.containers[id];
            let (role, sandbox_id) = (ctr.role, ctr.sandbox_id.clone());

            let removed_sb = if role == ContainerRole::Sandbox {
                // Ensure no workload containers remain attached to this sandbox.
                if let Some(sb) = inner.sandboxes.get(&sandbox_id) {
                    let remaining_workloads: Vec<&String> =
                        sb.containers.iter().filter(|c| *c != id).collect();
                    ensure!(
                        remaining_workloads.is_empty(),
                        "cannot delete sandbox '{}' while workload containers are still attached: {:?}",
                        sandbox_id,
                        remaining_workloads
                    );
                }
                inner.sandboxes.remove(&sandbox_id)
            } else {
                if let Some(sb) = inner.sandboxes.get_mut(&sandbox_id) {
                    sb.containers.retain(|c| c != id);
                }
                None
            };

            let ctr = inner.containers.remove(id).unwrap();
            self.state_notify.notify_all();
            (
                ExitOutcome {
                    pid: ctr.main_process.pid,
                    exit_status: ctr.main_process.exit_status,
                    exited_at_unix_ns: ctr.main_process.exited_at_unix_ns,
                },
                removed_sb,
                Arc::clone(&inner.active),
            )
        };

        if let Some(sb) = removed_sb {
            if let Err(err) = sb.vm.stop() {
                self.cleanup_failed();
                return Err(err.context("stopping deleted sandbox"));
            }
            let _network = sb.network_teardown;
        }
        Ok(outcome)
    }

    /// Request runtime daemon shutdown (refused unless `now == true` or all containers are deleted).
    pub fn shutdown(&self, now: bool) -> Result<()> {
        let vms_to_stop: Vec<Arc<dyn MicroVmInstance>> = {
            let mut inner = self.inner.lock().unwrap();
            let busy = !inner.containers.is_empty()
                || !inner.starting.is_empty()
                || !inner.checkpointing.is_empty()
                || Arc::strong_count(&inner.active) != 1;
            if !now && (busy || inner.interrupted_tasks) {
                bail!("cannot shutdown runtime with active tasks or unfinished cleanup");
            }
            inner.interrupted_tasks |= busy;
            let vms = if now {
                let drained: Vec<_> = inner
                    .sandboxes
                    .drain()
                    .map(|(_, sb)| sb.vm)
                    .collect();
                inner.containers.clear();
                drained
            } else {
                Vec::new()
            };
            inner.shutdown_requested = true;
            self.shutdown.store(true, Ordering::Release);
            self.state_notify.notify_all();
            vms
        };
        for vm in vms_to_stop {
            let _ = vm.stop();
        }
        let wakers: Vec<_> = self.shutdown_wakers.lock().unwrap().drain(..).collect();
        for waker in wakers {
            waker();
        }
        Ok(())
    }

    pub fn total_checkpoints(&self) -> u64 {
        self.total_checkpoints.load(Ordering::Relaxed)
    }
}

fn resolve_sealing_key(override_key: Option<&str>) -> Result<SealingKey> {
    if let Some(raw) = override_key {
        return SealingKey::from_passphrase_or_hex(raw);
    }
    if let Ok(raw) = std::env::var("HANZO_VM_SEAL_KEY") {
        return SealingKey::from_passphrase_or_hex(&raw);
    }
    if let Ok(raw) = std::env::var("VM_SEAL_KEY") {
        return SealingKey::from_passphrase_or_hex(&raw);
    }
    bail!(
        "checkpoint sealing key not configured: set HANZO_VM_SEAL_KEY or VM_SEAL_KEY, \
         or supply an explicit sealing_key"
    )
}

#[inline]
fn is_all_zero_safe(slice: &[u8]) -> bool {
    let (chunks, rem) = slice.as_chunks::<8>();
    for c in chunks {
        if u64::from_ne_bytes(*c) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

fn hash_rootfs_or_descriptor(assets: &VmAssets, sandbox_id: &str) -> Result<(u64, Vec<String>)> {
    use std::io::Read;
    match std::fs::File::open(&assets.rootfs_image_path) {
        Ok(mut file) => {
            let size = file.metadata()?.len();
            if size == 0 {
                return Ok((0, Vec::new()));
            }
            let mut buf = [0u8; CHUNK_SIZE];
            let mut hashes = Vec::with_capacity((size as usize).div_ceil(CHUNK_SIZE));
            loop {
                let mut read_total = 0;
                while read_total < CHUNK_SIZE {
                    let n = file.read(&mut buf[read_total..])?;
                    if n == 0 {
                        break;
                    }
                    read_total += n;
                }
                if read_total == 0 {
                    break;
                }
                let slice = &buf[..read_total];
                if is_all_zero_safe(slice) {
                    hashes.push("ZERO".to_string());
                } else {
                    hashes.push(blake3::hash(slice).to_hex().to_string());
                }
            }
            Ok((size, hashes))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let descriptor = format!("hanzo-container-disk:{sandbox_id}");
            let hash = blake3::hash(descriptor.as_bytes()).to_hex().to_string();
            Ok((CHUNK_SIZE as u64, vec![hash]))
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "opening rootfs {} for checkpoint digest",
                assets.rootfs_image_path.display()
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::oci::{
        OciCpu, OciLinux, OciMemory, OciNamespace, OciProcess, OciResources, OciRoot, OciSpec,
        CRI_CONTAINER_TYPE, CRI_SANDBOX_ID,
    };

    struct Named(&'static str);

    impl SandboxHypervisor for Named {
        fn create_vm(
            &self,
            _plan: &VmPlan,
            _assets: &VmAssets,
            _restore: Option<&Path>,
        ) -> Result<Arc<dyn MicroVmInstance>> {
            bail!("{}", self.0)
        }
    }

    fn plan_with_kernel(dir: &Path, kernel: Option<&str>) -> VmPlan {
        let mut spec = sandbox_spec();
        if let Some(k) = kernel {
            spec.annotations.insert(crate::oci::KERNEL.into(), k.into());
        }
        write_bundle(dir, &spec);
        VmPlan::from_bundle_dir("sb", dir, &SecurityPolicy::hip1146_strict()).unwrap()
    }

    #[test]
    fn simulation_cannot_run_private_checks() {
        let dir = tempfile::tempdir().unwrap();
        let mut plan = plan_with_kernel(dir.path(), None);
        let vm = SimulatedHypervisor::default()
            .create_vm_for_pod(&plan, &VmAssets::default_from_data_dir(), None, None).unwrap();
        vm.start().unwrap();
        plan.process.args = vec!["/checks-init".into(), "key".into(), "abc".into()];
        let err = vm.spawn_process(&plan.process, &StdioSpec::default()).err().unwrap();
        assert!(err.to_string().contains("cannot enforce private checks"));
    }

    #[test]
    fn split_gives_a_vm_only_to_pods_that_ask() {
        let tmp = tempfile::tempdir().unwrap();
        let split = SplitHypervisor {
            own: Arc::new(Named("own")),
            shared: Arc::new(Named("shared")),
        };
        let assets = VmAssets::default_from_data_dir();
        for (kernel, want) in [(None, "shared"), (Some("other"), "shared"), (Some("own"), "own")] {
            let plan = plan_with_kernel(tmp.path(), kernel);
            let got = split.create_vm_for_pod(&plan, &assets, None, None).err().unwrap();
            assert_eq!(got.to_string(), want, "{kernel:?}");
        }
    }

    #[test]
    fn shared_kernel_refuses_a_pod_that_asks_for_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = crate::linux_process::LinuxProcessHypervisor::new();
        let assets = VmAssets::default_from_data_dir();
        let own = plan_with_kernel(tmp.path(), Some("own"));
        let err = shared.create_vm_for_pod(&own, &assets, None, None).err().unwrap();
        assert!(err.to_string().contains("its own kernel"), "{err:#}");
        let any = plan_with_kernel(tmp.path(), None);
        assert!(shared.create_vm_for_pod(&any, &assets, None, None).is_ok());
    }

    fn write_bundle(dir: &Path, spec: &OciSpec) {
        std::fs::create_dir_all(dir.join("rootfs")).unwrap();
        std::fs::write(
            dir.join("config.json"),
            serde_json::to_vec_pretty(spec).unwrap(),
        )
        .unwrap();
    }

    fn sandbox_spec() -> OciSpec {
        let mut annotations = BTreeMap::new();
        annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
        OciSpec {
            oci_version: "1.1.0".into(),
            root: Some(OciRoot {
                path: "rootfs".into(),
                readonly: true,
            }),
            process: Some(OciProcess {
                args: vec!["/pause".into()],
                cwd: "/".into(),
                no_new_privileges: true,
                ..Default::default()
            }),
            linux: Some(OciLinux {
                resources: Some(OciResources {
                    cpu: Some(OciCpu {
                        quota: Some(200_000),
                        period: Some(100_000),
                        ..Default::default()
                    }),
                    memory: Some(OciMemory {
                        limit: Some(512 * 1024 * 1024),
                        ..Default::default()
                    }),
                }),
                namespaces: vec![
                    OciNamespace {
                        ns_type: "pid".into(),
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "ipc".into(),
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "network".into(),
                        path: Some("/var/run/netns/cni-test-01".into()),
                    },
                ],
                ..Default::default()
            }),
            annotations,
            ..Default::default()
        }
    }

    fn workload_spec(sandbox_id: &str, cmd: Vec<&str>) -> OciSpec {
        let mut annotations = BTreeMap::new();
        annotations.insert(CRI_CONTAINER_TYPE.into(), "container".into());
        annotations.insert(CRI_SANDBOX_ID.into(), sandbox_id.into());
        OciSpec {
            oci_version: "1.1.0".into(),
            root: Some(OciRoot {
                path: "rootfs".into(),
                readonly: true,
            }),
            process: Some(OciProcess {
                args: cmd.into_iter().map(String::from).collect(),
                cwd: "/workspace".into(),
                no_new_privileges: true,
                ..Default::default()
            }),
            linux: Some(OciLinux {
                namespaces: vec![
                    OciNamespace {
                        ns_type: "pid".into(),
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "ipc".into(),
                        path: None,
                    },
                ],
                ..Default::default()
            }),
            annotations,
            ..Default::default()
        }
    }

    fn test_runtime_config(dir: &Path) -> RuntimeConfig {
        let kernel = dir.join("Image");
        let rootfs = dir.join("rootfs.ext4");
        std::fs::write(&kernel, b"test-kernel-image").unwrap();
        std::fs::write(&rootfs, vec![0x42u8; 64 * 1024]).unwrap();
        RuntimeConfig {
            assets: VmAssets {
                kernel_path: kernel,
                rootfs_image_path: rootfs,
                initrd_path: None,
                nbd_uri: None,
                verbose_console: false,
            },
            digest_cache_path: None,
            ..Default::default()
        }
    }

    #[test]
    fn shutdown_accounts_for_work_before_registration_and_after_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = RuntimeManager::simulated(test_runtime_config(tmp.path()));
        let active = rt.admit().unwrap();
        assert!(rt.shutdown(false).is_err());
        assert!(!rt.is_shutdown());
        drop(active);
        rt.shutdown(false).unwrap();
        assert!(rt.clean_shutdown());
        assert!(rt.admit().is_err());

        let forced = RuntimeManager::simulated(test_runtime_config(tmp.path()));
        let active = forced.admit().unwrap();
        forced.shutdown(true).unwrap();
        drop(active);
        assert!(!forced.clean_shutdown());
    }

    #[test]
    fn cri_replacement_requires_confirmed_exit() {
        use crate::cri::{
            CniManager, CriContainerConfig, CriContainerMetadata, CriContainerState, CriImageSpec,
            CriPodSandboxConfig, CriPodSandboxMetadata, CriService,
        };
        use crate::protocol::TaskRpcResult;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let rt = Arc::new(RuntimeManager::simulated(test_runtime_config(dir)));
        let cni = CniManager::new(
            dir.join("no-cni"),
            vec![],
            dir.join("netns"),
            dir.join("records"),
        );
        let svc = CriService::with_cni(rt.clone(), dir.to_owned(), cni);
        svc.pull_image(
            CriImageSpec {
                image: "oci-local://db:1".into(),
                ..Default::default()
            },
            None,
            None,
        )
        .unwrap();
        let create = |namespace: &str, uid: &str| {
            let pod = CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "db-0".into(),
                    namespace: namespace.into(),
                    uid: uid.into(),
                    attempt: 0,
                },
                ..Default::default()
            };
            let TaskRpcResult::CriRunPodSandbox(sb) =
                svc.run_pod_sandbox(pod, "vm".into()).unwrap()
            else {
                panic!("missing sandbox");
            };
            let config = CriContainerConfig {
                metadata: CriContainerMetadata {
                    name: "db".into(),
                    attempt: 0,
                },
                image: CriImageSpec {
                    image: "db:1".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let TaskRpcResult::CriCreateContainer(c) = svc
                .create_container(sb.pod_sandbox_id, config, None)
                .unwrap()
            else {
                panic!("missing container");
            };
            c.container_id
        };
        // A failed start reply does not prove no process exists. Model a
        // task already running before CRI recorded the successful start.
        let active = create("c", "active");
        let retry = create("c", "retry");
        assert!(rt.never_started(&active));
        rt.start(&active, "").unwrap();
        assert!(svc.start_container(&active).is_err());
        assert!(svc.start_container(&retry).is_err());
        svc.stop_container(&active, 0).unwrap();
        svc.start_container(&retry).unwrap();

        let old = create("a", "first");
        let next = create("a", "second");
        let other = create("b", "third");
        svc.start_container(&old).unwrap();
        svc.start_container(&other).unwrap();
        assert!(svc.start_container(&next).is_err());

        let exit = Arc::new((Mutex::new(GuestExit::Lost), Condvar::new()));
        let handle = NativeGuestProcess {
            #[cfg(target_os = "linux")]
            rotation: None,
            pid: 100,
            writer: Mutex::new(None),
            exit_state: exit.clone(),
        };
        {
            let mut inner = rt.inner.lock().unwrap();
            let ctr = inner.containers.get_mut(&old).unwrap();
            ctr.main_process.handle = Some(Arc::new(handle));
        }
        let status = || {
            let TaskRpcResult::CriContainerStatus(r) = svc.container_status(&old, false).unwrap()
            else {
                panic!("missing status");
            };
            r.status
        };
        assert!(svc.stop_container(&old, 0).is_err());
        assert_eq!(status().state, CriContainerState::ContainerUnknown);
        assert_eq!(status().finished_at, 0);
        assert!(svc.remove_container(&old).is_err());
        assert!(rt.shutdown(false).is_err());
        assert!(!rt.clean_shutdown());
        assert!(svc.start_container(&next).is_err());

        *exit.0.lock().unwrap() = GuestExit::Exited(137, 42);
        svc.stop_container(&old, 0).unwrap();
        assert_eq!(status().state, CriContainerState::ContainerExited);
        assert_eq!(status().finished_at, 42);
        assert_eq!(status().exit_code, 137);
        assert_eq!(status().reason, "Error");
        svc.start_container(&next).unwrap();
        svc.stop_container(&old, 1).unwrap();
        svc.remove_container(&old).unwrap();
        assert_eq!(rt.state(&next, "").unwrap().status, TaskStatus::Running);
        assert!(svc.start_container(&create("a", "fourth")).is_err());
        svc.stop_container(&next, 1).unwrap();
        assert_eq!(rt.state(&next, "").unwrap().exit_status, 143);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_cri_log_exists_before_output_and_reopens_both_streams() {
        use crate::linux_process::{write_cri_log, LogRotation};
        use std::fs;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pod/app/0.log");
        let (rotation, writer) = LogRotation::open(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        let process = NativeGuestProcess {
            rotation: Some(rotation),
            pid: 100,
            writer: Mutex::new(None),
            exit_state: Arc::new((Mutex::new(GuestExit::Running), Condvar::new())),
        };
        write_cri_log(&writer, "stdout", b"first\nnext", false).unwrap();
        write_cri_log(&writer, "stderr", b"error\r\n", false).unwrap();
        write_cri_log(&writer, "stdout", b" line\n", false).unwrap();
        let old = path.with_extension("old");
        fs::rename(&path, &old).unwrap();
        process.reopen_container_log().unwrap();
        write_cri_log(&writer, "stderr", b"after\n", false).unwrap();
        let before = fs::read_to_string(old).unwrap();
        let lines: Vec<_> = before
            .lines()
            .map(|line| line.split_once(' ').unwrap().1)
            .collect();
        assert_eq!(
            lines,
            [
                "stdout F first",
                "stdout P next",
                "stderr F error",
                "stdout F  line"
            ]
        );
        assert!(fs::read_to_string(&path)
            .unwrap()
            .ends_with(" stderr F after\n"));
        std::os::unix::fs::symlink(tmp.path().join("pod"), tmp.path().join("link")).unwrap();
        assert!(LogRotation::open(&tmp.path().join("link/escape/1.log")).is_err());
        assert!(!tmp.path().join("pod/escape").exists());
        let stdio = StdioSpec {
            stdout: tmp.path().join("link/0.log").display().to_string(),
            cri_log_format: true,
            ..Default::default()
        };
        assert!(NativeGuestProcess::spawn(1, &stdio, || {
            panic!("guest launched despite unsafe log path")
        })
        .is_err());
    }

    #[test]
    fn native_launch_and_disconnect_require_exit_evidence() {
        let stdio = StdioSpec::default();
        assert!(NativeGuestProcess::spawn(1, &stdio, || bail!("no guest")).is_err());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for confirmed in [false, true] {
            let process = NativeGuestProcess::spawn(2, &stdio, || {
                Ok(TcpStream::connect(listener.local_addr()?)?)
            })
            .unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            process.send_signal(15).unwrap();
            let (kind, payload) = frame::read_frame(&mut peer).unwrap().unwrap();
            assert_eq!(kind, frame::KILL);
            assert_eq!(payload, 15u32.to_be_bytes());
            if confirmed {
                frame::write_frame(&mut peer, frame::EXIT, &frame::exit_payload(143)).unwrap();
            }
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let exit = process.wait_exit_for(Duration::from_secs(2));
            assert_eq!(exit.map(|(code, _)| code), confirmed.then_some(143));
            assert_eq!(process.exit_lost(), !confirmed);
        }
    }

    #[test]
    fn native_signal_requires_a_confirmed_exit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let writer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut reader, _) = listener.accept().unwrap();
        let process = NativeGuestProcess {
            #[cfg(target_os = "linux")]
            rotation: None,
            pid: 100,
            writer: Mutex::new(Some(Arc::new(writer))),
            exit_state: Arc::new((Mutex::new(GuestExit::Running), Condvar::new())),
        };
        process.send_signal(9).unwrap();
        let (kind, payload) = frame::read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(kind, frame::KILL);
        assert_eq!(payload, 9u32.to_be_bytes());
        assert_eq!(process.try_exit_status(), None);
        process
            .writer
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        assert!(process.send_signal(9).is_err());
        assert_eq!(process.try_exit_status(), None);
        assert!(GuestExit::reported(&frame::exit_payload(-1))
            .status()
            .is_none());
        *process.exit_state.0.lock().unwrap() = GuestExit::reported(&[]);
        assert!(process.exit_lost());
        assert_eq!(process.wait_exit(), None);
        assert!(process.send_signal(9).is_err());
        *process.exit_state.0.lock().unwrap() = GuestExit::reported(&frame::exit_payload(143));
        assert_eq!(process.wait_exit().unwrap().0, 143);
    }

    #[test]
    fn full_pod_sandbox_and_multi_container_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let sb_dir = tmp.path().join("sb-1");
        let app_dir = tmp.path().join("app-1");
        let sidecar_dir = tmp.path().join("sidecar-1");
        let stdout_log = tmp.path().join("app.stdout");

        write_bundle(&sb_dir, &sandbox_spec());
        write_bundle(
            &app_dir,
            &workload_spec("sb-1", vec!["/bin/app", "--serve"]),
        );
        write_bundle(&sidecar_dir, &workload_spec("sb-1", vec!["/bin/envoy"]));

        let rt = RuntimeManager::simulated(test_runtime_config(tmp.path()));

        // 1. Create & start Pod Sandbox
        rt.create(CreateParams {
            id: "sb-1".into(),
            bundle: sb_dir,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();
        let sb_pid = rt.start("sb-1", "").unwrap();
        assert!(sb_pid > 0);
        assert_eq!(rt.state("sb-1", "").unwrap().status, TaskStatus::Running);

        // 2. Attach two workload containers into the same sandbox microVM
        rt.create(CreateParams {
            id: "app-1".into(),
            bundle: app_dir,
            stdio: StdioSpec {
                stdout: stdout_log.to_string_lossy().to_string(),
                ..Default::default()
            },
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();
        rt.create(CreateParams {
            id: "sidecar-1".into(),
            bundle: sidecar_dir,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();

        let app_pid = rt.start("app-1", "").unwrap();
        let sidecar_pid = rt.start("sidecar-1", "").unwrap();
        assert_ne!(app_pid, sidecar_pid);
        assert!(std::fs::read_to_string(&stdout_log)
            .unwrap()
            .contains("exec:/bin/app --serve"));

        // 3. Exec inside workload container + PTY resize + CloseIO
        rt.exec(ExecParams {
            container_id: "app-1".into(),
            exec_id: "debug-sh".into(),
            args: vec!["/bin/sh".into()],
            env: HashMap::new(),
            cwd: Some("/".into()),
            stdio: StdioSpec {
                terminal: true,
                ..Default::default()
            },
        })
        .unwrap();
        let exec_pid = rt.start("app-1", "debug-sh").unwrap();
        assert_ne!(exec_pid, app_pid);

        rt.resize_pty("app-1", "debug-sh", 120, 40).unwrap();
        rt.close_io("app-1", "debug-sh", true).unwrap();
        let exec_state = rt.state("app-1", "debug-sh").unwrap();
        assert_eq!(exec_state.pty_cols, 120);
        assert_eq!(exec_state.pty_rows, 40);
        assert!(exec_state.io_closed);
        assert_eq!(rt.pids("app-1").unwrap().len(), 2);

        // 4. Pause & Resume entire Pod Sandbox
        rt.pause("sb-1").unwrap();
        assert_eq!(rt.state("sb-1", "").unwrap().status, TaskStatus::Paused);
        assert_eq!(rt.state("app-1", "").unwrap().status, TaskStatus::Paused);
        assert_eq!(
            rt.state("sidecar-1", "").unwrap().status,
            TaskStatus::Paused
        );

        rt.resume("sb-1").unwrap();
        assert_eq!(rt.state("app-1", "").unwrap().status, TaskStatus::Running);

        // 5. Kill & delete exec + workload containers, then sandbox
        // Deleting sandbox while workloads attached must fail
        assert!(rt.delete("sb-1", "").is_err());

        // The main process can exit while a Linux exec still owns its pipes.
        rt.kill("app-1", "", 15, false).unwrap();
        assert_eq!(rt.wait("app-1", "").unwrap().exit_status, 143);
        let error = rt.delete("app-1", "").unwrap_err();
        assert!(error.to_string().contains("debug-sh"));
        assert_eq!(
            rt.state("app-1", "debug-sh").unwrap().status,
            TaskStatus::Running
        );
        rt.kill("app-1", "debug-sh", 9, false).unwrap();
        let exec_wait = rt.wait("app-1", "debug-sh").unwrap();
        assert_eq!(exec_wait.exit_status, 137);
        rt.delete("app-1", "debug-sh").unwrap();

        rt.delete("app-1", "").unwrap();

        rt.kill("sidecar-1", "", 9, true).unwrap();
        rt.delete("sidecar-1", "").unwrap();

        rt.kill("sb-1", "", 15, true).unwrap();
        rt.delete("sb-1", "").unwrap();
        rt.shutdown(false).unwrap();
        assert!(rt.clean_shutdown());
        let err = rt
            .create(CreateParams {
                id: "sb-1".into(),
                bundle: tmp.path().join("sb-1"),
                stdio: StdioSpec::default(),
                restore_snapshot_dir: None,
                restore_checkpoint_path: None,
                sealing_key: None,
            })
            .unwrap_err();
        assert!(err.to_string().contains("shutting down"));
    }

    #[test]
    fn aes256_gcm_sealed_checkpoint_and_fenced_restore_rejects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let sb_dir = tmp.path().join("sb-ckpt");
        let ckpt_dir = tmp.path().join("checkpoint-1");
        write_bundle(&sb_dir, &sandbox_spec());

        let rt = RuntimeManager::simulated(test_runtime_config(tmp.path()));
        rt.create(CreateParams {
            id: "sb-ckpt".into(),
            bundle: sb_dir,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();
        rt.start("sb-ckpt", "").unwrap();

        let receipt = rt
            .checkpoint(CheckpointParams {
                id: "sb-ckpt".into(),
                checkpoint_dir: ckpt_dir.clone(),
                owner: "org-hanzo".into(),
                sealing_key: Some("super-secret-passphrase-42".into()),
                include_memory: true,
            })
            .unwrap();
        assert_eq!(receipt.generation, 2);
        assert_eq!(receipt.round, 2);
        assert_eq!(receipt.kind, SuspendKind::FullSuspend);
        assert!(receipt.sealed_manifest_path.exists());
        assert!(receipt.memory_snapshot_dir.unwrap().exists());

        // Wrong owner must fail AAD verification
        assert!(rt
            .restore(RestoreParams {
                id: "sb-ckpt".into(),
                checkpoint_dir: ckpt_dir.clone(),
                owner: "org-attacker".into(),
                sealing_key: Some("super-secret-passphrase-42".into()),
            })
            .is_err());

        // Wrong key must fail AES-256-GCM decryption
        assert!(rt
            .restore(RestoreParams {
                id: "sb-ckpt".into(),
                checkpoint_dir: ckpt_dir.clone(),
                owner: "org-hanzo".into(),
                sealing_key: Some("wrong-passphrase".into()),
            })
            .is_err());

        // Valid owner + key restores cleanly and advances fencing round
        let restored = rt
            .restore(RestoreParams {
                id: "sb-ckpt".into(),
                checkpoint_dir: ckpt_dir.clone(),
                owner: "org-hanzo".into(),
                sealing_key: Some("super-secret-passphrase-42".into()),
            })
            .unwrap();
        assert_eq!(restored.bindings.workload_id, "sb-ckpt");
        assert_eq!(rt.state("sb-ckpt", "").unwrap().status, TaskStatus::Running);

        // Stale round replay must be fenced!
        let stale_err = rt
            .restore(RestoreParams {
                id: "sb-ckpt".into(),
                checkpoint_dir: ckpt_dir,
                owner: "org-hanzo".into(),
                sealing_key: Some("super-secret-passphrase-42".into()),
            })
            .unwrap_err();
        assert!(stale_err.to_string().contains("fencing"), "{stale_err}");
    }

    #[test]
    fn measured_boot_pin_refuses_mismatched_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let sb_dir = tmp.path().join("sb-pin");
        write_bundle(&sb_dir, &sandbox_spec());

        let mut cfg = test_runtime_config(tmp.path());
        cfg.expected_launch_digest = Some("00".repeat(48));
        let rt = RuntimeManager::simulated(cfg);
        let err = rt
            .create(CreateParams {
                id: "sb-pin".into(),
                bundle: sb_dir,
                stdio: StdioSpec::default(),
                restore_snapshot_dir: None,
                restore_checkpoint_path: None,
                sealing_key: None,
            })
            .unwrap_err();
        assert!(err.to_string().contains("measured boot mismatch"), "{err}");
    }

    #[test]
    fn slow_sandbox_start_does_not_block_concurrent_state_or_create() {
        use std::sync::Barrier;
        use std::time::{Duration, Instant};

        type ReleaseGate = Arc<(Mutex<bool>, Condvar)>;
        type BootGate = (Arc<Barrier>, ReleaseGate);

        struct SlowBootVm {
            gate: Option<BootGate>,
            inner: Arc<dyn MicroVmInstance>,
        }

        impl MicroVmInstance for SlowBootVm {
            fn start(&self) -> Result<()> {
                self.inner.start()
            }
            fn wait_ready(&self) -> Result<()> {
                if let Some((ref barrier, ref release)) = self.gate {
                    barrier.wait();
                    let (lock, cvar) = &**release;
                    let mut ready = lock.lock().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*ready {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (guard, _) = cvar.wait_timeout(ready, remaining).unwrap();
                        ready = guard;
                    }
                }
                self.inner.wait_ready()
            }
            fn pause(&self) -> Result<()> {
                self.inner.pause()
            }
            fn resume(&self) -> Result<()> {
                self.inner.resume()
            }
            fn snapshot(&self, dir: &Path) -> Result<bool> {
                self.inner.snapshot(dir)
            }
            fn stop(&self) -> Result<()> {
                self.inner.stop()
            }
            fn spawn_process(
                &self,
                process: &ProcessPlan,
                stdio: &StdioSpec,
            ) -> Result<Arc<dyn GuestProcessHandle>> {
                self.inner.spawn_process(process, stdio)
            }
        }

        struct SlowFirstHypervisor {
            sim: SimulatedHypervisor,
            barrier: Arc<Barrier>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl SandboxHypervisor for SlowFirstHypervisor {
            fn create_vm(
                &self,
                plan: &VmPlan,
                assets: &VmAssets,
                restore_snapshot_dir: Option<&Path>,
            ) -> Result<Arc<dyn MicroVmInstance>> {
                let inner = self.sim.create_vm(plan, assets, restore_snapshot_dir)?;
                let gate = (plan.sandbox_id == "sb-slow")
                    .then(|| (Arc::clone(&self.barrier), Arc::clone(&self.release)));
                Ok(Arc::new(SlowBootVm { gate, inner }))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let sb_slow = tmp.path().join("sb-slow");
        let sb_fast = tmp.path().join("sb-fast");
        write_bundle(&sb_slow, &sandbox_spec());
        write_bundle(&sb_fast, &sandbox_spec());

        let barrier = Arc::new(Barrier::new(2));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let hv = Arc::new(SlowFirstHypervisor {
            sim: SimulatedHypervisor::default(),
            barrier: Arc::clone(&barrier),
            release: Arc::clone(&release),
        });
        let rt = Arc::new(RuntimeManager::new(test_runtime_config(tmp.path()), hv));

        rt.create(CreateParams {
            id: "sb-slow".into(),
            bundle: sb_slow,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();

        let rt_slow = Arc::clone(&rt);
        let slow_handle = std::thread::spawn(move || rt_slow.start("sb-slow", "").unwrap());

        // Wait until `sb-slow` is blocked inside `wait_ready()` before running `sb-fast`.
        barrier.wait();
        assert!(rt.delete("sb-slow", "").is_err());
        assert!(rt.shutdown(false).is_err());

        rt.create(CreateParams {
            id: "sb-fast".into(),
            bundle: sb_fast,
            stdio: StdioSpec::default(),
            restore_snapshot_dir: None,
            restore_checkpoint_path: None,
            sealing_key: None,
        })
        .unwrap();
        rt.start("sb-fast", "").unwrap();
        let st = rt.state("sb-fast", "").unwrap();
        assert_eq!(st.status, TaskStatus::Running);
        assert!(
            !slow_handle.is_finished(),
            "sb-fast must complete while sb-slow is still blocked inside wait_ready()"
        );

        // Now release `sb-slow` and verify it completes cleanly.
        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        slow_handle.join().unwrap();
        assert_eq!(rt.state("sb-slow", "").unwrap().status, TaskStatus::Running);
    }

    static SEAL_KEY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn resolve_sealing_key_fails_closed_when_unset_and_accepts_explicit_or_env() {
        let _guard = SEAL_KEY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved_hanzo = std::env::var("HANZO_VM_SEAL_KEY").ok();
        let saved_vm = std::env::var("VM_SEAL_KEY").ok();
        std::env::remove_var("HANZO_VM_SEAL_KEY");
        std::env::remove_var("VM_SEAL_KEY");

        // Unset must fail closed (no hardcoded dev key fallback).
        let err = resolve_sealing_key(None)
            .err()
            .expect("resolve_sealing_key(None) must fail closed when unset");
        assert!(
            err.to_string().contains("HANZO_VM_SEAL_KEY"),
            "expected clear seal key error, got: {err}"
        );

        // Explicit key succeeds even with env unset.
        assert!(resolve_sealing_key(Some("explicit-test-key")).is_ok());

        // VM_SEAL_KEY fallback works when set.
        std::env::set_var("VM_SEAL_KEY", "vm-seal-env-key");
        assert!(resolve_sealing_key(None).is_ok());

        // HANZO_VM_SEAL_KEY takes precedence.
        std::env::set_var("HANZO_VM_SEAL_KEY", "hanzo-seal-env-key");
        assert!(resolve_sealing_key(None).is_ok());

        // Empty HANZO_VM_SEAL_KEY fails closed.
        std::env::set_var("HANZO_VM_SEAL_KEY", "   ");
        assert!(resolve_sealing_key(None).is_err());

        // Restore caller environment cleanly.
        match saved_hanzo {
            Some(v) => std::env::set_var("HANZO_VM_SEAL_KEY", v),
            None => std::env::remove_var("HANZO_VM_SEAL_KEY"),
        }
        match saved_vm {
            Some(v) => std::env::set_var("VM_SEAL_KEY", v),
            None => std::env::remove_var("VM_SEAL_KEY"),
        }
    }

    #[test]
    fn guest_exec_request_propagates_uid_gid_groups_no_new_privs_and_rlimits() {
        let process = ProcessPlan {
            args: vec!["/bin/app".into(), "--run".into()],
            env: HashMap::from([("A".into(), "1".into())]),
            cwd: "/work".into(),
            user: crate::oci::OciUser {
                uid: 1000,
                gid: 2000,
                additional_gids: vec![44, 995],
            },
            no_new_privileges: true,
            rlimits: vec![crate::oci::OciRlimit {
                rlimit_type: "RLIMIT_NOFILE".into(),
                soft: 1024,
                hard: 4096,
            }],
            terminal: false,
            seccomp: crate::oci::SeccompMode::RuntimeDefault,
            rootfs: None,
            readonly_rootfs: true,
            mounts: Vec::new(),
        };
        let req = build_guest_exec_request(&process, &StdioSpec::default());
        assert_eq!(req.uid, Some(1000));
        assert_eq!(req.gid, Some(2000));
        assert_eq!(req.additional_gids, vec![44, 995]);
        assert!(req.no_new_privileges);
        assert_eq!(
            req.rlimits,
            vec![vm_proto::ExecRlimit {
                resource: "RLIMIT_NOFILE".into(),
                soft: 1024,
                hard: 4096,
            }]
        );
        assert!(req.has_isolation());
    }
}
