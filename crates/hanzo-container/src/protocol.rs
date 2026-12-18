//! containerd Runtime v2 Task RPC protocol surface & framed Unix/abstract socket transport.
//!
//! Implements the complete 17-method containerd Runtime v2 Task service contract:
//! `State`, `Create`, `Start`, `Delete`, `Pids`, `Pause`, `Resume`, `Checkpoint`,
//! `Kill`, `Exec`, `ResizePty`, `CloseIO`, `Update`, `Wait`, `Stats`, `Connect`,
//! and `Shutdown`, plus deterministic socket address derivation matching
//! containerd's v2 runtime bootstrap convention.
//!
//! Framing on the Unix/abstract stream socket:
//! `[u32 BE length][UTF-8 JSON TaskRpcRequest / TaskRpcResponse]`
//! Maximum frame size: 4 MiB.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::runtime::{
    CheckpointParams, CheckpointReceipt, ContainerStats, CreateParams, ExecParams, ExitOutcome,
    ProcessInfo, RestoreParams, RuntimeManager, TaskState, UpdateResourcesParams,
};

/// Maximum framed RPC payload size (4 MiB).
pub const MAX_RPC_FRAME_BYTES: u32 = 4 * 1024 * 1024;

/// Runtime v2 Task API version reported by `Connect`.
pub const TASK_API_VERSION: u32 = 2;

/// Canonical containerd Runtime v2 type identifier for `hanzo-container`.
pub const RUNTIME_TYPE_V2: &str = "io.containerd.kvm.v2";

/// Derive the deterministic Unix socket path for a `(namespace, id)` pair,
/// following containerd's runtime v2 hashed socket naming scheme.
pub fn derive_socket_path(state_dir: &Path, namespace: &str, id: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b"/");
    hasher.update(id.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    state_dir.join(format!("{}.sock", &hex[..32]))
}

/// Format a Unix socket path as a containerd runtime v2 `unix://...` address.
pub fn format_unix_address(socket_path: &Path) -> String {
    format!("unix://{}", socket_path.display())
}

/// Derive a Linux abstract socket name (`\0/hanzo-container/<hash>.sock`).
pub fn derive_abstract_socket_name(namespace: &str, id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b"/");
    hasher.update(id.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    format!("/hanzo-container/{}.sock", &hex[..32])
}

/// gRPC/ttrpc-compatible status codes returned in [`TaskRpcResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RpcCode {
    Ok,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    FailedPrecondition,
    Unimplemented,
    Internal,
}

/// Complete 17-method containerd Runtime v2 Task RPC request union (plus native `Restore`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "PascalCase")]
pub enum TaskRpcRequest {
    State {
        id: String,
        #[serde(default)]
        exec_id: String,
    },
    Create(CreateParams),
    Start {
        id: String,
        #[serde(default)]
        exec_id: String,
    },
    Delete {
        id: String,
        #[serde(default)]
        exec_id: String,
    },
    Pids {
        id: String,
    },
    Pause {
        id: String,
    },
    Resume {
        id: String,
    },
    Checkpoint(CheckpointParams),
    /// Native `hanzo-container` superset RPC backed by `vm-store` sealed checkpoints.
    Restore(RestoreParams),
    Kill {
        id: String,
        #[serde(default)]
        exec_id: String,
        signal: u32,
        #[serde(default)]
        all: bool,
    },
    Exec(ExecParams),
    ResizePty {
        id: String,
        #[serde(default)]
        exec_id: String,
        width: u32,
        height: u32,
    },
    CloseIO {
        id: String,
        #[serde(default)]
        exec_id: String,
        stdin: bool,
    },
    Update(UpdateResourcesParams),
    Wait {
        id: String,
        #[serde(default)]
        exec_id: String,
    },
    Stats {
        id: String,
    },
    Connect {
        id: String,
    },
    Shutdown {
        id: String,
        #[serde(default)]
        now: bool,
    },
}

/// Typed result payload inside [`TaskRpcResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "PascalCase")]
pub enum TaskRpcResult {
    Empty,
    Pid {
        pid: u32,
    },
    State(TaskState),
    Exit(ExitOutcome),
    Pids {
        processes: Vec<ProcessInfo>,
    },
    Checkpoint(CheckpointReceipt),
    Restored {
        workload_id: String,
        generation: u64,
        round: u64,
    },
    Stats(ContainerStats),
    Connect {
        runtime_pid: u32,
        task_pid: u32,
        version: u32,
    },
}

/// Framed RPC reply envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRpcResponse {
    pub code: RpcCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<TaskRpcResult>,
}

impl TaskRpcResponse {
    pub fn ok(result: TaskRpcResult) -> Self {
        Self {
            code: RpcCode::Ok,
            error: None,
            result: Some(result),
        }
    }

    pub fn err(code: RpcCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            error: Some(msg.into()),
            result: None,
        }
    }
}

/// Runtime v2 Task service dispatcher backed by [`RuntimeManager`].
pub struct TaskService {
    runtime: Arc<RuntimeManager>,
}

impl TaskService {
    pub fn new(runtime: Arc<RuntimeManager>) -> Self {
        Self { runtime }
    }

    pub fn runtime(&self) -> &Arc<RuntimeManager> {
        &self.runtime
    }

    /// Dispatch a single [`TaskRpcRequest`] against the underlying [`RuntimeManager`].
    pub fn dispatch(&self, req: TaskRpcRequest) -> TaskRpcResponse {
        match self.dispatch_inner(req) {
            Ok(result) => TaskRpcResponse::ok(result),
            Err(err) => {
                let msg = format!("{err:#}");
                let code = classify_error_code(&msg);
                TaskRpcResponse::err(code, msg)
            }
        }
    }

    fn dispatch_inner(&self, req: TaskRpcRequest) -> Result<TaskRpcResult> {
        match req {
            TaskRpcRequest::State { id, exec_id } => {
                Ok(TaskRpcResult::State(self.runtime.state(&id, &exec_id)?))
            }
            TaskRpcRequest::Create(params) => {
                let pid = self.runtime.create(params)?;
                Ok(TaskRpcResult::Pid { pid })
            }
            TaskRpcRequest::Start { id, exec_id } => {
                let pid = self.runtime.start(&id, &exec_id)?;
                Ok(TaskRpcResult::Pid { pid })
            }
            TaskRpcRequest::Delete { id, exec_id } => {
                Ok(TaskRpcResult::Exit(self.runtime.delete(&id, &exec_id)?))
            }
            TaskRpcRequest::Pids { id } => Ok(TaskRpcResult::Pids {
                processes: self.runtime.pids(&id)?,
            }),
            TaskRpcRequest::Pause { id } => {
                self.runtime.pause(&id)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::Resume { id } => {
                self.runtime.resume(&id)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::Checkpoint(params) => {
                let receipt = self.runtime.checkpoint(params)?;
                Ok(TaskRpcResult::Checkpoint(receipt))
            }
            TaskRpcRequest::Restore(params) => {
                let manifest = self.runtime.restore(params)?;
                Ok(TaskRpcResult::Restored {
                    workload_id: manifest.bindings.workload_id,
                    generation: manifest.bindings.generation,
                    round: manifest.bindings.round,
                })
            }
            TaskRpcRequest::Kill {
                id,
                exec_id,
                signal,
                all,
            } => {
                self.runtime.kill(&id, &exec_id, signal, all)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::Exec(params) => {
                self.runtime.exec(params)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::ResizePty {
                id,
                exec_id,
                width,
                height,
            } => {
                self.runtime.resize_pty(&id, &exec_id, width, height)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::CloseIO { id, exec_id, stdin } => {
                self.runtime.close_io(&id, &exec_id, stdin)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::Update(params) => {
                self.runtime.update(params)?;
                Ok(TaskRpcResult::Empty)
            }
            TaskRpcRequest::Wait { id, exec_id } => {
                Ok(TaskRpcResult::Exit(self.runtime.wait(&id, &exec_id)?))
            }
            TaskRpcRequest::Stats { id } => Ok(TaskRpcResult::Stats(self.runtime.stats(&id)?)),
            TaskRpcRequest::Connect { id } => {
                let task_pid = self.runtime.state(&id, "").map(|s| s.pid).unwrap_or(0);
                Ok(TaskRpcResult::Connect {
                    runtime_pid: std::process::id(),
                    task_pid,
                    version: TASK_API_VERSION,
                })
            }
            TaskRpcRequest::Shutdown { id: _, now } => {
                self.runtime.shutdown(now)?;
                Ok(TaskRpcResult::Empty)
            }
        }
    }
}

fn classify_error_code(msg: &str) -> RpcCode {
    if msg.contains("HIP-1146") || msg.contains("forbidden") || msg.contains("fencing") {
        RpcCode::PermissionDenied
    } else if msg.contains("not found") {
        RpcCode::NotFound
    } else if msg.contains("already exists") {
        RpcCode::AlreadyExists
    } else if msg.contains("cannot ") || msg.contains("state ") || msg.contains("still ") {
        RpcCode::FailedPrecondition
    } else if msg.contains("must not be empty")
        || msg.contains("invalid")
        || msg.contains("missing")
    {
        RpcCode::InvalidArgument
    } else {
        RpcCode::Internal
    }
}

// ---------------------------------------------------------------------------
// Length-prefixed binary framing helpers
// ---------------------------------------------------------------------------

pub fn write_rpc_frame<T: Serialize>(writer: &mut impl Write, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("serializing RPC message")?;
    ensure!(
        payload.len() <= MAX_RPC_FRAME_BYTES as usize,
        "RPC payload {} exceeds max frame size {}",
        payload.len(),
        MAX_RPC_FRAME_BYTES
    );
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_rpc_frame<T: for<'de> Deserialize<'de>>(reader: &mut impl Read) -> Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        bail!("RPC frame length {len} out of bounds (1..={MAX_RPC_FRAME_BYTES})");
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    let decoded = serde_json::from_slice(&payload).context("decoding RPC payload")?;
    Ok(Some(decoded))
}

// ---------------------------------------------------------------------------
// Unix socket server & client
// ---------------------------------------------------------------------------

/// Bind a Unix domain socket listener (removing any stale socket file first).
pub fn bind_unix_socket(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating socket parent dir {}", parent.display()))?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding runtime RPC socket {}", path.display()))?;
    Ok(listener)
}

/// Serve Runtime v2 Task RPC requests on `listener` until `Shutdown` succeeds.
pub fn serve_unix_listener(listener: UnixListener, service: Arc<TaskService>) -> Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("RPC accept error: {e}");
                continue;
            }
        };
        while let Some(req) = read_rpc_frame::<TaskRpcRequest>(&mut stream)? {
            let resp = service.dispatch(req);
            write_rpc_frame(&mut stream, &resp)?;
            if service.runtime().is_shutdown() {
                return Ok(());
            }
        }
        if service.runtime().is_shutdown() {
            return Ok(());
        }
    }
    Ok(())
}

/// Framed Unix socket RPC client for testing and CLI management.
pub struct UnixRpcClient {
    stream: UnixStream,
}

impl UnixRpcClient {
    pub fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connecting to runtime RPC socket {}", path.display()))?;
        Ok(Self { stream })
    }

    pub fn call(&mut self, req: &TaskRpcRequest) -> Result<TaskRpcResponse> {
        write_rpc_frame(&mut self.stream, req)?;
        read_rpc_frame(&mut self.stream)?
            .ok_or_else(|| anyhow::anyhow!("runtime closed RPC socket before sending reply"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{OciLinux, OciNamespace, OciProcess, OciRoot, OciSpec, CRI_CONTAINER_TYPE};
    use crate::runtime::{RuntimeConfig, StdioSpec, TaskStatus};
    use std::collections::BTreeMap;

    fn write_sandbox_bundle(dir: &Path) {
        std::fs::create_dir_all(dir.join("rootfs")).unwrap();
        let mut annotations = BTreeMap::new();
        annotations.insert(CRI_CONTAINER_TYPE.into(), "sandbox".into());
        let spec = OciSpec {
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
                        path: Some("/var/run/netns/cni-rpc-test".into()),
                    },
                ],
                ..Default::default()
            }),
            annotations,
            ..Default::default()
        };
        std::fs::write(dir.join("config.json"), serde_json::to_vec(&spec).unwrap()).unwrap();
    }

    #[test]
    fn end_to_end_unix_socket_rpc_covers_all_17_runtime_v2_methods() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = derive_socket_path(tmp.path(), "k8s.io", "pod-rpc-1");
        let bundle_dir = tmp.path().join("bundle");
        let ckpt_dir = tmp.path().join("ckpt");
        write_sandbox_bundle(&bundle_dir);

        let kernel = tmp.path().join("Image");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"rpc-test-kernel").unwrap();
        std::fs::write(&rootfs, vec![0x33u8; 64 * 1024]).unwrap();
        let cfg = RuntimeConfig {
            assets: crate::oci::VmAssets {
                kernel_path: kernel,
                rootfs_image_path: rootfs,
                initrd_path: None,
                nbd_uri: None,
                verbose_console: false,
            },
            ..Default::default()
        };
        let rt = Arc::new(RuntimeManager::simulated(cfg));
        let svc = Arc::new(TaskService::new(rt));
        let listener = bind_unix_socket(&sock_path).unwrap();

        let server_svc = Arc::clone(&svc);
        let server_thread = std::thread::spawn(move || {
            serve_unix_listener(listener, server_svc).unwrap();
        });

        let mut client = UnixRpcClient::connect(&sock_path).unwrap();

        // 1. Connect
        let r = client
            .call(&TaskRpcRequest::Connect {
                id: "pod-rpc-1".into(),
            })
            .unwrap();
        assert_eq!(r.code, RpcCode::Ok);

        // 2. Create
        let r = client
            .call(&TaskRpcRequest::Create(CreateParams {
                id: "pod-rpc-1".into(),
                bundle: bundle_dir,
                stdio: StdioSpec::default(),
                restore_snapshot_dir: None,
                restore_checkpoint_path: None,
                sealing_key: None,
            }))
            .unwrap();
        assert_eq!(r.code, RpcCode::Ok);

        // 3. Start
        let r = client
            .call(&TaskRpcRequest::Start {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
            })
            .unwrap();
        assert_eq!(r.code, RpcCode::Ok);

        // 4. State
        let r = client
            .call(&TaskRpcRequest::State {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
            })
            .unwrap();
        assert_eq!(r.code, RpcCode::Ok);
        match r.result.unwrap() {
            TaskRpcResult::State(st) => assert_eq!(st.status, TaskStatus::Running),
            other => panic!("unexpected result: {other:?}"),
        }

        // 5. Exec + Start exec + ResizePty + CloseIO + Pids
        let r = client
            .call(&TaskRpcRequest::Exec(ExecParams {
                container_id: "pod-rpc-1".into(),
                exec_id: "e1".into(),
                args: vec!["/bin/echo".into(), "ok".into()],
                env: Default::default(),
                cwd: None,
                stdio: StdioSpec {
                    terminal: true,
                    ..Default::default()
                },
            }))
            .unwrap();
        assert_eq!(r.code, RpcCode::Ok);

        assert_eq!(
            client
                .call(&TaskRpcRequest::Start {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::ResizePty {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                    width: 100,
                    height: 30,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::CloseIO {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                    stdin: true,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        match client
            .call(&TaskRpcRequest::Pids {
                id: "pod-rpc-1".into(),
            })
            .unwrap()
            .result
            .unwrap()
        {
            TaskRpcResult::Pids { processes } => assert_eq!(processes.len(), 2),
            other => panic!("unexpected: {other:?}"),
        }

        // 6. Update + Stats
        assert_eq!(
            client
                .call(&TaskRpcRequest::Update(UpdateResourcesParams {
                    id: "pod-rpc-1".into(),
                    cpus: Some(4),
                    memory_mb: Some(1024),
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );
        match client
            .call(&TaskRpcRequest::Stats {
                id: "pod-rpc-1".into(),
            })
            .unwrap()
            .result
            .unwrap()
        {
            TaskRpcResult::Stats(st) => {
                assert_eq!(st.cpus, 4);
                assert_eq!(st.memory_mb, 1024);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // 7. Pause + Resume + Checkpoint + Restore
        assert_eq!(
            client
                .call(&TaskRpcRequest::Pause {
                    id: "pod-rpc-1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Resume {
                    id: "pod-rpc-1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Checkpoint(CheckpointParams {
                    id: "pod-rpc-1".into(),
                    checkpoint_dir: ckpt_dir.clone(),
                    owner: "tenant-1".into(),
                    sealing_key: Some("test-key-123".into()),
                    include_memory: true,
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Restore(RestoreParams {
                    id: "pod-rpc-1".into(),
                    checkpoint_dir: ckpt_dir,
                    owner: "tenant-1".into(),
                    sealing_key: Some("test-key-123".into()),
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );

        // 8. Kill + Wait + Delete + Shutdown
        assert_eq!(
            client
                .call(&TaskRpcRequest::Kill {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                    signal: 9,
                    all: false,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Wait {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Delete {
                    id: "pod-rpc-1".into(),
                    exec_id: "e1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Kill {
                    id: "pod-rpc-1".into(),
                    exec_id: String::new(),
                    signal: 15,
                    all: true,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Wait {
                    id: "pod-rpc-1".into(),
                    exec_id: String::new(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Delete {
                    id: "pod-rpc-1".into(),
                    exec_id: String::new(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Shutdown {
                    id: "pod-rpc-1".into(),
                    now: false,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );

        server_thread.join().unwrap();
    }
}
