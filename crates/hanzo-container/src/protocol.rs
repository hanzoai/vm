//! Native ZAP binary runtime protocol (`zap-v1`) over `zap+unix://`, `zap+tcp://`, and `zap+vsock://`.
//!
//! Implements the complete 19-method `hanzo-container` Task service contract:
//! `State`, `Create`, `Start`, `Delete`, `Pids`, `Pause`, `Resume`, `Checkpoint`,
//! `Kill`, `Exec`, `ResizePty`, `CloseIO`, `Update`, `Wait`, `Stats`, `Connect`,
//! `Shutdown`, native `Restore`, and `Capabilities` over deterministic ZAP binary framing
//! matching `hanzoai/zap` / `HIP-0300` / `HIP-1146`.
//!
//! ## Wire Frame Layout (`zap-v1`)
//!
//! Every message begins with a fixed 16-byte big-endian ZAP header:
//! ```text
//! Bytes  0..4  : magic       = *b"ZAP\x01"
//! Bytes  4..6  : flags       = u16 BE (REQUEST=0x0001 | RESPONSE=0x0002 | ERROR=0x0004 | VSOCK=0x0008 | TCP=0x0010)
//! Bytes  6..8  : opcode      = u16 BE (1..=19 mapped to ZapOpcode)
//! Bytes  8..12 : request_id  = u32 BE (correlation ID echoed in response)
//! Bytes 12..16 : payload_len = u32 BE (1..=MAX_ZAP_FRAME_BYTES)
//! ```
//!
//! Followed immediately by a deterministic binary ZAP payload envelope:
//! ```text
//! [u8 wire_protocol_len]["zap-v1"]
//! [u8 transport_len]["zap+unix" | "zap+tcp" | "zap+vsock"]
//! [u32 BE body_len][canonical body bytes]
//! ```
//!
//! Any non-ZAP frame (wrong magic, legacy length-prefixed framing, unknown opcode,
//! mismatched transport/wire protocol, or header/body opcode mismatch) is rejected.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capabilities::{current_capabilities, RuntimeCapabilities};
use crate::cri::*;
use crate::runtime::{
    CheckpointParams, CheckpointReceipt, ContainerStats, CreateParams, ExecParams, ExitOutcome,
    ProcessInfo, RestoreParams, RuntimeManager, TaskState, UpdateResourcesParams,
};

/// ZAP binary frame magic + version (`"ZAP\x01"`).
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP\x01";

/// Fixed byte length of the ZAP binary frame header.
pub const ZAP_HEADER_LEN: usize = 16;

/// Canonical ZAP wire protocol identifier carried in every ZAP payload.
pub const ZAP_WIRE_PROTOCOL: &str = "zap-v1";

/// Host control-plane ZAP transport identifier (`zap+unix://`).
pub const ZAP_UNIX_TRANSPORT: &str = "zap+unix";

/// Guest microVM ZAP transport identifier (`zap+vsock://`).
pub const ZAP_VSOCK_TRANSPORT: &str = "zap+vsock";

/// Network ZAP transport identifier (`zap+tcp://`, fronted by Pure-PQ mTLS / Zero Trust).
pub const ZAP_TCP_TRANSPORT: &str = "zap+tcp";

/// ZAP header flag: client-to-server request frame.
pub const ZAP_FLAG_REQUEST: u16 = 0x0001;

/// ZAP header flag: server-to-client response frame.
pub const ZAP_FLAG_RESPONSE: u16 = 0x0002;

/// ZAP header flag: response carries a non-`Ok` [`RpcCode`].
pub const ZAP_FLAG_ERROR: u16 = 0x0004;

/// ZAP header flag: frame targets `zap+vsock` guest transport rather than `zap+unix`.
pub const ZAP_FLAG_VSOCK: u16 = 0x0008;

/// ZAP header flag: frame targets `zap+tcp` network transport.
pub const ZAP_FLAG_TCP: u16 = 0x0010;

const ZAP_KNOWN_FLAGS: u16 =
    ZAP_FLAG_REQUEST | ZAP_FLAG_RESPONSE | ZAP_FLAG_ERROR | ZAP_FLAG_VSOCK | ZAP_FLAG_TCP;

/// Maximum ZAP frame payload size (4 MiB).
pub const MAX_ZAP_FRAME_BYTES: u32 = 4 * 1024 * 1024;

/// Runtime v2 Task API version reported by `Connect`.
pub const TASK_API_VERSION: u32 = 2;

/// Canonical platform-agnostic runtime identifier for `hanzo-container`.
pub const RUNTIME_TYPE: &str = "hanzo-vm";

/// Legacy alias retained for Rust API callers; resolves to `"hanzo-vm"`.
pub const RUNTIME_TYPE_V2: &str = RUNTIME_TYPE;

/// Explicit ZAP opcode mapping for all 19 `hanzo-container` Task RPC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ZapOpcode {
    State = 1,
    Create = 2,
    Start = 3,
    Delete = 4,
    Pids = 5,
    Pause = 6,
    Resume = 7,
    Checkpoint = 8,
    Kill = 9,
    Exec = 10,
    ResizePty = 11,
    CloseIO = 12,
    Update = 13,
    Wait = 14,
    Stats = 15,
    Connect = 16,
    Shutdown = 17,
    Restore = 18,
    Capabilities = 19,
    CriVersion = 32,
    CriStatus = 33,
    CriRunPodSandbox = 34,
    CriStopPodSandbox = 35,
    CriRemovePodSandbox = 36,
    CriPodSandboxStatus = 37,
    CriListPodSandbox = 38,
    CriCreateContainer = 39,
    CriStartContainer = 40,
    CriStopContainer = 41,
    CriRemoveContainer = 42,
    CriListContainers = 43,
    CriContainerStatus = 44,
    CriExecSync = 45,
    CriListImages = 46,
    CriImageStatus = 47,
    CriPullImage = 48,
    CriRemoveImage = 49,
    CriImageFsInfo = 50,
}

impl ZapOpcode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl TryFrom<u16> for ZapOpcode {
    type Error = anyhow::Error;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            1 => Ok(Self::State),
            2 => Ok(Self::Create),
            3 => Ok(Self::Start),
            4 => Ok(Self::Delete),
            5 => Ok(Self::Pids),
            6 => Ok(Self::Pause),
            7 => Ok(Self::Resume),
            8 => Ok(Self::Checkpoint),
            9 => Ok(Self::Kill),
            10 => Ok(Self::Exec),
            11 => Ok(Self::ResizePty),
            12 => Ok(Self::CloseIO),
            13 => Ok(Self::Update),
            14 => Ok(Self::Wait),
            15 => Ok(Self::Stats),
            16 => Ok(Self::Connect),
            17 => Ok(Self::Shutdown),
            18 => Ok(Self::Restore),
            19 => Ok(Self::Capabilities),
            32 => Ok(Self::CriVersion),
            33 => Ok(Self::CriStatus),
            34 => Ok(Self::CriRunPodSandbox),
            35 => Ok(Self::CriStopPodSandbox),
            36 => Ok(Self::CriRemovePodSandbox),
            37 => Ok(Self::CriPodSandboxStatus),
            38 => Ok(Self::CriListPodSandbox),
            39 => Ok(Self::CriCreateContainer),
            40 => Ok(Self::CriStartContainer),
            41 => Ok(Self::CriStopContainer),
            42 => Ok(Self::CriRemoveContainer),
            43 => Ok(Self::CriListContainers),
            44 => Ok(Self::CriContainerStatus),
            45 => Ok(Self::CriExecSync),
            46 => Ok(Self::CriListImages),
            47 => Ok(Self::CriImageStatus),
            48 => Ok(Self::CriPullImage),
            49 => Ok(Self::CriRemoveImage),
            50 => Ok(Self::CriImageFsInfo),
            other => bail!("unknown ZAP Task RPC opcode {other}"),
        }
    }
}

/// 16-byte binary ZAP frame header (`magic + flags + opcode + request_id + payload_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapFrameHeader {
    pub magic: [u8; 4],
    pub flags: u16,
    pub opcode: ZapOpcode,
    pub request_id: u32,
    pub payload_len: u32,
}

impl ZapFrameHeader {
    pub fn new(flags: u16, opcode: ZapOpcode, request_id: u32, payload_len: u32) -> Result<Self> {
        validate_zap_flags(flags)?;
        ensure!(
            payload_len > 0 && payload_len <= MAX_ZAP_FRAME_BYTES,
            "ZAP frame payload_len {payload_len} out of bounds (1..={MAX_ZAP_FRAME_BYTES})"
        );
        Ok(Self {
            magic: ZAP_MAGIC,
            flags,
            opcode,
            request_id,
            payload_len,
        })
    }

    pub fn to_bytes(&self) -> [u8; ZAP_HEADER_LEN] {
        let mut out = [0u8; ZAP_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.flags.to_be_bytes());
        out[6..8].copy_from_slice(&self.opcode.as_u16().to_be_bytes());
        out[8..12].copy_from_slice(&self.request_id.to_be_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8; ZAP_HEADER_LEN]) -> Result<Self> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != ZAP_MAGIC {
            bail!(
                "invalid ZAP frame magic {magic:02x?}: expected ZAP\\x01 (non-ZAP frames are rejected)"
            );
        }
        let flags = u16::from_be_bytes([buf[4], buf[5]]);
        validate_zap_flags(flags)?;
        let opcode = ZapOpcode::try_from(u16::from_be_bytes([buf[6], buf[7]]))?;
        let request_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let payload_len = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if payload_len == 0 || payload_len > MAX_ZAP_FRAME_BYTES {
            bail!("ZAP frame payload_len {payload_len} out of bounds (1..={MAX_ZAP_FRAME_BYTES})");
        }
        Ok(Self {
            magic,
            flags,
            opcode,
            request_id,
            payload_len,
        })
    }

    pub fn expected_transport(&self) -> &'static str {
        if self.flags & ZAP_FLAG_VSOCK != 0 {
            ZAP_VSOCK_TRANSPORT
        } else if self.flags & ZAP_FLAG_TCP != 0 {
            ZAP_TCP_TRANSPORT
        } else {
            ZAP_UNIX_TRANSPORT
        }
    }
}

fn validate_zap_flags(flags: u16) -> Result<()> {
    if flags & !ZAP_KNOWN_FLAGS != 0 {
        bail!("unknown ZAP frame flags 0x{flags:04x}");
    }
    let is_req = flags & ZAP_FLAG_REQUEST != 0;
    let is_resp = flags & ZAP_FLAG_RESPONSE != 0;
    if is_req == is_resp {
        bail!(
            "invalid ZAP direction flags 0x{flags:04x}: must set exactly one of REQUEST or RESPONSE"
        );
    }
    if is_req && (flags & ZAP_FLAG_ERROR != 0) {
        bail!("invalid ZAP flags 0x{flags:04x}: ERROR flag is only valid on RESPONSE frames");
    }
    if (flags & ZAP_FLAG_VSOCK != 0) && (flags & ZAP_FLAG_TCP != 0) {
        bail!(
            "invalid ZAP flags 0x{flags:04x}: VSOCK and TCP transport flags are mutually exclusive"
        );
    }
    Ok(())
}

/// Derive the deterministic Unix socket path for a `(namespace, id)` pair.
pub fn derive_socket_path(state_dir: &Path, namespace: &str, id: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b"/");
    hasher.update(id.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    state_dir.join(format!("{}.sock", &hex[..32]))
}

/// Format a Unix socket path as a native ZAP `zap+unix://...` endpoint address.
pub fn format_zap_unix_address(socket_path: &Path) -> String {
    format!("{ZAP_UNIX_TRANSPORT}://{}", socket_path.display())
}

/// Parse a `zap+unix://...` endpoint address back into its filesystem socket path.
///
/// Rejects any non-`zap+unix://` scheme cleanly.
pub fn parse_zap_unix_address(address: &str) -> Result<PathBuf> {
    let prefix = format!("{ZAP_UNIX_TRANSPORT}://");
    let raw_path = address.strip_prefix(&prefix).ok_or_else(|| {
        anyhow::anyhow!("invalid ZAP Unix address '{address}': must start with '{prefix}'")
    })?;
    ensure!(
        !raw_path.is_empty(),
        "invalid ZAP Unix address '{address}': socket path must not be empty"
    );
    Ok(PathBuf::from(raw_path))
}

/// Format a guest vsock endpoint as a native ZAP `zap+vsock://<cid>:<port>` address.
pub fn format_zap_vsock_address(cid: u32, port: u32) -> String {
    format!("{ZAP_VSOCK_TRANSPORT}://{cid}:{port}")
}

/// Format a TCP host:port endpoint as a native ZAP `zap+tcp://<host:port>` address.
pub fn format_zap_tcp_address(addr: &str) -> String {
    format!("{ZAP_TCP_TRANSPORT}://{addr}")
}

/// Parse a `zap+tcp://<host:port>` endpoint address back into its `host:port`.
pub fn parse_zap_tcp_address(address: &str) -> Result<String> {
    let prefix = format!("{ZAP_TCP_TRANSPORT}://");
    let raw = address.strip_prefix(&prefix).ok_or_else(|| {
        anyhow::anyhow!("invalid ZAP TCP address '{address}': must start with '{prefix}'")
    })?;
    ensure!(
        !raw.is_empty(),
        "invalid ZAP TCP address '{address}': host:port must not be empty"
    );
    Ok(raw.to_string())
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

/// Canonical ZAP Task RPC status codes returned in [`TaskRpcResponse`].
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

/// Complete 18-method `hanzo-container` Task RPC request union (`State..Shutdown` + native `Restore`).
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
    /// Query host hypervisor and HIP-1146 capability matrix over ZAP.
    Capabilities,
    CriVersion {
        #[serde(default)]
        version: String,
    },
    CriStatus {
        #[serde(default)]
        verbose: bool,
    },
    CriRunPodSandbox {
        config: CriPodSandboxConfig,
        #[serde(default)]
        runtime_handler: String,
    },
    CriStopPodSandbox {
        pod_sandbox_id: String,
    },
    CriRemovePodSandbox {
        pod_sandbox_id: String,
    },
    CriPodSandboxStatus {
        pod_sandbox_id: String,
        #[serde(default)]
        verbose: bool,
    },
    CriListPodSandbox {
        #[serde(default)]
        filter: Option<CriPodSandboxFilter>,
    },
    CriCreateContainer {
        pod_sandbox_id: String,
        config: CriContainerConfig,
        #[serde(default)]
        sandbox_config: Option<CriPodSandboxConfig>,
    },
    CriStartContainer {
        container_id: String,
    },
    CriStopContainer {
        container_id: String,
        #[serde(default)]
        timeout: i64,
    },
    CriRemoveContainer {
        container_id: String,
    },
    CriListContainers {
        #[serde(default)]
        filter: Option<CriContainerFilter>,
    },
    CriContainerStatus {
        container_id: String,
        #[serde(default)]
        verbose: bool,
    },
    CriExecSync {
        container_id: String,
        cmd: Vec<String>,
        #[serde(default)]
        timeout: i64,
    },
    CriListImages {
        #[serde(default)]
        filter: Option<CriImageFilter>,
    },
    CriImageStatus {
        image: CriImageSpec,
        #[serde(default)]
        verbose: bool,
    },
    CriPullImage {
        image: CriImageSpec,
        #[serde(default)]
        auth: Option<CriAuthConfig>,
        #[serde(default)]
        sandbox_config: Option<CriPodSandboxConfig>,
    },
    CriRemoveImage {
        image: CriImageSpec,
    },
    CriImageFsInfo,
}

impl TaskRpcRequest {
    /// Map this request variant to its canonical 16-bit [`ZapOpcode`].
    pub const fn opcode(&self) -> ZapOpcode {
        match self {
            Self::State { .. } => ZapOpcode::State,
            Self::Create(_) => ZapOpcode::Create,
            Self::Start { .. } => ZapOpcode::Start,
            Self::Delete { .. } => ZapOpcode::Delete,
            Self::Pids { .. } => ZapOpcode::Pids,
            Self::Pause { .. } => ZapOpcode::Pause,
            Self::Resume { .. } => ZapOpcode::Resume,
            Self::Checkpoint(_) => ZapOpcode::Checkpoint,
            Self::Restore(_) => ZapOpcode::Restore,
            Self::Kill { .. } => ZapOpcode::Kill,
            Self::Exec(_) => ZapOpcode::Exec,
            Self::ResizePty { .. } => ZapOpcode::ResizePty,
            Self::CloseIO { .. } => ZapOpcode::CloseIO,
            Self::Update(_) => ZapOpcode::Update,
            Self::Wait { .. } => ZapOpcode::Wait,
            Self::Stats { .. } => ZapOpcode::Stats,
            Self::Connect { .. } => ZapOpcode::Connect,
            Self::Shutdown { .. } => ZapOpcode::Shutdown,
            Self::Capabilities => ZapOpcode::Capabilities,
            Self::CriVersion { .. } => ZapOpcode::CriVersion,
            Self::CriStatus { .. } => ZapOpcode::CriStatus,
            Self::CriRunPodSandbox { .. } => ZapOpcode::CriRunPodSandbox,
            Self::CriStopPodSandbox { .. } => ZapOpcode::CriStopPodSandbox,
            Self::CriRemovePodSandbox { .. } => ZapOpcode::CriRemovePodSandbox,
            Self::CriPodSandboxStatus { .. } => ZapOpcode::CriPodSandboxStatus,
            Self::CriListPodSandbox { .. } => ZapOpcode::CriListPodSandbox,
            Self::CriCreateContainer { .. } => ZapOpcode::CriCreateContainer,
            Self::CriStartContainer { .. } => ZapOpcode::CriStartContainer,
            Self::CriStopContainer { .. } => ZapOpcode::CriStopContainer,
            Self::CriRemoveContainer { .. } => ZapOpcode::CriRemoveContainer,
            Self::CriListContainers { .. } => ZapOpcode::CriListContainers,
            Self::CriContainerStatus { .. } => ZapOpcode::CriContainerStatus,
            Self::CriExecSync { .. } => ZapOpcode::CriExecSync,
            Self::CriListImages { .. } => ZapOpcode::CriListImages,
            Self::CriImageStatus { .. } => ZapOpcode::CriImageStatus,
            Self::CriPullImage { .. } => ZapOpcode::CriPullImage,
            Self::CriRemoveImage { .. } => ZapOpcode::CriRemoveImage,
            Self::CriImageFsInfo => ZapOpcode::CriImageFsInfo,
        }
    }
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
    Capabilities(RuntimeCapabilities),
    CriVersion(CriVersionResult),
    CriStatus(CriStatusResult),
    CriRunPodSandbox(CriRunPodSandboxResult),
    CriPodSandboxStatus(CriPodSandboxStatusResult),
    CriListPodSandbox(CriListPodSandboxResult),
    CriCreateContainer(CriCreateContainerResult),
    CriListContainers(CriListContainersResult),
    CriContainerStatus(CriContainerStatusResult),
    CriExecSync(CriExecSyncResult),
    CriListImages(CriListImagesResult),
    CriImageStatus(CriImageStatusResult),
    CriPullImage(CriPullImageResult),
    CriImageFsInfo(CriImageFsInfoResult),
}

/// ZAP RPC reply envelope.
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

static DEFAULT_CRI_STATE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Native ZAP Task + CRI service dispatcher backed by [`RuntimeManager`] and [`CriService`].
pub struct TaskService {
    runtime: Arc<RuntimeManager>,
    cri: CriService,
}

impl TaskService {
    pub fn new(runtime: Arc<RuntimeManager>) -> Self {
        let seq = DEFAULT_CRI_STATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let state_dir = std::env::temp_dir().join(format!(
            "hanzo-container-state-{}-{seq}",
            std::process::id()
        ));
        Self::with_state_dir(runtime, state_dir)
    }

    pub fn with_state_dir(runtime: Arc<RuntimeManager>, state_dir: PathBuf) -> Self {
        let cri = CriService::new(Arc::clone(&runtime), state_dir);
        Self { runtime, cri }
    }

    pub fn runtime(&self) -> &Arc<RuntimeManager> {
        &self.runtime
    }

    pub fn cri(&self) -> &CriService {
        &self.cri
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
            TaskRpcRequest::Capabilities => Ok(TaskRpcResult::Capabilities(current_capabilities())),
            TaskRpcRequest::CriVersion { version } => self.cri.version(&version),
            TaskRpcRequest::CriStatus { verbose } => self.cri.status(verbose),
            TaskRpcRequest::CriRunPodSandbox {
                config,
                runtime_handler,
            } => self.cri.run_pod_sandbox(config, runtime_handler),
            TaskRpcRequest::CriStopPodSandbox { pod_sandbox_id } => {
                self.cri.stop_pod_sandbox(&pod_sandbox_id)
            }
            TaskRpcRequest::CriRemovePodSandbox { pod_sandbox_id } => {
                self.cri.remove_pod_sandbox(&pod_sandbox_id)
            }
            TaskRpcRequest::CriPodSandboxStatus {
                pod_sandbox_id,
                verbose,
            } => self.cri.pod_sandbox_status(&pod_sandbox_id, verbose),
            TaskRpcRequest::CriListPodSandbox { filter } => self.cri.list_pod_sandbox(filter),
            TaskRpcRequest::CriCreateContainer {
                pod_sandbox_id,
                config,
                sandbox_config,
            } => self
                .cri
                .create_container(pod_sandbox_id, config, sandbox_config),
            TaskRpcRequest::CriStartContainer { container_id } => {
                self.cri.start_container(&container_id)
            }
            TaskRpcRequest::CriStopContainer {
                container_id,
                timeout,
            } => self.cri.stop_container(&container_id, timeout),
            TaskRpcRequest::CriRemoveContainer { container_id } => {
                self.cri.remove_container(&container_id)
            }
            TaskRpcRequest::CriListContainers { filter } => self.cri.list_containers(filter),
            TaskRpcRequest::CriContainerStatus {
                container_id,
                verbose,
            } => self.cri.container_status(&container_id, verbose),
            TaskRpcRequest::CriExecSync {
                container_id,
                cmd,
                timeout,
            } => self.cri.exec_sync(&container_id, cmd, timeout),
            TaskRpcRequest::CriListImages { filter } => self.cri.list_images(filter),
            TaskRpcRequest::CriImageStatus { image, verbose } => {
                self.cri.image_status(image, verbose)
            }
            TaskRpcRequest::CriPullImage {
                image,
                auth,
                sandbox_config,
            } => self.cri.pull_image(image, auth, sandbox_config),
            TaskRpcRequest::CriRemoveImage { image } => self.cri.remove_image(image),
            TaskRpcRequest::CriImageFsInfo => self.cri.image_fs_info(),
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
// Native ZAP binary framing codec (`ZAP\x01` 16-byte header + deterministic body)
// ---------------------------------------------------------------------------

fn validate_transport_name(transport: &str) -> Result<u16> {
    match transport {
        ZAP_UNIX_TRANSPORT => Ok(0),
        ZAP_VSOCK_TRANSPORT => Ok(ZAP_FLAG_VSOCK),
        ZAP_TCP_TRANSPORT => Ok(ZAP_FLAG_TCP),
        other => bail!(
            "unsupported ZAP transport '{other}': expected '{ZAP_UNIX_TRANSPORT}', '{ZAP_TCP_TRANSPORT}', or '{ZAP_VSOCK_TRANSPORT}'"
        ),
    }
}

/// Encode a canonical ZAP binary payload carrying explicit `wire_protocol = "zap-v1"`,
/// `transport` (`"zap+unix"` or `"zap+vsock"`), and deterministic canonical body bytes.
pub fn encode_zap_payload<T: Serialize>(transport: &str, msg: &T) -> Result<Vec<u8>> {
    validate_transport_name(transport)?;
    // Round-trip through serde_json::Value so all maps serialize in deterministic BTreeMap key order.
    let canonical_val = serde_json::to_value(msg).context("canonicalizing ZAP payload")?;
    let body = serde_json::to_vec(&canonical_val).context("serializing ZAP body")?;

    let proto_bytes = ZAP_WIRE_PROTOCOL.as_bytes();
    let transport_bytes = transport.as_bytes();
    let total_len = 1 + proto_bytes.len() + 1 + transport_bytes.len() + 4 + body.len();
    ensure!(
        total_len <= MAX_ZAP_FRAME_BYTES as usize,
        "ZAP payload {total_len} exceeds max frame size {MAX_ZAP_FRAME_BYTES}"
    );

    let mut payload = Vec::with_capacity(total_len);
    payload.push(proto_bytes.len() as u8);
    payload.extend_from_slice(proto_bytes);
    payload.push(transport_bytes.len() as u8);
    payload.extend_from_slice(transport_bytes);
    payload.extend_from_slice(&(body.len() as u32).to_be_bytes());
    payload.extend_from_slice(&body);
    Ok(payload)
}

/// Decode and strictly validate a canonical ZAP binary payload envelope.
pub fn decode_zap_payload<T: for<'de> Deserialize<'de>>(
    expected_transport: &str,
    payload: &[u8],
) -> Result<T> {
    validate_transport_name(expected_transport)?;
    let mut cursor = 0usize;

    ensure!(
        cursor < payload.len(),
        "truncated ZAP payload: missing wire_protocol length"
    );
    let proto_len = payload[cursor] as usize;
    cursor += 1;
    ensure!(
        cursor + proto_len <= payload.len(),
        "truncated ZAP payload: wire_protocol exceeds frame bounds"
    );
    let wire_protocol = std::str::from_utf8(&payload[cursor..cursor + proto_len])
        .context("invalid UTF-8 in ZAP wire_protocol")?;
    ensure!(
        wire_protocol == ZAP_WIRE_PROTOCOL,
        "unsupported ZAP wire_protocol '{wire_protocol}': expected '{ZAP_WIRE_PROTOCOL}'"
    );
    cursor += proto_len;

    ensure!(
        cursor < payload.len(),
        "truncated ZAP payload: missing transport length"
    );
    let transport_len = payload[cursor] as usize;
    cursor += 1;
    ensure!(
        cursor + transport_len <= payload.len(),
        "truncated ZAP payload: transport exceeds frame bounds"
    );
    let transport = std::str::from_utf8(&payload[cursor..cursor + transport_len])
        .context("invalid UTF-8 in ZAP transport")?;
    ensure!(
        transport == expected_transport,
        "ZAP transport mismatch: got '{transport}', expected '{expected_transport}'"
    );
    cursor += transport_len;

    ensure!(
        cursor + 4 <= payload.len(),
        "truncated ZAP payload: missing body length"
    );
    let body_len = u32::from_be_bytes([
        payload[cursor],
        payload[cursor + 1],
        payload[cursor + 2],
        payload[cursor + 3],
    ]) as usize;
    cursor += 4;
    ensure!(
        cursor + body_len == payload.len(),
        "ZAP payload length mismatch: expected {} body bytes, found {}",
        body_len,
        payload.len().saturating_sub(cursor)
    );

    serde_json::from_slice(&payload[cursor..cursor + body_len])
        .context("decoding canonical ZAP body")
}

/// Write a complete ZAP request frame (16-byte header + deterministic payload) to `writer`.
pub fn write_zap_request_frame(
    writer: &mut impl Write,
    transport: &str,
    request_id: u32,
    req: &TaskRpcRequest,
) -> Result<ZapFrameHeader> {
    let transport_flag = validate_transport_name(transport)?;
    let payload = encode_zap_payload(transport, req)?;
    let header = ZapFrameHeader::new(
        ZAP_FLAG_REQUEST | transport_flag,
        req.opcode(),
        request_id,
        payload.len() as u32,
    )?;
    writer.write_all(&header.to_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(header)
}

/// Read a ZAP request frame from `reader`, returning `Ok(None)` on clean EOF at frame boundary.
pub fn read_zap_request_frame(
    reader: &mut impl Read,
    expected_transport: &str,
) -> Result<Option<(ZapFrameHeader, TaskRpcRequest)>> {
    let Some((header, payload)) = read_raw_zap_frame(reader)? else {
        return Ok(None);
    };
    ensure!(
        header.flags & ZAP_FLAG_REQUEST != 0,
        "expected ZAP REQUEST frame, got flags 0x{:04x}",
        header.flags
    );
    ensure!(
        header.expected_transport() == expected_transport,
        "ZAP header transport '{}' does not match expected '{expected_transport}'",
        header.expected_transport()
    );
    let req: TaskRpcRequest = decode_zap_payload(expected_transport, &payload)?;
    ensure!(
        req.opcode() == header.opcode,
        "ZAP opcode mismatch: header={:?}, payload={:?}",
        header.opcode,
        req.opcode()
    );
    Ok(Some((header, req)))
}

/// Write a complete ZAP response frame (16-byte header + deterministic payload) to `writer`.
pub fn write_zap_response_frame(
    writer: &mut impl Write,
    transport: &str,
    opcode: ZapOpcode,
    request_id: u32,
    resp: &TaskRpcResponse,
) -> Result<ZapFrameHeader> {
    let transport_flag = validate_transport_name(transport)?;
    let err_flag = if resp.code == RpcCode::Ok {
        0
    } else {
        ZAP_FLAG_ERROR
    };
    let payload = encode_zap_payload(transport, resp)?;
    let header = ZapFrameHeader::new(
        ZAP_FLAG_RESPONSE | transport_flag | err_flag,
        opcode,
        request_id,
        payload.len() as u32,
    )?;
    writer.write_all(&header.to_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(header)
}

/// Read a ZAP response frame from `reader`, returning `Ok(None)` on clean EOF at frame boundary.
pub fn read_zap_response_frame(
    reader: &mut impl Read,
    expected_transport: &str,
) -> Result<Option<(ZapFrameHeader, TaskRpcResponse)>> {
    let Some((header, payload)) = read_raw_zap_frame(reader)? else {
        return Ok(None);
    };
    ensure!(
        header.flags & ZAP_FLAG_RESPONSE != 0,
        "expected ZAP RESPONSE frame, got flags 0x{:04x}",
        header.flags
    );
    ensure!(
        header.expected_transport() == expected_transport,
        "ZAP header transport '{}' does not match expected '{expected_transport}'",
        header.expected_transport()
    );
    let resp: TaskRpcResponse = decode_zap_payload(expected_transport, &payload)?;
    let has_err_flag = header.flags & ZAP_FLAG_ERROR != 0;
    let is_err_code = resp.code != RpcCode::Ok;
    ensure!(
        has_err_flag == is_err_code,
        "ZAP response ERROR flag ({has_err_flag}) disagrees with response code {:?}",
        resp.code
    );
    Ok(Some((header, resp)))
}

fn read_raw_zap_frame(reader: &mut impl Read) -> Result<Option<(ZapFrameHeader, Vec<u8>)>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => unreachable!(),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut header_buf = [0u8; ZAP_HEADER_LEN];
    header_buf[0] = first[0];
    reader
        .read_exact(&mut header_buf[1..])
        .context("reading 16-byte ZAP frame header")?;
    let header = ZapFrameHeader::from_bytes(&header_buf)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    reader
        .read_exact(&mut payload)
        .context("reading ZAP frame payload")?;
    Ok(Some((header, payload)))
}

// ---------------------------------------------------------------------------
// Native ZAP Unix socket server & client (`zap+unix://`)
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
        .with_context(|| format!("binding ZAP runtime socket {}", path.display()))?;
    Ok(listener)
}

/// Serve native ZAP (`zap-v1`) Task & CRI RPC requests on a single bidirectional stream.
fn serve_zap_stream<S: Read + Write>(
    stream: &mut S,
    transport: &str,
    service: &TaskService,
) -> bool {
    loop {
        if service.runtime().is_shutdown() {
            return true;
        }
        let (header, req) = match read_zap_request_frame(stream, transport) {
            Ok(Some(frame)) => frame,
            Ok(None) => return false,
            Err(e) => {
                if let Some(io_err) = e.downcast_ref::<io::Error>() {
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                }
                tracing::warn!("rejected invalid/non-ZAP frame on {transport} stream: {e:#}");
                return false;
            }
        };
        let resp = service.dispatch(req);
        if let Err(e) =
            write_zap_response_frame(stream, transport, header.opcode, header.request_id, &resp)
        {
            tracing::warn!("ZAP write error on {transport}: {e:#}");
            return false;
        }
        if service.runtime().is_shutdown() {
            return true;
        }
    }
}

/// Serve native ZAP (`zap-v1` / `zap+unix://`) Task & CRI RPC requests concurrently until `Shutdown`.
///
/// Connections sending non-ZAP frames are cleanly rejected and closed without crashing the server.
pub fn serve_zap_unix_listener(listener: UnixListener, service: Arc<TaskService>) -> Result<()> {
    let _ = listener.set_nonblocking(true);
    let mut workers = Vec::new();
    while !service.runtime().is_shutdown() {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let svc = Arc::clone(&service);
                workers.push(std::thread::spawn(move || {
                    serve_zap_stream(&mut stream, ZAP_UNIX_TRANSPORT, &svc);
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                tracing::warn!("ZAP accept error: {e}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

/// Bind a TCP socket listener for native ZAP (`zap+tcp://`) Task & CRI RPC requests.
pub fn bind_tcp_socket(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr).with_context(|| format!("binding ZAP TCP socket {addr}"))
}

/// Serve native ZAP (`zap-v1` / `zap+tcp://`) Task & CRI RPC requests concurrently until `Shutdown`.
pub fn serve_zap_tcp_listener(listener: TcpListener, service: Arc<TaskService>) -> Result<()> {
    let _ = listener.set_nonblocking(true);
    let mut workers = Vec::new();
    while !service.runtime().is_shutdown() {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let svc = Arc::clone(&service);
                workers.push(std::thread::spawn(move || {
                    serve_zap_stream(&mut stream, ZAP_TCP_TRANSPORT, &svc);
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                tracing::warn!("ZAP TCP accept error: {e}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

/// Native ZAP (`zap-v1` / `zap+tcp://`) RPC client.
pub struct ZapTcpClient {
    stream: TcpStream,
    next_request_id: u32,
}

impl ZapTcpClient {
    pub fn connect(addr: &str) -> Result<Self> {
        let stream =
            TcpStream::connect(addr).with_context(|| format!("connecting to ZAP TCP {addr}"))?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            next_request_id: 1,
        })
    }

    pub fn connect_address(address: &str) -> Result<Self> {
        let addr = parse_zap_tcp_address(address)?;
        Self::connect(&addr)
    }

    pub fn call(&mut self, req: &TaskRpcRequest) -> Result<TaskRpcResponse> {
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let req_header = write_zap_request_frame(&mut self.stream, ZAP_TCP_TRANSPORT, req_id, req)?;
        let (resp_header, resp) = read_zap_response_frame(&mut self.stream, ZAP_TCP_TRANSPORT)?
            .ok_or_else(|| anyhow::anyhow!("runtime closed ZAP TCP socket before sending reply"))?;
        ensure!(
            resp_header.request_id == req_header.request_id,
            "ZAP response request_id mismatch: got {}, expected {}",
            resp_header.request_id,
            req_header.request_id
        );
        ensure!(
            resp_header.opcode == req_header.opcode,
            "ZAP response opcode mismatch: got {:?}, expected {:?}",
            resp_header.opcode,
            req_header.opcode
        );
        Ok(resp)
    }
}

/// Native ZAP (`zap-v1` / `zap+unix://`) RPC client for runtime control and integration testing.
pub struct ZapUnixClient {
    stream: UnixStream,
    next_request_id: u32,
}

impl ZapUnixClient {
    pub fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connecting to ZAP socket {}", path.display()))?;
        Ok(Self {
            stream,
            next_request_id: 1,
        })
    }

    pub fn connect_address(address: &str) -> Result<Self> {
        let path = parse_zap_unix_address(address)?;
        Self::connect(&path)
    }

    pub fn call(&mut self, req: &TaskRpcRequest) -> Result<TaskRpcResponse> {
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let req_header =
            write_zap_request_frame(&mut self.stream, ZAP_UNIX_TRANSPORT, req_id, req)?;
        let (resp_header, resp) = read_zap_response_frame(&mut self.stream, ZAP_UNIX_TRANSPORT)?
            .ok_or_else(|| anyhow::anyhow!("runtime closed ZAP socket before sending reply"))?;
        ensure!(
            resp_header.request_id == req_header.request_id,
            "ZAP response request_id mismatch: got {}, expected {}",
            resp_header.request_id,
            req_header.request_id
        );
        ensure!(
            resp_header.opcode == req_header.opcode,
            "ZAP response opcode mismatch: got {:?}, expected {:?}",
            resp_header.opcode,
            req_header.opcode
        );
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{OciLinux, OciNamespace, OciProcess, OciRoot, OciSpec, CRI_CONTAINER_TYPE};
    use crate::runtime::{RuntimeConfig, StdioSpec, TaskStatus};
    use std::collections::BTreeMap;
    use std::io::Cursor;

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
    fn zap_header_roundtrip_and_non_zap_frame_rejection() {
        let hdr = ZapFrameHeader::new(ZAP_FLAG_REQUEST, ZapOpcode::Create, 42, 128).unwrap();
        let raw = hdr.to_bytes();
        assert_eq!(&raw[0..4], b"ZAP\x01");
        assert_eq!(ZapFrameHeader::from_bytes(&raw).unwrap(), hdr);

        // Legacy u32-length-prefixed JSON frame must be rejected cleanly
        let legacy_json = br#"{"method":"Connect","params":{"id":"x"}}"#;
        let mut legacy_wire = Vec::new();
        legacy_wire.extend_from_slice(&(legacy_json.len() as u32).to_be_bytes());
        legacy_wire.extend_from_slice(legacy_json);
        let mut cur = Cursor::new(legacy_wire);
        let err = read_zap_request_frame(&mut cur, ZAP_UNIX_TRANSPORT).unwrap_err();
        assert!(format!("{err:#}").contains("invalid ZAP frame magic"));

        // Wrong magic bytes must be rejected
        let mut bad_magic = raw;
        bad_magic[0..4].copy_from_slice(b"HTTP");
        assert!(ZapFrameHeader::from_bytes(&bad_magic).is_err());

        // Unknown opcode must be rejected
        let mut bad_op = raw;
        bad_op[6..8].copy_from_slice(&999u16.to_be_bytes());
        assert!(ZapFrameHeader::from_bytes(&bad_op).is_err());

        // Header/body opcode mismatch must be rejected
        let req = TaskRpcRequest::Connect { id: "pod-1".into() };
        let payload = encode_zap_payload(ZAP_UNIX_TRANSPORT, &req).unwrap();
        let mismatch_hdr =
            ZapFrameHeader::new(ZAP_FLAG_REQUEST, ZapOpcode::Pause, 7, payload.len() as u32)
                .unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&mismatch_hdr.to_bytes());
        wire.extend_from_slice(&payload);
        let mut cur = Cursor::new(wire);
        let err = read_zap_request_frame(&mut cur, ZAP_UNIX_TRANSPORT).unwrap_err();
        assert!(format!("{err:#}").contains("ZAP opcode mismatch"));
    }

    #[test]
    fn zap_vsock_framing_and_address_helpers_enforce_zap_scheme() {
        let sock = PathBuf::from("/tmp/hc/test.sock");
        let addr = format_zap_unix_address(&sock);
        assert_eq!(addr, "zap+unix:///tmp/hc/test.sock");
        assert_eq!(parse_zap_unix_address(&addr).unwrap(), sock);
        assert!(parse_zap_unix_address("unix:///tmp/hc/test.sock").is_err());
        assert_eq!(format_zap_vsock_address(42, 1024), "zap+vsock://42:1024");

        // Round-trip a zap+vsock request/response frame
        let req = TaskRpcRequest::Stats { id: "pod-v".into() };
        let mut buf = Vec::new();
        let hdr = write_zap_request_frame(&mut buf, ZAP_VSOCK_TRANSPORT, 99, &req).unwrap();
        assert_eq!(hdr.flags, ZAP_FLAG_REQUEST | ZAP_FLAG_VSOCK);
        assert_eq!(hdr.opcode, ZapOpcode::Stats);

        // Reading a zap+vsock frame on a zap+unix endpoint must fail
        let mut wrong_transport = Cursor::new(buf.clone());
        assert!(read_zap_request_frame(&mut wrong_transport, ZAP_UNIX_TRANSPORT).is_err());

        // Reading on zap+vsock succeeds
        let mut ok_cur = Cursor::new(buf);
        let (decoded_hdr, decoded_req) = read_zap_request_frame(&mut ok_cur, ZAP_VSOCK_TRANSPORT)
            .unwrap()
            .unwrap();
        assert_eq!(decoded_hdr.request_id, 99);
        assert_eq!(decoded_req.opcode(), ZapOpcode::Stats);
    }

    #[test]
    fn end_to_end_zap_unix_rpc_covers_all_18_task_methods_and_rejects_non_zap() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = derive_socket_path(tmp.path(), "k8s.io", "pod-rpc-1");
        let zap_addr = format_zap_unix_address(&sock_path);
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
            serve_zap_unix_listener(listener, server_svc).unwrap();
        });

        // 0. Send a raw non-ZAP frame first: server must reject & close cleanly without crashing
        {
            let mut raw_stream = UnixStream::connect(&sock_path).unwrap();
            raw_stream
                .write_all(b"\x00\x00\x00\x10{\"not\":\"zap\"}")
                .unwrap();
            let _ = raw_stream.shutdown(std::net::Shutdown::Write);
            let mut sink = Vec::new();
            match raw_stream.read_to_end(&mut sink) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => panic!("unexpected error reading rejected non-ZAP stream: {e}"),
            }
            assert!(sink.is_empty(), "server must not reply to non-ZAP frames");
        }

        let mut client = ZapUnixClient::connect_address(&zap_addr).unwrap();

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

        // 8. Error response path (NotFound) carries ZAP_FLAG_ERROR
        let err_resp = client
            .call(&TaskRpcRequest::State {
                id: "nonexistent-pod".into(),
                exec_id: String::new(),
            })
            .unwrap();
        assert_eq!(err_resp.code, RpcCode::NotFound);
        assert!(err_resp.error.is_some());

        // 9. Kill + Wait + Delete + Shutdown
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

    #[test]
    fn zap_tcp_capabilities_and_roundtrip_reject_non_zap() {
        let cfg = RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        };
        let rt = Arc::new(RuntimeManager::simulated(cfg));
        let svc = Arc::new(TaskService::new(rt));
        let listener = bind_tcp_socket("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let zap_addr = format_zap_tcp_address(&addr);
        assert_eq!(parse_zap_tcp_address(&zap_addr).unwrap(), addr);

        let server_svc = Arc::clone(&svc);
        let server_thread = std::thread::spawn(move || {
            serve_zap_tcp_listener(listener, server_svc).unwrap();
        });

        let mut client = ZapTcpClient::connect_address(&zap_addr).unwrap();
        let caps_resp = client.call(&TaskRpcRequest::Capabilities).unwrap();
        assert_eq!(caps_resp.code, RpcCode::Ok);
        match caps_resp.result.unwrap() {
            TaskRpcResult::Capabilities(caps) => {
                assert_eq!(caps.runtime, "hanzo-vm");
                assert_eq!(caps.protocol, ZAP_WIRE_PROTOCOL);
            }
            other => panic!("unexpected capabilities result: {other:?}"),
        }

        let shut_resp = client
            .call(&TaskRpcRequest::Shutdown {
                id: String::new(),
                now: true,
            })
            .unwrap();
        assert_eq!(shut_resp.code, RpcCode::Ok);
        server_thread.join().unwrap();
    }
}
