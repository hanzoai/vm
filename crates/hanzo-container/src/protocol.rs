//! Native ZAP1 binary runtime protocol (`zap-v1`) over `zap+unix://`, `zap+tcp://`, and `zap+vsock://`.
//!
//! Implements the complete 19-method `hanzo-container` Task service contract and
//! 20-method Kubelet CRI contract (`CriVersion..CriReopenContainerLog`, opcodes `32..=51`)
//! over pure deterministic ZAP1 binary framing matching `hanzo/node/daemon/src/ha/zap.rs`
//! (zero JSON on wire).
//!
//! ## Wire Frame Layout (`ZAP1`, 20-byte header)
//!
//! ```text
//! Bytes  0..4  : magic       = *b"ZAP1"
//! Byte   4     : version     = 1u8
//! Byte   5     : opcode      = u8 (1..=19 Task, 32..=51 CRI mapped to ZapOpcode)
//! Bytes  6..8  : flags       = u16 LE (REQUEST=0x0001 | RESPONSE=0x0002 | ERROR=0x0004 | VSOCK=0x0008 | TCP=0x0010)
//! Bytes  8..12 : payload_len = u32 LE (1..=MAX_ZAP_FRAME_BYTES)
//! Bytes 12..16 : request_id  = u32 LE (correlation ID echoed in response)
//! Bytes 16..20 : crc32       = u32 LE (IEEE CRC32 over bytes 4..16 followed by payload)
//! ```
//!
//! Followed immediately by a deterministic binary ZAP1 payload envelope:
//! ```text
//! [u8 wire_protocol_len]["zap-v1"]
//! [u8 transport_len]["zap+unix" | "zap+tcp" | "zap+vsock"]
//! [u32 LE body_len][deterministic binary body]
//! ```
//!
//! `zap+tcp://` unconditionally enforces TLS 1.3 with pure post-quantum
//! `MLKEM1024` key exchange (zero plaintext TCP, zero hybrid/classical fallback,
//! zero TLS 1.2, zero insecure certificate verification).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::Held;
use anyhow::{bail, ensure, Context, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vm_proto::frame::{
    compute_frame_crc, BinCodec, BinReader, BinWriter, ZAP_HEADER_SIZE,
    ZAP_MAGIC as PROTO_ZAP_MAGIC, ZAP_VERSION as PROTO_ZAP_VERSION,
};
use vm_store::SuspendKind;

use crate::capabilities::{current_capabilities, Hip1146Features, RuntimeCapabilities, VmmBackend};
use crate::cri::*;
use crate::oci::ContainerRole;
use crate::runtime::{
    CheckpointParams, CheckpointReceipt, ContainerStats, CreateParams, ExecParams, ExitOutcome,
    ProcessInfo, RestoreParams, RuntimeManager, SandboxState, StdioSpec, TaskState, TaskStatus,
    UpdateResourcesParams,
};

/// ZAP1 binary frame magic (`"ZAP1"`).
pub const ZAP_MAGIC: [u8; 4] = PROTO_ZAP_MAGIC;

/// ZAP1 frame version byte.
pub const ZAP_VERSION: u8 = PROTO_ZAP_VERSION;

/// Fixed byte length of the ZAP1 binary frame header (20 bytes with CRC32).
pub const ZAP_HEADER_LEN: usize = ZAP_HEADER_SIZE;

/// Canonical ZAP wire protocol identifier carried in every ZAP payload.
pub const ZAP_WIRE_PROTOCOL: &str = "zap-v1";

/// Host control-plane ZAP transport identifier (`zap+unix://`).
pub const ZAP_UNIX_TRANSPORT: &str = "zap+unix";

/// Guest microVM ZAP transport identifier (`zap+vsock://`).
pub const ZAP_VSOCK_TRANSPORT: &str = "zap+vsock";

/// Network ZAP transport identifier (`zap+tcp://`, TLS 1.3 ML-KEM-1024 only).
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

/// Timeout for the TLS 1.3 ML-KEM-1024 handshake on `zap+tcp://` connections.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Runtime v2 Task API version reported by `Connect`.
pub const TASK_API_VERSION: u32 = 2;

/// Canonical platform-agnostic runtime identifier for `hanzo-container`.
pub const RUNTIME_TYPE: &str = "hanzo-vm";

/// Legacy alias retained for Rust API callers; resolves to `"hanzo-vm"`.
pub const RUNTIME_TYPE_V2: &str = RUNTIME_TYPE;

/// Explicit ZAP1 opcode mapping for all 19 `hanzo-container` Task RPC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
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
    CriReopenContainerLog = 51,
}

impl ZapOpcode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ZapOpcode {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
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
            51 => Ok(Self::CriReopenContainerLog),
            other => bail!("unknown ZAP Task RPC opcode {other}"),
        }
    }
}

/// 20-byte binary ZAP1 frame header matching `hanzo/node/daemon/src/ha/zap.rs`:
/// `[magic:4][ver:1][opcode:1][flags:u16 LE][payload_len:u32 LE][request_id:u32 LE][crc32:u32 LE]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapFrameHeader {
    pub magic: [u8; 4],
    pub version: u8,
    pub opcode: ZapOpcode,
    pub flags: u16,
    pub payload_len: u32,
    pub request_id: u32,
    pub crc32: u32,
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
            version: ZAP_VERSION,
            opcode,
            flags,
            payload_len,
            request_id,
            crc32: 0,
        })
    }

    /// Encode this header with the IEEE CRC32 computed over bytes `4..16` and `payload`.
    pub fn to_bytes(&self, payload: &[u8]) -> [u8; ZAP_HEADER_LEN] {
        let mut out = [0u8; ZAP_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.opcode.as_u8();
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.request_id.to_le_bytes());
        let crc = compute_frame_crc(&out, payload);
        out[16..20].copy_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn from_bytes(buf: &[u8; ZAP_HEADER_LEN]) -> Result<Self> {
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != ZAP_MAGIC {
            bail!(
                "invalid ZAP frame magic {magic:02x?}: expected ZAP1 (non-ZAP frames are rejected)"
            );
        }
        let version = buf[4];
        if version != ZAP_VERSION {
            bail!("unsupported ZAP frame version {version}: expected {ZAP_VERSION}");
        }
        let opcode = ZapOpcode::try_from(buf[5])?;
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        validate_zap_flags(flags)?;
        let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if payload_len == 0 || payload_len > MAX_ZAP_FRAME_BYTES {
            bail!("ZAP frame payload_len {payload_len} out of bounds (1..={MAX_ZAP_FRAME_BYTES})");
        }
        let request_id = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let crc32 = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        Ok(Self {
            magic,
            version,
            opcode,
            flags,
            payload_len,
            request_id,
            crc32,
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

/// Complete 19-method `hanzo-container` Task RPC request union (`State..Shutdown`, `Restore`, `Capabilities`).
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
    CriReopenContainerLog {
        container_id: String,
    },
}

impl TaskRpcRequest {
    /// Map this request variant to its canonical 8-bit [`ZapOpcode`].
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
            Self::CriReopenContainerLog { .. } => ZapOpcode::CriReopenContainerLog,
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

static NO_CANCEL: AtomicBool = AtomicBool::new(false);

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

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
        self.dispatch_with_cancel(req, &NO_CANCEL)
    }

    fn dispatch_with_cancel(&self, req: TaskRpcRequest, cancel: &AtomicBool) -> TaskRpcResponse {
        match catch_unwind(AssertUnwindSafe(|| self.dispatch_inner(req, cancel))) {
            Ok(Ok(result)) => TaskRpcResponse::ok(result),
            Ok(Err(err)) => {
                let msg = format!("{err:#}");
                let code = classify_error_code(&msg);
                TaskRpcResponse::err(code, msg)
            }
            // The panic hook has already written the message and place to stderr.
            Err(_) => TaskRpcResponse::err(RpcCode::Internal, "request handler panicked"),
        }
    }

    fn dispatch_inner(&self, req: TaskRpcRequest, cancel: &AtomicBool) -> Result<TaskRpcResult> {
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
            } => self
                .cri
                .pull_image_cancellable(image, auth, sandbox_config, cancel),
            TaskRpcRequest::CriRemoveImage { image } => self.cri.remove_image(image),
            TaskRpcRequest::CriImageFsInfo => self.cri.image_fs_info(),
            TaskRpcRequest::CriReopenContainerLog { container_id } => {
                self.cri.reopen_container_log(&container_id)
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
// Deterministic binary codec implementations (zero JSON on wire)
// ---------------------------------------------------------------------------

fn invalid_tag(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn write_path(w: &mut BinWriter, path: &Path) {
    let bytes = path.as_os_str().as_bytes();
    w.u32(bytes.len() as u32);
    w.buf.extend_from_slice(bytes);
}

fn read_path(r: &mut BinReader<'_>) -> io::Result<PathBuf> {
    let bytes = r
        .opt_bytes()?
        .ok_or_else(|| invalid_tag("zap: missing path bytes"))?;
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn write_opt_path(w: &mut BinWriter, path: Option<&Path>) {
    match path {
        None => w.u8(0),
        Some(p) => {
            w.u8(1);
            write_path(w, p);
        }
    }
}

fn read_opt_path(r: &mut BinReader<'_>) -> io::Result<Option<PathBuf>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(read_path(r)?)),
        _ => Err(invalid_tag("zap: invalid optional path tag")),
    }
}

fn read_usize(r: &mut BinReader<'_>) -> io::Result<usize> {
    usize::try_from(r.u64()?).map_err(|_| invalid_tag("zap: usize overflow"))
}

fn encode_vmm_backend(v: VmmBackend, w: &mut BinWriter) {
    w.u8(match v {
        VmmBackend::VmLinuxKvm => 0,
        VmmBackend::VmDarwinVz => 2,
        VmmBackend::VmWindowsWhpx => 3,
    });
}

fn decode_vmm_backend(r: &mut BinReader<'_>) -> io::Result<VmmBackend> {
    match r.u8()? {
        0 => Ok(VmmBackend::VmLinuxKvm),
        2 => Ok(VmmBackend::VmDarwinVz),
        3 => Ok(VmmBackend::VmWindowsWhpx),
        _ => Err(invalid_tag("zap: invalid VmmBackend tag")),
    }
}

fn encode_container_role(v: ContainerRole, w: &mut BinWriter) {
    w.u8(match v {
        ContainerRole::Sandbox => 0,
        ContainerRole::Workload => 1,
    });
}

fn decode_container_role(r: &mut BinReader<'_>) -> io::Result<ContainerRole> {
    match r.u8()? {
        0 => Ok(ContainerRole::Sandbox),
        1 => Ok(ContainerRole::Workload),
        _ => Err(invalid_tag("zap: invalid ContainerRole tag")),
    }
}

fn encode_suspend_kind(v: &SuspendKind, w: &mut BinWriter) {
    w.u8(match v {
        SuspendKind::DiskOnly => 0,
        SuspendKind::FullSuspend => 1,
    });
}

fn decode_suspend_kind(r: &mut BinReader<'_>) -> io::Result<SuspendKind> {
    match r.u8()? {
        0 => Ok(SuspendKind::DiskOnly),
        1 => Ok(SuspendKind::FullSuspend),
        _ => Err(invalid_tag("zap: invalid SuspendKind tag")),
    }
}

fn encode_sandbox_state(v: SandboxState, w: &mut BinWriter) {
    w.u8(match v {
        SandboxState::Created => 0,
        SandboxState::Running => 1,
        SandboxState::Paused => 2,
        SandboxState::Checkpointed => 3,
        SandboxState::Stopped => 4,
    });
}

fn decode_sandbox_state(r: &mut BinReader<'_>) -> io::Result<SandboxState> {
    match r.u8()? {
        0 => Ok(SandboxState::Created),
        1 => Ok(SandboxState::Running),
        2 => Ok(SandboxState::Paused),
        3 => Ok(SandboxState::Checkpointed),
        4 => Ok(SandboxState::Stopped),
        _ => Err(invalid_tag("zap: invalid SandboxState tag")),
    }
}

fn encode_task_status(v: TaskStatus, w: &mut BinWriter) {
    w.u8(match v {
        TaskStatus::Unknown => 0,
        TaskStatus::Created => 1,
        TaskStatus::Running => 2,
        TaskStatus::Stopped => 3,
        TaskStatus::Paused => 4,
        TaskStatus::Pausing => 5,
    });
}

fn decode_task_status(r: &mut BinReader<'_>) -> io::Result<TaskStatus> {
    match r.u8()? {
        0 => Ok(TaskStatus::Unknown),
        1 => Ok(TaskStatus::Created),
        2 => Ok(TaskStatus::Running),
        3 => Ok(TaskStatus::Stopped),
        4 => Ok(TaskStatus::Paused),
        5 => Ok(TaskStatus::Pausing),
        _ => Err(invalid_tag("zap: invalid TaskStatus tag")),
    }
}

fn encode_stdio(v: &StdioSpec, w: &mut BinWriter) {
    w.str(&v.stdin);
    w.str(&v.stdout);
    w.str(&v.stderr);
    w.bool(v.terminal);
    w.bool(v.cri_log_format);
}

fn decode_stdio(r: &mut BinReader<'_>) -> io::Result<StdioSpec> {
    Ok(StdioSpec {
        stdin: r.str()?,
        stdout: r.str()?,
        stderr: r.str()?,
        terminal: r.bool()?,
        cri_log_format: r.bool()?,
    })
}

fn encode_create_params(v: &CreateParams, w: &mut BinWriter) {
    w.str(&v.id);
    write_path(w, &v.bundle);
    encode_stdio(&v.stdio, w);
    write_opt_path(w, v.restore_snapshot_dir.as_deref());
    write_opt_path(w, v.restore_checkpoint_path.as_deref());
    w.opt_str(v.sealing_key.as_deref());
}

fn decode_create_params(r: &mut BinReader<'_>) -> io::Result<CreateParams> {
    Ok(CreateParams {
        id: r.str()?,
        bundle: read_path(r)?,
        stdio: decode_stdio(r)?,
        restore_snapshot_dir: read_opt_path(r)?,
        restore_checkpoint_path: read_opt_path(r)?,
        sealing_key: r.opt_str()?,
    })
}

fn encode_exec_params(v: &ExecParams, w: &mut BinWriter) {
    w.str(&v.container_id);
    w.str(&v.exec_id);
    w.vec_str(&v.args);
    w.map_str(&v.env);
    w.opt_str(v.cwd.as_deref());
    encode_stdio(&v.stdio, w);
}

fn decode_exec_params(r: &mut BinReader<'_>) -> io::Result<ExecParams> {
    Ok(ExecParams {
        container_id: r.str()?,
        exec_id: r.str()?,
        args: r.vec_str()?,
        env: r.map_str()?,
        cwd: r.opt_str()?,
        stdio: decode_stdio(r)?,
    })
}

fn encode_checkpoint_params(v: &CheckpointParams, w: &mut BinWriter) {
    w.str(&v.id);
    write_path(w, &v.checkpoint_dir);
    w.str(&v.owner);
    w.opt_str(v.sealing_key.as_deref());
    w.bool(v.include_memory);
}

fn decode_checkpoint_params(r: &mut BinReader<'_>) -> io::Result<CheckpointParams> {
    Ok(CheckpointParams {
        id: r.str()?,
        checkpoint_dir: read_path(r)?,
        owner: r.str()?,
        sealing_key: r.opt_str()?,
        include_memory: r.bool()?,
    })
}

fn encode_restore_params(v: &RestoreParams, w: &mut BinWriter) {
    w.str(&v.id);
    write_path(w, &v.checkpoint_dir);
    w.str(&v.owner);
    w.opt_str(v.sealing_key.as_deref());
}

fn decode_restore_params(r: &mut BinReader<'_>) -> io::Result<RestoreParams> {
    Ok(RestoreParams {
        id: r.str()?,
        checkpoint_dir: read_path(r)?,
        owner: r.str()?,
        sealing_key: r.opt_str()?,
    })
}

fn encode_update_params(v: &UpdateResourcesParams, w: &mut BinWriter) {
    w.str(&v.id);
    w.opt_u64(v.cpus.map(|c| c as u64));
    w.opt_u64(v.memory_mb);
}

fn decode_update_params(r: &mut BinReader<'_>) -> io::Result<UpdateResourcesParams> {
    let id = r.str()?;
    let cpus = match r.opt_u64()? {
        None => None,
        Some(n) => Some(usize::try_from(n).map_err(|_| invalid_tag("zap: cpus overflow"))?),
    };
    Ok(UpdateResourcesParams {
        id,
        cpus,
        memory_mb: r.opt_u64()?,
    })
}

fn encode_task_state(v: &TaskState, w: &mut BinWriter) {
    w.str(&v.id);
    write_path(w, &v.bundle);
    w.u32(v.pid);
    encode_task_status(v.status, w);
    w.str(&v.stdin);
    w.str(&v.stdout);
    w.str(&v.stderr);
    w.bool(v.terminal);
    w.u32(v.exit_status);
    w.u64(v.exited_at_unix_ns);
    w.str(&v.exec_id);
    encode_container_role(v.role, w);
    w.str(&v.sandbox_id);
    encode_vmm_backend(v.vmm_backend, w);
    w.str(&v.launch_digest);
    w.u16(v.pty_rows);
    w.u16(v.pty_cols);
    w.bool(v.io_closed);
}

fn decode_task_state(r: &mut BinReader<'_>) -> io::Result<TaskState> {
    Ok(TaskState {
        id: r.str()?,
        bundle: read_path(r)?,
        pid: r.u32()?,
        status: decode_task_status(r)?,
        stdin: r.str()?,
        stdout: r.str()?,
        stderr: r.str()?,
        terminal: r.bool()?,
        exit_status: r.u32()?,
        exited_at_unix_ns: r.u64()?,
        exec_id: r.str()?,
        role: decode_container_role(r)?,
        sandbox_id: r.str()?,
        vmm_backend: decode_vmm_backend(r)?,
        launch_digest: r.str()?,
        pty_rows: r.u16()?,
        pty_cols: r.u16()?,
        io_closed: r.bool()?,
    })
}

fn encode_exit_outcome(v: &ExitOutcome, w: &mut BinWriter) {
    w.u32(v.pid);
    w.u32(v.exit_status);
    w.u64(v.exited_at_unix_ns);
}

fn decode_exit_outcome(r: &mut BinReader<'_>) -> io::Result<ExitOutcome> {
    Ok(ExitOutcome {
        pid: r.u32()?,
        exit_status: r.u32()?,
        exited_at_unix_ns: r.u64()?,
    })
}

fn encode_process_info(v: &ProcessInfo, w: &mut BinWriter) {
    w.u32(v.pid);
    w.str(&v.exec_id);
    encode_task_status(v.status, w);
}

fn decode_process_info(r: &mut BinReader<'_>) -> io::Result<ProcessInfo> {
    Ok(ProcessInfo {
        pid: r.u32()?,
        exec_id: r.str()?,
        status: decode_task_status(r)?,
    })
}

fn encode_checkpoint_receipt(v: &CheckpointReceipt, w: &mut BinWriter) {
    w.str(&v.sandbox_id);
    w.u64(v.generation);
    w.u64(v.round);
    encode_suspend_kind(&v.kind, w);
    w.str(&v.manifest_digest);
    w.str(&v.disk_root);
    write_path(w, &v.sealed_manifest_path);
    write_opt_path(w, v.memory_snapshot_dir.as_deref());
}

fn decode_checkpoint_receipt(r: &mut BinReader<'_>) -> io::Result<CheckpointReceipt> {
    Ok(CheckpointReceipt {
        sandbox_id: r.str()?,
        generation: r.u64()?,
        round: r.u64()?,
        kind: decode_suspend_kind(r)?,
        manifest_digest: r.str()?,
        disk_root: r.str()?,
        sealed_manifest_path: read_path(r)?,
        memory_snapshot_dir: read_opt_path(r)?,
    })
}

fn encode_container_stats(v: &ContainerStats, w: &mut BinWriter) {
    w.str(&v.id);
    w.str(&v.sandbox_id);
    encode_vmm_backend(v.vmm_backend, w);
    encode_sandbox_state(v.sandbox_state, w);
    w.u64(v.cpus as u64);
    w.u64(v.memory_mb);
    w.u64(v.active_processes as u64);
    w.u64(v.checkpoints_taken);
    w.u64(v.generation);
    w.bool(v.exclusive_guest_cid);
    w.opt_u32(v.guest_cid);
    w.str(&v.launch_digest);
}

fn decode_container_stats(r: &mut BinReader<'_>) -> io::Result<ContainerStats> {
    Ok(ContainerStats {
        id: r.str()?,
        sandbox_id: r.str()?,
        vmm_backend: decode_vmm_backend(r)?,
        sandbox_state: decode_sandbox_state(r)?,
        cpus: read_usize(r)?,
        memory_mb: r.u64()?,
        active_processes: read_usize(r)?,
        checkpoints_taken: r.u64()?,
        generation: r.u64()?,
        exclusive_guest_cid: r.bool()?,
        guest_cid: r.opt_u32()?,
        launch_digest: r.str()?,
    })
}

fn encode_hip_features(v: &Hip1146Features, w: &mut BinWriter) {
    w.bool(v.cri_sandbox);
    w.bool(v.multi_container_exec);
    w.bool(v.virtio_fs_pvcs);
    w.bool(v.cni_netns);
    w.bool(v.guest_seccomp);
    w.bool(v.measured_boot);
    w.bool(v.exclusive_guest_cid);
    w.bool(v.aes256_gcm_s3_suspend);
    w.bool(v.memory_snapshot_restore);
    w.bool(v.disk_checkpoint);
    w.bool(v.forbidden_mount_rejection);
    w.bool(v.annotation_stripping);
}

fn decode_hip_features(r: &mut BinReader<'_>) -> io::Result<Hip1146Features> {
    Ok(Hip1146Features {
        cri_sandbox: r.bool()?,
        multi_container_exec: r.bool()?,
        virtio_fs_pvcs: r.bool()?,
        cni_netns: r.bool()?,
        guest_seccomp: r.bool()?,
        measured_boot: r.bool()?,
        exclusive_guest_cid: r.bool()?,
        aes256_gcm_s3_suspend: r.bool()?,
        memory_snapshot_restore: r.bool()?,
        disk_checkpoint: r.bool()?,
        forbidden_mount_rejection: r.bool()?,
        annotation_stripping: r.bool()?,
    })
}

fn encode_capabilities(v: &RuntimeCapabilities, w: &mut BinWriter) {
    w.str(&v.runtime);
    w.str(&v.version);
    w.str(&v.runtime_type);
    w.str(&v.containerd_discovery_symlink);
    w.str(&v.os);
    w.str(&v.arch);
    encode_vmm_backend(v.vmm_backend, w);
    w.bool(v.virtualization_supported);
    w.bool(v.exclusive_guest_cid);
    w.bool(v.guest_auth);
    w.str(&v.guest_image_generation);
    w.str(&v.measurement_algorithm);
    w.str(&v.protocol);
    w.str(&v.transport);
    w.str(&v.guest_transport);
    w.vec_str(&v.profiles);
    encode_hip_features(&v.hip_1146, w);
}

fn decode_capabilities(r: &mut BinReader<'_>) -> io::Result<RuntimeCapabilities> {
    Ok(RuntimeCapabilities {
        runtime: r.str()?,
        version: r.str()?,
        runtime_type: r.str()?,
        containerd_discovery_symlink: r.str()?,
        os: r.str()?,
        arch: r.str()?,
        vmm_backend: decode_vmm_backend(r)?,
        virtualization_supported: r.bool()?,
        exclusive_guest_cid: r.bool()?,
        guest_auth: r.bool()?,
        guest_image_generation: r.str()?,
        measurement_algorithm: r.str()?,
        protocol: r.str()?,
        transport: r.str()?,
        guest_transport: r.str()?,
        profiles: r.vec_str()?,
        hip_1146: decode_hip_features(r)?,
    })
}

impl BinCodec for RpcCode {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u8(match self {
            Self::Ok => 0,
            Self::InvalidArgument => 1,
            Self::NotFound => 2,
            Self::AlreadyExists => 3,
            Self::PermissionDenied => 4,
            Self::FailedPrecondition => 5,
            Self::Unimplemented => 6,
            Self::Internal => 7,
        });
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        match r.u8()? {
            0 => Ok(Self::Ok),
            1 => Ok(Self::InvalidArgument),
            2 => Ok(Self::NotFound),
            3 => Ok(Self::AlreadyExists),
            4 => Ok(Self::PermissionDenied),
            5 => Ok(Self::FailedPrecondition),
            6 => Ok(Self::Unimplemented),
            7 => Ok(Self::Internal),
            _ => Err(invalid_tag("zap: invalid RpcCode tag")),
        }
    }
}

impl BinCodec for TaskRpcRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u8(self.opcode().as_u8());
        match self {
            Self::State { id, exec_id } => {
                w.str(id);
                w.str(exec_id);
            }
            Self::Create(params) => encode_create_params(params, w),
            Self::Start { id, exec_id } => {
                w.str(id);
                w.str(exec_id);
            }
            Self::Delete { id, exec_id } => {
                w.str(id);
                w.str(exec_id);
            }
            Self::Pids { id } => w.str(id),
            Self::Pause { id } => w.str(id),
            Self::Resume { id } => w.str(id),
            Self::Checkpoint(params) => encode_checkpoint_params(params, w),
            Self::Restore(params) => encode_restore_params(params, w),
            Self::Kill {
                id,
                exec_id,
                signal,
                all,
            } => {
                w.str(id);
                w.str(exec_id);
                w.u32(*signal);
                w.bool(*all);
            }
            Self::Exec(params) => encode_exec_params(params, w),
            Self::ResizePty {
                id,
                exec_id,
                width,
                height,
            } => {
                w.str(id);
                w.str(exec_id);
                w.u32(*width);
                w.u32(*height);
            }
            Self::CloseIO { id, exec_id, stdin } => {
                w.str(id);
                w.str(exec_id);
                w.bool(*stdin);
            }
            Self::Update(params) => encode_update_params(params, w),
            Self::Wait { id, exec_id } => {
                w.str(id);
                w.str(exec_id);
            }
            Self::Stats { id } => w.str(id),
            Self::Connect { id } => w.str(id),
            Self::Shutdown { id, now } => {
                w.str(id);
                w.bool(*now);
            }
            Self::Capabilities => {}
            Self::CriVersion { version } => w.str(version),
            Self::CriStatus { verbose } => w.bool(*verbose),
            Self::CriRunPodSandbox {
                config,
                runtime_handler,
            } => {
                encode_cri_pod_sandbox_config(config, w);
                w.str(runtime_handler);
            }
            Self::CriStopPodSandbox { pod_sandbox_id } => w.str(pod_sandbox_id),
            Self::CriRemovePodSandbox { pod_sandbox_id } => w.str(pod_sandbox_id),
            Self::CriPodSandboxStatus {
                pod_sandbox_id,
                verbose,
            } => {
                w.str(pod_sandbox_id);
                w.bool(*verbose);
            }
            Self::CriListPodSandbox { filter } => {
                write_opt(w, filter, encode_cri_pod_sandbox_filter);
            }
            Self::CriCreateContainer {
                pod_sandbox_id,
                config,
                sandbox_config,
            } => {
                w.str(pod_sandbox_id);
                encode_cri_container_config(config, w);
                write_opt(w, sandbox_config, encode_cri_pod_sandbox_config);
            }
            Self::CriStartContainer { container_id } => w.str(container_id),
            Self::CriReopenContainerLog { container_id } => w.str(container_id),
            Self::CriStopContainer {
                container_id,
                timeout,
            } => {
                w.str(container_id);
                w.i64(*timeout);
            }
            Self::CriRemoveContainer { container_id } => w.str(container_id),
            Self::CriListContainers { filter } => {
                write_opt(w, filter, encode_cri_container_filter);
            }
            Self::CriContainerStatus {
                container_id,
                verbose,
            } => {
                w.str(container_id);
                w.bool(*verbose);
            }
            Self::CriExecSync {
                container_id,
                cmd,
                timeout,
            } => {
                w.str(container_id);
                w.vec_str(cmd);
                w.i64(*timeout);
            }
            Self::CriListImages { filter } => {
                write_opt(w, filter, encode_cri_image_filter);
            }
            Self::CriImageStatus { image, verbose } => {
                encode_cri_image_spec(image, w);
                w.bool(*verbose);
            }
            Self::CriPullImage {
                image,
                auth,
                sandbox_config,
            } => {
                encode_cri_image_spec(image, w);
                write_opt(w, auth, encode_cri_auth_config);
                write_opt(w, sandbox_config, encode_cri_pod_sandbox_config);
            }
            Self::CriRemoveImage { image } => encode_cri_image_spec(image, w),
            Self::CriImageFsInfo => {}
        }
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        let opcode = ZapOpcode::try_from(r.u8()?)
            .map_err(|_| invalid_tag("zap: unknown TaskRpcRequest opcode"))?;
        Ok(match opcode {
            ZapOpcode::State => Self::State {
                id: r.str()?,
                exec_id: r.str()?,
            },
            ZapOpcode::Create => Self::Create(decode_create_params(r)?),
            ZapOpcode::Start => Self::Start {
                id: r.str()?,
                exec_id: r.str()?,
            },
            ZapOpcode::Delete => Self::Delete {
                id: r.str()?,
                exec_id: r.str()?,
            },
            ZapOpcode::Pids => Self::Pids { id: r.str()? },
            ZapOpcode::Pause => Self::Pause { id: r.str()? },
            ZapOpcode::Resume => Self::Resume { id: r.str()? },
            ZapOpcode::Checkpoint => Self::Checkpoint(decode_checkpoint_params(r)?),
            ZapOpcode::Restore => Self::Restore(decode_restore_params(r)?),
            ZapOpcode::Kill => Self::Kill {
                id: r.str()?,
                exec_id: r.str()?,
                signal: r.u32()?,
                all: r.bool()?,
            },
            ZapOpcode::Exec => Self::Exec(decode_exec_params(r)?),
            ZapOpcode::ResizePty => Self::ResizePty {
                id: r.str()?,
                exec_id: r.str()?,
                width: r.u32()?,
                height: r.u32()?,
            },
            ZapOpcode::CloseIO => Self::CloseIO {
                id: r.str()?,
                exec_id: r.str()?,
                stdin: r.bool()?,
            },
            ZapOpcode::Update => Self::Update(decode_update_params(r)?),
            ZapOpcode::Wait => Self::Wait {
                id: r.str()?,
                exec_id: r.str()?,
            },
            ZapOpcode::Stats => Self::Stats { id: r.str()? },
            ZapOpcode::Connect => Self::Connect { id: r.str()? },
            ZapOpcode::Shutdown => Self::Shutdown {
                id: r.str()?,
                now: r.bool()?,
            },
            ZapOpcode::Capabilities => Self::Capabilities,
            ZapOpcode::CriVersion => Self::CriVersion { version: r.str()? },
            ZapOpcode::CriStatus => Self::CriStatus { verbose: r.bool()? },
            ZapOpcode::CriRunPodSandbox => Self::CriRunPodSandbox {
                config: decode_cri_pod_sandbox_config(r)?,
                runtime_handler: r.str()?,
            },
            ZapOpcode::CriStopPodSandbox => Self::CriStopPodSandbox {
                pod_sandbox_id: r.str()?,
            },
            ZapOpcode::CriRemovePodSandbox => Self::CriRemovePodSandbox {
                pod_sandbox_id: r.str()?,
            },
            ZapOpcode::CriPodSandboxStatus => Self::CriPodSandboxStatus {
                pod_sandbox_id: r.str()?,
                verbose: r.bool()?,
            },
            ZapOpcode::CriListPodSandbox => Self::CriListPodSandbox {
                filter: read_opt(r, decode_cri_pod_sandbox_filter)?,
            },
            ZapOpcode::CriCreateContainer => Self::CriCreateContainer {
                pod_sandbox_id: r.str()?,
                config: decode_cri_container_config(r)?,
                sandbox_config: read_opt(r, decode_cri_pod_sandbox_config)?,
            },
            ZapOpcode::CriStartContainer => Self::CriStartContainer {
                container_id: r.str()?,
            },
            ZapOpcode::CriStopContainer => Self::CriStopContainer {
                container_id: r.str()?,
                timeout: r.i64()?,
            },
            ZapOpcode::CriRemoveContainer => Self::CriRemoveContainer {
                container_id: r.str()?,
            },
            ZapOpcode::CriListContainers => Self::CriListContainers {
                filter: read_opt(r, decode_cri_container_filter)?,
            },
            ZapOpcode::CriContainerStatus => Self::CriContainerStatus {
                container_id: r.str()?,
                verbose: r.bool()?,
            },
            ZapOpcode::CriExecSync => Self::CriExecSync {
                container_id: r.str()?,
                cmd: r.vec_str()?,
                timeout: r.i64()?,
            },
            ZapOpcode::CriListImages => Self::CriListImages {
                filter: read_opt(r, decode_cri_image_filter)?,
            },
            ZapOpcode::CriImageStatus => Self::CriImageStatus {
                image: decode_cri_image_spec(r)?,
                verbose: r.bool()?,
            },
            ZapOpcode::CriPullImage => Self::CriPullImage {
                image: decode_cri_image_spec(r)?,
                auth: read_opt(r, decode_cri_auth_config)?,
                sandbox_config: read_opt(r, decode_cri_pod_sandbox_config)?,
            },
            ZapOpcode::CriRemoveImage => Self::CriRemoveImage {
                image: decode_cri_image_spec(r)?,
            },
            ZapOpcode::CriImageFsInfo => Self::CriImageFsInfo,
            ZapOpcode::CriReopenContainerLog => Self::CriReopenContainerLog {
                container_id: r.str()?,
            },
        })
    }
}

impl BinCodec for TaskRpcResult {
    fn encode_bin(&self, w: &mut BinWriter) {
        match self {
            Self::Empty => w.u8(0),
            Self::Pid { pid } => {
                w.u8(1);
                w.u32(*pid);
            }
            Self::State(st) => {
                w.u8(2);
                encode_task_state(st, w);
            }
            Self::Exit(out) => {
                w.u8(3);
                encode_exit_outcome(out, w);
            }
            Self::Pids { processes } => {
                w.u8(4);
                w.u32(processes.len() as u32);
                for p in processes {
                    encode_process_info(p, w);
                }
            }
            Self::Checkpoint(ckpt) => {
                w.u8(5);
                encode_checkpoint_receipt(ckpt, w);
            }
            Self::Restored {
                workload_id,
                generation,
                round,
            } => {
                w.u8(6);
                w.str(workload_id);
                w.u64(*generation);
                w.u64(*round);
            }
            Self::Stats(stats) => {
                w.u8(7);
                encode_container_stats(stats, w);
            }
            Self::Connect {
                runtime_pid,
                task_pid,
                version,
            } => {
                w.u8(8);
                w.u32(*runtime_pid);
                w.u32(*task_pid);
                w.u32(*version);
            }
            Self::Capabilities(caps) => {
                w.u8(9);
                encode_capabilities(caps, w);
            }
            Self::CriVersion(v) => {
                w.u8(10);
                w.str(&v.version);
                w.str(&v.runtime_name);
                w.str(&v.runtime_version);
                w.str(&v.runtime_api_version);
            }
            Self::CriStatus(s) => {
                w.u8(11);
                write_vec(w, &s.conditions, encode_cri_runtime_condition);
                write_btree_str(w, &s.info);
            }
            Self::CriRunPodSandbox(r) => {
                w.u8(12);
                w.str(&r.pod_sandbox_id);
            }
            Self::CriPodSandboxStatus(s) => {
                w.u8(13);
                encode_cri_pod_sandbox_status(&s.status, w);
                write_btree_str(w, &s.info);
            }
            Self::CriListPodSandbox(l) => {
                w.u8(14);
                write_vec(w, &l.items, encode_cri_pod_sandbox);
            }
            Self::CriCreateContainer(c) => {
                w.u8(15);
                w.str(&c.container_id);
            }
            Self::CriListContainers(l) => {
                w.u8(16);
                write_vec(w, &l.containers, encode_cri_container);
            }
            Self::CriContainerStatus(s) => {
                w.u8(17);
                encode_cri_container_status(&s.status, w);
                write_btree_str(w, &s.info);
            }
            Self::CriExecSync(r) => {
                w.u8(18);
                write_bytes(w, &r.stdout);
                write_bytes(w, &r.stderr);
                write_i32(w, r.exit_code);
            }
            Self::CriListImages(l) => {
                w.u8(19);
                write_vec(w, &l.images, encode_cri_image);
            }
            Self::CriImageStatus(s) => {
                w.u8(20);
                write_opt(w, &s.image, encode_cri_image);
                write_btree_str(w, &s.info);
            }
            Self::CriPullImage(p) => {
                w.u8(21);
                w.str(&p.image_ref);
            }
            Self::CriImageFsInfo(fs) => {
                w.u8(22);
                write_vec(w, &fs.image_filesystems, encode_cri_fs_usage);
                write_vec(w, &fs.container_filesystems, encode_cri_fs_usage);
            }
        }
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        match r.u8()? {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Pid { pid: r.u32()? }),
            2 => Ok(Self::State(decode_task_state(r)?)),
            3 => Ok(Self::Exit(decode_exit_outcome(r)?)),
            4 => {
                let count = r.u32()? as usize;
                if count > r.remaining() / 9 {
                    return Err(invalid_tag("zap: truncated Pids result"));
                }
                let mut processes = Vec::with_capacity(count);
                for _ in 0..count {
                    processes.push(decode_process_info(r)?);
                }
                Ok(Self::Pids { processes })
            }
            5 => Ok(Self::Checkpoint(decode_checkpoint_receipt(r)?)),
            6 => Ok(Self::Restored {
                workload_id: r.str()?,
                generation: r.u64()?,
                round: r.u64()?,
            }),
            7 => Ok(Self::Stats(decode_container_stats(r)?)),
            8 => Ok(Self::Connect {
                runtime_pid: r.u32()?,
                task_pid: r.u32()?,
                version: r.u32()?,
            }),
            9 => Ok(Self::Capabilities(decode_capabilities(r)?)),
            10 => Ok(Self::CriVersion(CriVersionResult {
                version: r.str()?,
                runtime_name: r.str()?,
                runtime_version: r.str()?,
                runtime_api_version: r.str()?,
            })),
            11 => Ok(Self::CriStatus(CriStatusResult {
                conditions: read_vec(r, 13, decode_cri_runtime_condition)?,
                info: read_btree_str(r)?,
            })),
            12 => Ok(Self::CriRunPodSandbox(CriRunPodSandboxResult {
                pod_sandbox_id: r.str()?,
            })),
            13 => Ok(Self::CriPodSandboxStatus(CriPodSandboxStatusResult {
                status: decode_cri_pod_sandbox_status(r)?,
                info: read_btree_str(r)?,
            })),
            14 => Ok(Self::CriListPodSandbox(CriListPodSandboxResult {
                items: read_vec(r, 33, decode_cri_pod_sandbox)?,
            })),
            15 => Ok(Self::CriCreateContainer(CriCreateContainerResult {
                container_id: r.str()?,
            })),
            16 => Ok(Self::CriListContainers(CriListContainersResult {
                containers: read_vec(r, 41, decode_cri_container)?,
            })),
            17 => Ok(Self::CriContainerStatus(CriContainerStatusResult {
                status: decode_cri_container_status(r)?,
                info: read_btree_str(r)?,
            })),
            18 => Ok(Self::CriExecSync(CriExecSyncResult {
                stdout: read_bytes(r)?,
                stderr: read_bytes(r)?,
                exit_code: read_i32(r)?,
            })),
            19 => Ok(Self::CriListImages(CriListImagesResult {
                images: read_vec(r, 27, decode_cri_image)?,
            })),
            20 => Ok(Self::CriImageStatus(CriImageStatusResult {
                image: read_opt(r, decode_cri_image)?,
                info: read_btree_str(r)?,
            })),
            21 => Ok(Self::CriPullImage(CriPullImageResult {
                image_ref: r.str()?,
            })),
            22 => Ok(Self::CriImageFsInfo(CriImageFsInfoResult {
                image_filesystems: read_vec(r, 28, decode_cri_fs_usage)?,
                container_filesystems: read_vec(r, 28, decode_cri_fs_usage)?,
            })),
            _ => Err(invalid_tag("zap: invalid TaskRpcResult tag")),
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic binary codecs for `crate::cri::*` DTOs
// ---------------------------------------------------------------------------

fn write_opt<T>(w: &mut BinWriter, opt: &Option<T>, f: impl FnOnce(&T, &mut BinWriter)) {
    match opt {
        None => w.u8(0),
        Some(v) => {
            w.u8(1);
            f(v, w);
        }
    }
}

fn read_opt<T>(
    r: &mut BinReader<'_>,
    f: impl FnOnce(&mut BinReader<'_>) -> io::Result<T>,
) -> io::Result<Option<T>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(f(r)?)),
        _ => Err(invalid_tag("zap: invalid option tag")),
    }
}

fn write_vec<T>(w: &mut BinWriter, items: &[T], f: impl Fn(&T, &mut BinWriter)) {
    w.u32(items.len() as u32);
    for item in items {
        f(item, w);
    }
}

fn read_vec<T>(
    r: &mut BinReader<'_>,
    min_item_bytes: usize,
    f: impl Fn(&mut BinReader<'_>) -> io::Result<T>,
) -> io::Result<Vec<T>> {
    let count = r.u32()? as usize;
    if min_item_bytes > 0 && count > r.remaining() / min_item_bytes {
        return Err(invalid_tag("zap: truncated vector"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(f(r)?);
    }
    Ok(out)
}

fn write_btree_str(w: &mut BinWriter, map: &BTreeMap<String, String>) {
    w.u32(map.len() as u32);
    for (k, v) in map {
        w.str(k);
        w.str(v);
    }
}

fn read_btree_str(r: &mut BinReader<'_>) -> io::Result<BTreeMap<String, String>> {
    let count = r.u32()? as usize;
    if count > r.remaining() / 8 {
        return Err(invalid_tag("zap: truncated string map"));
    }
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let k = r.str()?;
        let v = r.str()?;
        out.insert(k, v);
    }
    Ok(out)
}

fn write_bytes(w: &mut BinWriter, b: &[u8]) {
    w.u32(b.len() as u32);
    w.buf.extend_from_slice(b);
}

fn read_bytes(r: &mut BinReader<'_>) -> io::Result<Vec<u8>> {
    r.opt_bytes()?
        .ok_or_else(|| invalid_tag("zap: invalid raw bytes length"))
}

fn write_i32(w: &mut BinWriter, v: i32) {
    w.u32(v as u32);
}

fn read_i32(r: &mut BinReader<'_>) -> io::Result<i32> {
    Ok(r.u32()? as i32)
}

fn encode_cri_pod_sandbox_metadata(v: &CriPodSandboxMetadata, w: &mut BinWriter) {
    w.str(&v.name);
    w.str(&v.uid);
    w.str(&v.namespace);
    w.u32(v.attempt);
}

fn decode_cri_pod_sandbox_metadata(r: &mut BinReader<'_>) -> io::Result<CriPodSandboxMetadata> {
    Ok(CriPodSandboxMetadata {
        name: r.str()?,
        uid: r.str()?,
        namespace: r.str()?,
        attempt: r.u32()?,
    })
}

fn encode_cri_linux_resources(v: &CriLinuxResources, w: &mut BinWriter) {
    w.i64(v.cpu_period);
    w.i64(v.cpu_quota);
    w.i64(v.cpu_shares);
    w.i64(v.memory_limit_in_bytes);
}

fn decode_cri_linux_resources(r: &mut BinReader<'_>) -> io::Result<CriLinuxResources> {
    Ok(CriLinuxResources {
        cpu_period: r.i64()?,
        cpu_quota: r.i64()?,
        cpu_shares: r.i64()?,
        memory_limit_in_bytes: r.i64()?,
    })
}

fn encode_cri_linux_pod_sandbox_config(v: &CriLinuxPodSandboxConfig, w: &mut BinWriter) {
    w.str(&v.cgroup_parent);
    w.str(&v.net_namespace);
    write_opt(w, &v.resources, encode_cri_linux_resources);
    w.u8(u8::from(v.host_network));
}

fn decode_cri_linux_pod_sandbox_config(
    r: &mut BinReader<'_>,
) -> io::Result<CriLinuxPodSandboxConfig> {
    Ok(CriLinuxPodSandboxConfig {
        cgroup_parent: r.str()?,
        net_namespace: r.str()?,
        resources: read_opt(r, decode_cri_linux_resources)?,
        host_network: r.u8()? != 0,
    })
}

fn encode_cri_dns_config(v: &CriDnsConfig, w: &mut BinWriter) {
    w.vec_str(&v.servers);
    w.vec_str(&v.searches);
    w.vec_str(&v.options);
}

fn decode_cri_dns_config(r: &mut BinReader<'_>) -> io::Result<CriDnsConfig> {
    Ok(CriDnsConfig {
        servers: r.vec_str()?,
        searches: r.vec_str()?,
        options: r.vec_str()?,
    })
}

fn encode_cri_pod_sandbox_config(v: &CriPodSandboxConfig, w: &mut BinWriter) {
    encode_cri_pod_sandbox_metadata(&v.metadata, w);
    w.str(&v.hostname);
    w.str(&v.log_directory);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
    write_opt(w, &v.linux, encode_cri_linux_pod_sandbox_config);
    write_opt(w, &v.dns_config, encode_cri_dns_config);
}

fn decode_cri_pod_sandbox_config(r: &mut BinReader<'_>) -> io::Result<CriPodSandboxConfig> {
    Ok(CriPodSandboxConfig {
        metadata: decode_cri_pod_sandbox_metadata(r)?,
        hostname: r.str()?,
        log_directory: r.str()?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
        linux: read_opt(r, decode_cri_linux_pod_sandbox_config)?,
        dns_config: read_opt(r, decode_cri_dns_config)?,
    })
}

fn encode_cri_pod_sandbox_state(v: CriPodSandboxState, w: &mut BinWriter) {
    w.u8(match v {
        CriPodSandboxState::SandboxReady => 0,
        CriPodSandboxState::SandboxNotready => 1,
    });
}

fn decode_cri_pod_sandbox_state(r: &mut BinReader<'_>) -> io::Result<CriPodSandboxState> {
    match r.u8()? {
        0 => Ok(CriPodSandboxState::SandboxReady),
        1 => Ok(CriPodSandboxState::SandboxNotready),
        _ => Err(invalid_tag("zap: invalid CriPodSandboxState tag")),
    }
}

fn encode_cri_pod_sandbox_network_status(v: &CriPodSandboxNetworkStatus, w: &mut BinWriter) {
    w.str(&v.ip);
    w.vec_str(&v.additional_ips);
}

fn decode_cri_pod_sandbox_network_status(
    r: &mut BinReader<'_>,
) -> io::Result<CriPodSandboxNetworkStatus> {
    Ok(CriPodSandboxNetworkStatus {
        ip: r.str()?,
        additional_ips: r.vec_str()?,
    })
}

fn encode_cri_pod_sandbox(v: &CriPodSandbox, w: &mut BinWriter) {
    w.str(&v.id);
    encode_cri_pod_sandbox_metadata(&v.metadata, w);
    encode_cri_pod_sandbox_state(v.state, w);
    w.i64(v.created_at);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
    w.str(&v.runtime_handler);
}

fn decode_cri_pod_sandbox(r: &mut BinReader<'_>) -> io::Result<CriPodSandbox> {
    Ok(CriPodSandbox {
        id: r.str()?,
        metadata: decode_cri_pod_sandbox_metadata(r)?,
        state: decode_cri_pod_sandbox_state(r)?,
        created_at: r.i64()?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
        runtime_handler: r.str()?,
    })
}

fn encode_cri_pod_sandbox_status(v: &CriPodSandboxStatus, w: &mut BinWriter) {
    w.str(&v.id);
    encode_cri_pod_sandbox_metadata(&v.metadata, w);
    encode_cri_pod_sandbox_state(v.state, w);
    w.i64(v.created_at);
    encode_cri_pod_sandbox_network_status(&v.network, w);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
    w.str(&v.runtime_handler);
}

fn decode_cri_pod_sandbox_status(r: &mut BinReader<'_>) -> io::Result<CriPodSandboxStatus> {
    Ok(CriPodSandboxStatus {
        id: r.str()?,
        metadata: decode_cri_pod_sandbox_metadata(r)?,
        state: decode_cri_pod_sandbox_state(r)?,
        created_at: r.i64()?,
        network: decode_cri_pod_sandbox_network_status(r)?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
        runtime_handler: r.str()?,
    })
}

fn encode_cri_pod_sandbox_filter(v: &CriPodSandboxFilter, w: &mut BinWriter) {
    w.str(&v.id);
    write_opt(w, &v.state, |s, w| encode_cri_pod_sandbox_state(*s, w));
    write_btree_str(w, &v.label_selector);
}

fn decode_cri_pod_sandbox_filter(r: &mut BinReader<'_>) -> io::Result<CriPodSandboxFilter> {
    Ok(CriPodSandboxFilter {
        id: r.str()?,
        state: read_opt(r, decode_cri_pod_sandbox_state)?,
        label_selector: read_btree_str(r)?,
    })
}

fn encode_cri_container_metadata(v: &CriContainerMetadata, w: &mut BinWriter) {
    w.str(&v.name);
    w.u32(v.attempt);
}

fn decode_cri_container_metadata(r: &mut BinReader<'_>) -> io::Result<CriContainerMetadata> {
    Ok(CriContainerMetadata {
        name: r.str()?,
        attempt: r.u32()?,
    })
}

fn encode_cri_image_spec(v: &CriImageSpec, w: &mut BinWriter) {
    w.str(&v.image);
    write_btree_str(w, &v.annotations);
}

fn decode_cri_image_spec(r: &mut BinReader<'_>) -> io::Result<CriImageSpec> {
    Ok(CriImageSpec {
        image: r.str()?,
        annotations: read_btree_str(r)?,
    })
}

fn encode_cri_kv(v: &CriKeyValue, w: &mut BinWriter) {
    w.str(&v.key);
    w.str(&v.value);
}

fn decode_cri_kv(r: &mut BinReader<'_>) -> io::Result<CriKeyValue> {
    Ok(CriKeyValue {
        key: r.str()?,
        value: r.str()?,
    })
}

fn encode_cri_mount(v: &CriMount, w: &mut BinWriter) {
    w.str(&v.container_path);
    w.str(&v.host_path);
    w.bool(v.readonly);
}

fn decode_cri_mount(r: &mut BinReader<'_>) -> io::Result<CriMount> {
    Ok(CriMount {
        container_path: r.str()?,
        host_path: r.str()?,
        readonly: r.bool()?,
    })
}

fn encode_cri_linux_container_security_context(
    v: &CriLinuxContainerSecurityContext,
    w: &mut BinWriter,
) {
    write_opt(w, &v.run_as_user, |u, w| w.i64(*u));
    write_opt(w, &v.run_as_group, |g, w| w.i64(*g));
    write_vec(w, &v.supplemental_groups, |g, w| w.i64(*g));
}

fn decode_cri_linux_container_security_context(
    r: &mut BinReader<'_>,
) -> io::Result<CriLinuxContainerSecurityContext> {
    Ok(CriLinuxContainerSecurityContext {
        run_as_user: read_opt(r, |r| r.i64())?,
        run_as_group: read_opt(r, |r| r.i64())?,
        supplemental_groups: read_vec(r, 8, |r| r.i64())?,
    })
}

fn encode_cri_linux_container_config(v: &CriLinuxContainerConfig, w: &mut BinWriter) {
    write_opt(w, &v.resources, encode_cri_linux_resources);
    match v.security_context.as_deref() {
        Some(sc) => {
            w.u8(1);
            encode_cri_linux_container_security_context(sc, w);
        }
        None => w.u8(0),
    }
}

fn decode_cri_linux_container_config(r: &mut BinReader<'_>) -> io::Result<CriLinuxContainerConfig> {
    Ok(CriLinuxContainerConfig {
        resources: read_opt(r, decode_cri_linux_resources)?,
        security_context: read_opt(r, decode_cri_linux_container_security_context)?.map(Box::new),
    })
}

fn encode_cri_container_config(v: &CriContainerConfig, w: &mut BinWriter) {
    encode_cri_container_metadata(&v.metadata, w);
    encode_cri_image_spec(&v.image, w);
    w.vec_str(&v.command);
    w.vec_str(&v.args);
    w.str(&v.working_dir);
    write_vec(w, &v.envs, encode_cri_kv);
    write_vec(w, &v.mounts, encode_cri_mount);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
    w.str(&v.log_path);
    w.bool(v.stdin);
    w.bool(v.stdin_once);
    w.bool(v.tty);
    write_opt(w, &v.linux, encode_cri_linux_container_config);
}

fn decode_cri_container_config(r: &mut BinReader<'_>) -> io::Result<CriContainerConfig> {
    Ok(CriContainerConfig {
        metadata: decode_cri_container_metadata(r)?,
        image: decode_cri_image_spec(r)?,
        command: r.vec_str()?,
        args: r.vec_str()?,
        working_dir: r.str()?,
        envs: read_vec(r, 8, decode_cri_kv)?,
        mounts: read_vec(r, 9, decode_cri_mount)?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
        log_path: r.str()?,
        stdin: r.bool()?,
        stdin_once: r.bool()?,
        tty: r.bool()?,
        linux: read_opt(r, decode_cri_linux_container_config)?,
    })
}

fn encode_cri_container_state(v: CriContainerState, w: &mut BinWriter) {
    w.u8(match v {
        CriContainerState::ContainerCreated => 0,
        CriContainerState::ContainerRunning => 1,
        CriContainerState::ContainerExited => 2,
        CriContainerState::ContainerUnknown => 3,
    });
}

fn decode_cri_container_state(r: &mut BinReader<'_>) -> io::Result<CriContainerState> {
    match r.u8()? {
        0 => Ok(CriContainerState::ContainerCreated),
        1 => Ok(CriContainerState::ContainerRunning),
        2 => Ok(CriContainerState::ContainerExited),
        3 => Ok(CriContainerState::ContainerUnknown),
        _ => Err(invalid_tag("zap: invalid CriContainerState tag")),
    }
}

fn encode_cri_container(v: &CriContainer, w: &mut BinWriter) {
    w.str(&v.id);
    w.str(&v.pod_sandbox_id);
    encode_cri_container_metadata(&v.metadata, w);
    encode_cri_image_spec(&v.image, w);
    w.str(&v.image_ref);
    encode_cri_container_state(v.state, w);
    w.i64(v.created_at);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
}

fn decode_cri_container(r: &mut BinReader<'_>) -> io::Result<CriContainer> {
    Ok(CriContainer {
        id: r.str()?,
        pod_sandbox_id: r.str()?,
        metadata: decode_cri_container_metadata(r)?,
        image: decode_cri_image_spec(r)?,
        image_ref: r.str()?,
        state: decode_cri_container_state(r)?,
        created_at: r.i64()?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
    })
}

fn encode_cri_container_status(v: &CriContainerStatus, w: &mut BinWriter) {
    w.str(&v.id);
    encode_cri_container_metadata(&v.metadata, w);
    encode_cri_container_state(v.state, w);
    w.i64(v.created_at);
    w.i64(v.started_at);
    w.i64(v.finished_at);
    write_i32(w, v.exit_code);
    encode_cri_image_spec(&v.image, w);
    w.str(&v.image_ref);
    w.str(&v.reason);
    w.str(&v.message);
    write_btree_str(w, &v.labels);
    write_btree_str(w, &v.annotations);
    write_vec(w, &v.mounts, encode_cri_mount);
    w.str(&v.log_path);
}

fn decode_cri_container_status(r: &mut BinReader<'_>) -> io::Result<CriContainerStatus> {
    Ok(CriContainerStatus {
        id: r.str()?,
        metadata: decode_cri_container_metadata(r)?,
        state: decode_cri_container_state(r)?,
        created_at: r.i64()?,
        started_at: r.i64()?,
        finished_at: r.i64()?,
        exit_code: read_i32(r)?,
        image: decode_cri_image_spec(r)?,
        image_ref: r.str()?,
        reason: r.str()?,
        message: r.str()?,
        labels: read_btree_str(r)?,
        annotations: read_btree_str(r)?,
        mounts: read_vec(r, 9, decode_cri_mount)?,
        log_path: r.str()?,
    })
}

fn encode_cri_container_filter(v: &CriContainerFilter, w: &mut BinWriter) {
    w.str(&v.id);
    write_opt(w, &v.state, |s, w| encode_cri_container_state(*s, w));
    w.str(&v.pod_sandbox_id);
    write_btree_str(w, &v.label_selector);
}

fn decode_cri_container_filter(r: &mut BinReader<'_>) -> io::Result<CriContainerFilter> {
    Ok(CriContainerFilter {
        id: r.str()?,
        state: read_opt(r, decode_cri_container_state)?,
        pod_sandbox_id: r.str()?,
        label_selector: read_btree_str(r)?,
    })
}

fn encode_cri_auth_config(v: &CriAuthConfig, w: &mut BinWriter) {
    w.str(&v.username);
    w.str(&v.password);
    w.str(&v.auth);
    w.str(&v.server_address);
    w.str(&v.identity_token);
    w.str(&v.registry_token);
}

fn decode_cri_auth_config(r: &mut BinReader<'_>) -> io::Result<CriAuthConfig> {
    Ok(CriAuthConfig {
        username: r.str()?,
        password: r.str()?,
        auth: r.str()?,
        server_address: r.str()?,
        identity_token: r.str()?,
        registry_token: r.str()?,
    })
}

fn encode_cri_image_filter(v: &CriImageFilter, w: &mut BinWriter) {
    write_opt(w, &v.image, encode_cri_image_spec);
}

fn decode_cri_image_filter(r: &mut BinReader<'_>) -> io::Result<CriImageFilter> {
    Ok(CriImageFilter {
        image: read_opt(r, decode_cri_image_spec)?,
    })
}

fn encode_cri_image(v: &CriImage, w: &mut BinWriter) {
    w.str(&v.id);
    w.vec_str(&v.repo_tags);
    w.vec_str(&v.repo_digests);
    w.u64(v.size);
    write_opt(w, &v.uid, |u, w| w.i64(*u));
    w.str(&v.username);
    write_opt(w, &v.spec, encode_cri_image_spec);
    w.bool(v.pinned);
}

fn decode_cri_image(r: &mut BinReader<'_>) -> io::Result<CriImage> {
    Ok(CriImage {
        id: r.str()?,
        repo_tags: r.vec_str()?,
        repo_digests: r.vec_str()?,
        size: r.u64()?,
        uid: read_opt(r, |r| r.i64())?,
        username: r.str()?,
        spec: read_opt(r, decode_cri_image_spec)?,
        pinned: r.bool()?,
    })
}

fn encode_cri_runtime_condition(v: &CriRuntimeCondition, w: &mut BinWriter) {
    w.str(&v.condition_type);
    w.bool(v.status);
    w.str(&v.reason);
    w.str(&v.message);
}

fn decode_cri_runtime_condition(r: &mut BinReader<'_>) -> io::Result<CriRuntimeCondition> {
    Ok(CriRuntimeCondition {
        condition_type: r.str()?,
        status: r.bool()?,
        reason: r.str()?,
        message: r.str()?,
    })
}

fn encode_cri_fs_usage(v: &CriFilesystemUsage, w: &mut BinWriter) {
    w.i64(v.timestamp);
    w.str(&v.fs_id.mountpoint);
    w.u64(v.used_bytes);
    w.u64(v.inodes_used);
}

fn decode_cri_fs_usage(r: &mut BinReader<'_>) -> io::Result<CriFilesystemUsage> {
    Ok(CriFilesystemUsage {
        timestamp: r.i64()?,
        fs_id: CriFilesystemIdentifier {
            mountpoint: r.str()?,
        },
        used_bytes: r.u64()?,
        inodes_used: r.u64()?,
    })
}

impl BinCodec for TaskRpcResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        self.code.encode_bin(w);
        w.opt_str(self.error.as_deref());
        match &self.result {
            None => w.u8(0),
            Some(res) => {
                w.u8(1);
                res.encode_bin(w);
            }
        }
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        let code = RpcCode::decode_bin(r)?;
        let error = r.opt_str()?;
        let result = match r.u8()? {
            0 => None,
            1 => Some(TaskRpcResult::decode_bin(r)?),
            _ => return Err(invalid_tag("zap: invalid TaskRpcResponse result tag")),
        };
        Ok(Self {
            code,
            error,
            result,
        })
    }
}

// ---------------------------------------------------------------------------
// Native ZAP1 binary framing codec (20-byte header + CRC32 + binary body)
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

/// Cap retained scratch buffer capacity so a single large frame never pins multi-MiB RAM.
const RETAINED_BUF_CAP: usize = 64 * 1024;
const SHRINK_BUF_THRESHOLD: usize = 256 * 1024;
const ZAP_READ_BUF_CAP: usize = 4 * 1024;
const WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZapTransport {
    Unix,
    Tcp,
}

impl ZapTransport {
    #[inline]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unix => ZAP_UNIX_TRANSPORT,
            Self::Tcp => ZAP_TCP_TRANSPORT,
        }
    }

    #[inline]
    const fn flag(self) -> u16 {
        match self {
            Self::Unix => 0,
            Self::Tcp => ZAP_FLAG_TCP,
        }
    }
}

/// Zero-syscall shared handle around `Arc<UnixStream>` avoiding `try_clone()` (`dup`/`close`).
struct SharedUnixStream(Arc<UnixStream>);

impl Read for SharedUnixStream {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedUnixStream {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

/// Zero-syscall shared handle around `Arc<TcpStream>` avoiding `try_clone()` (`dup`/`close`).
struct SharedTcpStream(Arc<TcpStream>);

impl Read for SharedTcpStream {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedTcpStream {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

#[inline]
fn maybe_shrink_scratch(buf: &mut Vec<u8>) {
    if buf.capacity() > SHRINK_BUF_THRESHOLD {
        buf.clear();
        buf.shrink_to(RETAINED_BUF_CAP);
    }
}

/// Encode a canonical ZAP1 binary payload carrying explicit `wire_protocol = "zap-v1"`,
/// `transport` (`"zap+unix"`, `"zap+tcp"`, or `"zap+vsock"`), and deterministic binary body bytes.
pub fn encode_zap_payload<T: BinCodec>(transport: &str, msg: &T) -> Result<Vec<u8>> {
    validate_transport_name(transport)?;
    let proto_bytes = ZAP_WIRE_PROTOCOL.as_bytes();
    let transport_bytes = transport.as_bytes();
    let prefix_len = 1 + proto_bytes.len() + 1 + transport_bytes.len() + 4;

    let mut w = BinWriter::with_capacity(prefix_len + 64);
    w.buf.push(proto_bytes.len() as u8);
    w.buf.extend_from_slice(proto_bytes);
    w.buf.push(transport_bytes.len() as u8);
    w.buf.extend_from_slice(transport_bytes);
    let body_len_pos = w.buf.len();
    w.buf.extend_from_slice(&[0u8; 4]);
    let body_start = w.buf.len();
    msg.encode_bin(&mut w);

    let total_len = w.buf.len();
    ensure!(
        total_len <= MAX_ZAP_FRAME_BYTES as usize,
        "ZAP payload {total_len} exceeds max frame size {MAX_ZAP_FRAME_BYTES}"
    );
    let body_len = total_len - body_start;
    w.buf[body_len_pos..body_len_pos + 4].copy_from_slice(&(body_len as u32).to_le_bytes());
    Ok(w.buf)
}

/// Encode a complete ZAP1 frame (20-byte CRC header + binary envelope + body) directly into
/// a caller-owned reusable buffer with zero intermediate copies and zero steady-state allocations.
fn encode_zap_frame_into<T: BinCodec>(
    buf: &mut Vec<u8>,
    flags: u16,
    opcode: ZapOpcode,
    request_id: u32,
    transport: &str,
    msg: &T,
) -> Result<ZapFrameHeader> {
    let proto_bytes = ZAP_WIRE_PROTOCOL.as_bytes();
    let transport_bytes = transport.as_bytes();
    let prefix_len = 1 + proto_bytes.len() + 1 + transport_bytes.len() + 4;

    buf.clear();
    buf.reserve(ZAP_HEADER_LEN + prefix_len + 64);
    buf.resize(ZAP_HEADER_LEN, 0);
    buf.push(proto_bytes.len() as u8);
    buf.extend_from_slice(proto_bytes);
    buf.push(transport_bytes.len() as u8);
    buf.extend_from_slice(transport_bytes);
    let body_len_pos = buf.len();
    buf.extend_from_slice(&[0u8; 4]);
    let body_start = buf.len();

    let mut w = BinWriter {
        buf: std::mem::take(buf),
    };
    msg.encode_bin(&mut w);
    *buf = w.buf;

    let body_len = buf.len() - body_start;
    let payload_len = buf.len() - ZAP_HEADER_LEN;
    ensure!(
        payload_len <= MAX_ZAP_FRAME_BYTES as usize,
        "ZAP payload {payload_len} exceeds max frame size {MAX_ZAP_FRAME_BYTES}"
    );
    buf[body_len_pos..body_len_pos + 4].copy_from_slice(&(body_len as u32).to_le_bytes());

    let mut header = ZapFrameHeader::new(flags, opcode, request_id, payload_len as u32)?;
    buf[0..4].copy_from_slice(&header.magic);
    buf[4] = header.version;
    buf[5] = header.opcode.as_u8();
    buf[6..8].copy_from_slice(&header.flags.to_le_bytes());
    buf[8..12].copy_from_slice(&header.payload_len.to_le_bytes());
    buf[12..16].copy_from_slice(&header.request_id.to_le_bytes());
    let crc = compute_frame_crc(&buf[..ZAP_HEADER_LEN], &buf[ZAP_HEADER_LEN..]);
    header.crc32 = crc;
    buf[16..20].copy_from_slice(&crc.to_le_bytes());
    Ok(header)
}

/// Decode and strictly validate a canonical ZAP1 binary payload envelope.
pub fn decode_zap_payload<T: BinCodec>(expected_transport: &str, payload: &[u8]) -> Result<T> {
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
    let proto_slice = &payload[cursor..cursor + proto_len];
    if proto_slice != ZAP_WIRE_PROTOCOL.as_bytes() {
        let wire_protocol = std::str::from_utf8(proto_slice)
            .context("invalid UTF-8 in ZAP wire_protocol")?;
        bail!("unsupported ZAP wire_protocol '{wire_protocol}': expected '{ZAP_WIRE_PROTOCOL}'");
    }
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
    let transport_slice = &payload[cursor..cursor + transport_len];
    if transport_slice != expected_transport.as_bytes() {
        let transport = std::str::from_utf8(transport_slice)
            .context("invalid UTF-8 in ZAP transport")?;
        bail!("ZAP transport mismatch: got '{transport}', expected '{expected_transport}'");
    }
    cursor += transport_len;

    ensure!(
        cursor + 4 <= payload.len(),
        "truncated ZAP payload: missing body length"
    );
    let body_len = u32::from_le_bytes([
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

    T::from_bin_bytes(&payload[cursor..cursor + body_len]).context("decoding canonical ZAP body")
}

fn write_zap_request_frame_with_buf(
    writer: &mut impl Write,
    transport: &str,
    request_id: u32,
    req: &TaskRpcRequest,
    tx_buf: &mut Vec<u8>,
) -> Result<ZapFrameHeader> {
    let transport_flag = validate_transport_name(transport)?;
    let header = encode_zap_frame_into(
        tx_buf,
        ZAP_FLAG_REQUEST | transport_flag,
        req.opcode(),
        request_id,
        transport,
        req,
    )?;
    writer.write_all(tx_buf)?;
    writer.flush()?;
    maybe_shrink_scratch(tx_buf);
    Ok(header)
}

/// Write a complete ZAP1 request frame (20-byte CRC header + binary payload) to `writer`
/// in a single contiguous write.
pub fn write_zap_request_frame(
    writer: &mut impl Write,
    transport: &str,
    request_id: u32,
    req: &TaskRpcRequest,
) -> Result<ZapFrameHeader> {
    let mut tx_buf = Vec::new();
    write_zap_request_frame_with_buf(writer, transport, request_id, req, &mut tx_buf)
}

fn read_zap_request_frame_with_buf(
    reader: &mut impl Read,
    expected_transport: &str,
    rx_buf: &mut Vec<u8>,
) -> Result<Option<(ZapFrameHeader, TaskRpcRequest)>> {
    let Some(header) = read_raw_zap_frame_into(reader, rx_buf)? else {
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
    let req: TaskRpcRequest = decode_zap_payload(expected_transport, rx_buf)?;
    ensure!(
        req.opcode() == header.opcode,
        "ZAP opcode mismatch: header={:?}, payload={:?}",
        header.opcode,
        req.opcode()
    );
    maybe_shrink_scratch(rx_buf);
    Ok(Some((header, req)))
}

/// Read a CRC-verified ZAP1 request frame from `reader`, returning `Ok(None)` on clean EOF.
pub fn read_zap_request_frame(
    reader: &mut impl Read,
    expected_transport: &str,
) -> Result<Option<(ZapFrameHeader, TaskRpcRequest)>> {
    let mut rx_buf = Vec::new();
    read_zap_request_frame_with_buf(reader, expected_transport, &mut rx_buf)
}

fn write_zap_response_frame_with_buf(
    writer: &mut impl Write,
    transport: &str,
    opcode: ZapOpcode,
    request_id: u32,
    resp: &TaskRpcResponse,
    tx_buf: &mut Vec<u8>,
) -> Result<ZapFrameHeader> {
    let transport_flag = validate_transport_name(transport)?;
    let err_flag = if resp.code == RpcCode::Ok {
        0
    } else {
        ZAP_FLAG_ERROR
    };
    let header = encode_zap_frame_into(
        tx_buf,
        ZAP_FLAG_RESPONSE | transport_flag | err_flag,
        opcode,
        request_id,
        transport,
        resp,
    )?;
    writer.write_all(tx_buf)?;
    writer.flush()?;
    maybe_shrink_scratch(tx_buf);
    Ok(header)
}

/// Write a complete ZAP1 response frame (20-byte CRC header + binary payload) to `writer`
/// in a single contiguous write.
pub fn write_zap_response_frame(
    writer: &mut impl Write,
    transport: &str,
    opcode: ZapOpcode,
    request_id: u32,
    resp: &TaskRpcResponse,
) -> Result<ZapFrameHeader> {
    let mut tx_buf = Vec::new();
    write_zap_response_frame_with_buf(writer, transport, opcode, request_id, resp, &mut tx_buf)
}

fn read_zap_response_frame_with_buf(
    reader: &mut impl Read,
    expected_transport: &str,
    rx_buf: &mut Vec<u8>,
) -> Result<Option<(ZapFrameHeader, TaskRpcResponse)>> {
    let Some(header) = read_raw_zap_frame_into(reader, rx_buf)? else {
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
    let resp: TaskRpcResponse = decode_zap_payload(expected_transport, rx_buf)?;
    let has_err_flag = header.flags & ZAP_FLAG_ERROR != 0;
    let is_err_code = resp.code != RpcCode::Ok;
    ensure!(
        has_err_flag == is_err_code,
        "ZAP response ERROR flag ({has_err_flag}) disagrees with response code {:?}",
        resp.code
    );
    maybe_shrink_scratch(rx_buf);
    Ok(Some((header, resp)))
}

/// Read a CRC-verified ZAP1 response frame from `reader`, returning `Ok(None)` on clean EOF.
pub fn read_zap_response_frame(
    reader: &mut impl Read,
    expected_transport: &str,
) -> Result<Option<(ZapFrameHeader, TaskRpcResponse)>> {
    let mut rx_buf = Vec::new();
    read_zap_response_frame_with_buf(reader, expected_transport, &mut rx_buf)
}

fn write_zap_request_frame_fast(
    writer: &mut impl Write,
    transport: ZapTransport,
    request_id: u32,
    req: &TaskRpcRequest,
    tx_buf: &mut Vec<u8>,
) -> Result<ZapFrameHeader> {
    let header = encode_zap_frame_into(
        tx_buf,
        ZAP_FLAG_REQUEST | transport.flag(),
        req.opcode(),
        request_id,
        transport.as_str(),
        req,
    )?;
    writer.write_all(tx_buf)?;
    writer.flush()?;
    maybe_shrink_scratch(tx_buf);
    Ok(header)
}

fn encode_zap_response_into(
    transport: ZapTransport,
    opcode: ZapOpcode,
    request_id: u32,
    resp: &TaskRpcResponse,
    tx_buf: &mut Vec<u8>,
) -> Result<ZapFrameHeader> {
    let err_flag = if resp.code == RpcCode::Ok {
        0
    } else {
        ZAP_FLAG_ERROR
    };
    encode_zap_frame_into(
        tx_buf,
        ZAP_FLAG_RESPONSE | transport.flag() | err_flag,
        opcode,
        request_id,
        transport.as_str(),
        resp,
    )
}

fn write_zap_response_frame_fast(
    writer: &mut impl Write,
    transport: ZapTransport,
    opcode: ZapOpcode,
    request_id: u32,
    resp: &TaskRpcResponse,
    tx_buf: &mut Vec<u8>,
) -> Result<ZapFrameHeader> {
    let header = encode_zap_response_into(transport, opcode, request_id, resp, tx_buf)?;
    writer.write_all(tx_buf)?;
    writer.flush()?;
    maybe_shrink_scratch(tx_buf);
    Ok(header)
}

/// Zero-copy `BufRead` fast path: when a full ZAP1 frame is already buffered in
/// `BufReader` or `rustls::StreamOwned`, verify CRC32 and decode directly from the
/// internal buffer without copying into `rx_buf`. Falls back to `rx_buf` for frames
/// larger than or split across the underlying buffer.
fn read_zap_frame_bufread<R: BufRead, T: BinCodec>(
    reader: &mut R,
    expected_transport: &str,
    rx_buf: &mut Vec<u8>,
    validate_hdr: impl FnOnce(&ZapFrameHeader) -> Result<()>,
) -> Result<Option<(ZapFrameHeader, T)>> {
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if avail.is_empty() {
            return Ok(None);
        }
        if avail.len() >= ZAP_HEADER_LEN {
            let header_arr: &[u8; ZAP_HEADER_LEN] = avail[..ZAP_HEADER_LEN]
                .try_into()
                .expect("header slice length checked");
            let header = ZapFrameHeader::from_bytes(header_arr)?;
            let total = ZAP_HEADER_LEN + header.payload_len as usize;
            if avail.len() >= total {
                let payload = &avail[ZAP_HEADER_LEN..total];
                let got_crc = compute_frame_crc(header_arr, payload);
                if got_crc != header.crc32 {
                    reader.consume(total);
                    bail!(
                        "ZAP1 frame CRC32 mismatch: want {:08x}, got {:08x}",
                        header.crc32,
                        got_crc
                    );
                }
                let decoded = (|| -> Result<T> {
                    validate_hdr(&header)?;
                    decode_zap_payload(expected_transport, payload)
                })();
                reader.consume(total);
                return Ok(Some((header, decoded?)));
            }
        }
        let Some(header) = read_raw_zap_frame_into(reader, rx_buf)? else {
            return Ok(None);
        };
        validate_hdr(&header)?;
        let decoded = decode_zap_payload(expected_transport, rx_buf)?;
        maybe_shrink_scratch(rx_buf);
        return Ok(Some((header, decoded)));
    }
}

fn read_zap_request_frame_bufread(
    reader: &mut impl BufRead,
    transport: ZapTransport,
    rx_buf: &mut Vec<u8>,
) -> Result<Option<(ZapFrameHeader, TaskRpcRequest)>> {
    let expected = transport.as_str();
    let Some((header, req)) = read_zap_frame_bufread::<_, TaskRpcRequest>(
        reader,
        expected,
        rx_buf,
        |header| {
            ensure!(
                header.flags & ZAP_FLAG_REQUEST != 0,
                "expected ZAP REQUEST frame, got flags 0x{:04x}",
                header.flags
            );
            ensure!(
                header.expected_transport() == expected,
                "ZAP header transport '{}' does not match expected '{expected}'",
                header.expected_transport()
            );
            Ok(())
        },
    )?
    else {
        return Ok(None);
    };
    ensure!(
        req.opcode() == header.opcode,
        "ZAP opcode mismatch: header={:?}, payload={:?}",
        header.opcode,
        req.opcode()
    );
    Ok(Some((header, req)))
}

fn read_zap_response_frame_bufread(
    reader: &mut impl BufRead,
    transport: ZapTransport,
    rx_buf: &mut Vec<u8>,
) -> Result<Option<(ZapFrameHeader, TaskRpcResponse)>> {
    let expected = transport.as_str();
    let Some((header, resp)) = read_zap_frame_bufread::<_, TaskRpcResponse>(
        reader,
        expected,
        rx_buf,
        |header| {
            ensure!(
                header.flags & ZAP_FLAG_RESPONSE != 0,
                "expected ZAP RESPONSE frame, got flags 0x{:04x}",
                header.flags
            );
            ensure!(
                header.expected_transport() == expected,
                "ZAP header transport '{}' does not match expected '{expected}'",
                header.expected_transport()
            );
            Ok(())
        },
    )?
    else {
        return Ok(None);
    };
    let has_err_flag = header.flags & ZAP_FLAG_ERROR != 0;
    let is_err_code = resp.code != RpcCode::Ok;
    ensure!(
        has_err_flag == is_err_code,
        "ZAP response ERROR flag ({has_err_flag}) disagrees with response code {:?}",
        resp.code
    );
    Ok(Some((header, resp)))
}

fn read_raw_zap_frame_into(
    reader: &mut impl Read,
    payload: &mut Vec<u8>,
) -> Result<Option<ZapFrameHeader>> {
    let mut header_buf = [0u8; ZAP_HEADER_LEN];
    let mut read_so_far = 0usize;
    while read_so_far < ZAP_HEADER_LEN {
        match reader.read(&mut header_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                bail!("unexpected EOF reading 20-byte ZAP1 frame header");
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if read_so_far == 0 && e.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
    }
    let header = ZapFrameHeader::from_bytes(&header_buf)?;
    payload.resize(header.payload_len as usize, 0);
    reader
        .read_exact(payload)
        .context("reading ZAP1 frame payload")?;
    let got_crc = compute_frame_crc(&header_buf, payload);
    ensure!(
        got_crc == header.crc32,
        "ZAP1 frame CRC32 mismatch: want {:08x}, got {:08x}",
        header.crc32,
        got_crc
    );
    Ok(Some(header))
}

// ---------------------------------------------------------------------------
// Pure-PQ ML-KEM-1024 TLS 1.3 helpers for `zap+tcp://`
// ---------------------------------------------------------------------------

/// Crypto provider restricted exclusively to pure post-quantum `MLKEM1024`.
pub fn pq_tls_provider() -> Arc<CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<CryptoProvider>> = std::sync::OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
        Arc::new(provider)
    }))
}

fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("opening TLS certificate bundle {}", path.display()))?
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("parsing TLS certificates in {}", path.display()))?;
    ensure!(
        !certs.is_empty(),
        "no TLS certificates found in {}",
        path.display()
    );
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("loading TLS private key {}", path.display()))
}

fn load_root_store(ca_path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let certs = load_cert_chain(ca_path)?;
    for cert in certs {
        roots
            .add(cert)
            .with_context(|| format!("adding CA certificate from {}", ca_path.display()))?;
    }
    Ok(roots)
}

/// Build a strict TLS 1.3 + `MLKEM1024`-only [`ServerConfig`] from PEM paths.
///
/// When `client_ca_path` is provided, mutual TLS (client certificate verification)
/// is enforced against that CA bundle.
pub fn load_pq_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<Arc<ServerConfig>> {
    let provider = pq_tls_provider();
    let certs = load_cert_chain(cert_path)?;
    let key = load_private_key(key_path)?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let config = if let Some(ca_path) = client_ca_path {
        let roots = load_root_store(ca_path)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("building mTLS client verifier")?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };
    Ok(Arc::new(config))
}

/// Build a strict TLS 1.3 + `MLKEM1024`-only [`ClientConfig`] from a CA bundle.
///
/// Never allows insecure skip-verify. Pass `client_cert_key` for mutual TLS.
pub fn load_pq_tls_client_config(
    ca_cert_path: &Path,
    client_cert_key: Option<(&Path, &Path)>,
) -> Result<Arc<ClientConfig>> {
    let provider = pq_tls_provider();
    let roots = load_root_store(ca_cert_path)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let config = if let Some((cert_path, key_path)) = client_cert_key {
        let certs = load_cert_chain(cert_path)?;
        let key = load_private_key(key_path)?;
        builder.with_client_auth_cert(certs, key)?
    } else {
        builder.with_no_client_auth()
    };
    Ok(Arc::new(config))
}

fn verify_pq_tls_session(
    version: Option<ProtocolVersion>,
    kx: Option<&dyn SupportedKxGroup>,
) -> Result<()> {
    ensure!(
        version == Some(ProtocolVersion::TLSv1_3),
        "zap+tcp requires TLS 1.3, negotiated {version:?}"
    );
    let group = kx.map(|g| g.name());
    ensure!(
        group == Some(NamedGroup::MLKEM1024),
        "zap+tcp requires pure-PQ MLKEM1024 key exchange, negotiated {group:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Native ZAP Unix socket server & client (`zap+unix://`)
// ---------------------------------------------------------------------------

/// The runtime that bound the socket owns its cleanup. Keep the pathname's
/// inode, not the listener fd's socket inode (those differ on Linux).
#[derive(Debug)]
pub struct ZapUnixListener {
    socket: OwnedPath,
    listener: UnixListener,
    claim: OwnedPath,
    claim_file: std::fs::File,
    tasks: PathBuf,
    inherited: bool,
    ready: Option<fn() -> io::Result<()>>,
}

impl ZapUnixListener {
    /// Notify the launcher only after the listener can accept and wake on shutdown.
    pub fn on_ready(mut self, ready: fn() -> io::Result<()>) -> Self {
        self.ready = Some(ready);
        self
    }

    /// Where this owner's Linux workloads are recorded.
    pub fn tasks(&self) -> &Path {
        &self.tasks
    }

    /// Whether a dead runtime held this socket; its workloads are gone by now.
    pub fn inherited(&self) -> bool {
        self.inherited
    }
}

#[derive(Debug)]
struct OwnedPath {
    path: PathBuf,
    metadata: std::fs::Metadata,
    preserve: bool,
}

impl OwnedPath {
    fn still_bound(&self) -> bool {
        use std::os::unix::fs::MetadataExt;

        self.path.symlink_metadata().is_ok_and(|current| {
            current.file_type() == self.metadata.file_type()
                && current.dev() == self.metadata.dev()
                && current.ino() == self.metadata.ino()
        })
    }
}

impl Drop for OwnedPath {
    fn drop(&mut self) {
        if !self.preserve && !std::thread::panicking() && self.still_bound() {
            if let Err(err) = std::fs::remove_file(&self.path) {
                tracing::warn!(path = %self.path.display(), %err, "could not remove runtime socket");
            }
        }
    }
}

/// How long a new owner waits for a dead runtime's workloads to exit.
const REAP_PATIENCE: Duration = Duration::from_secs(30);

/// Open and lock the ownership file, reporting whether an earlier owner left it.
/// The kernel frees the lock when its holder dies; the descriptor is
/// close-on-exec, so no workload or plugin keeps it.
///
/// A new file is written and locked under a private name, then linked into
/// place without replacing, so it is never seen incomplete. An empty one belongs
/// to a runtime that recorded no workloads and is refused untouched.
fn lock_claim(path: &Path) -> Result<(std::fs::File, bool)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut options = std::fs::File::options();
    options
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let unresolved = || format!("runtime ownership unresolved at {}", path.display());
    let mut found = options.open(path);
    if matches!(&found, Err(err) if err.kind() == io::ErrorKind::NotFound) {
        let mut draft = path.as_os_str().to_owned();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        draft.push(format!(".{}.{nanos}", std::process::id()));
        let draft = PathBuf::from(draft);
        let mut file = options
            .clone()
            .create_new(true)
            .open(&draft)
            .with_context(unresolved)?;
        let linked = file
            .write_all(b"tasks\n")
            .and_then(|()| file.try_lock().map_err(io::Error::other))
            .and_then(|()| std::fs::hard_link(&draft, path));
        let _ = std::fs::remove_file(&draft);
        match linked {
            Ok(()) => return Ok((file, false)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                found = options.open(path);
            }
            Err(err) => return Err(err).with_context(unresolved),
        }
    }
    let file = found.with_context(unresolved)?;
    ensure!(file.metadata()?.len() > 0, unresolved());
    ensure!(
        file.try_lock().is_ok(),
        "runtime ownership held by a live runtime at {}",
        path.display()
    );
    // A closing owner may have removed the file between open and lock.
    let (held, named) = (file.metadata()?, path.symlink_metadata()?);
    ensure!(
        held.is_file() && (held.dev(), held.ino()) == (named.dev(), named.ino()),
        "runtime ownership changed at {}",
        path.display()
    );
    Ok((file, true))
}

/// Claim the pathname. A live owner holds its lock and is never displaced, and
/// neither is a socket nobody claimed. After a dead owner, its recorded workloads
/// are killed and confirmed gone before the socket is bound again.
pub fn bind_unix_socket(path: &Path) -> Result<ZapUnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating socket parent dir {}", parent.display()))?;
        if parent == Path::new("/run/hanzo") {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(parent)?
                .set_permissions(std::fs::Permissions::from_mode(0o750))?;
        }
    }
    // The siblings are independent of the Unix address length limit. They also
    // survive a crash or a removed socket, and aliases of the directory meet
    // the same file. Never infer ownership from a PID or probe.
    let sibling = |suffix: &str| -> Result<PathBuf> {
        let mut name = path.file_name().context("missing socket name")?.to_owned();
        name.push(suffix);
        Ok(path.with_file_name(name))
    };
    let claim_path = sibling(".owner")?;
    let records = sibling(".tasks")?;
    let (claim_file, inherited) = lock_claim(&claim_path)?;
    std::fs::create_dir_all(&records)
        .with_context(|| format!("creating task records {}", records.display()))?;
    if inherited {
        // The claim stays on failure, for the next start to try again.
        crate::tasks::reap(&records, REAP_PATIENCE)
            .context("refusing to replace a runtime whose workloads may still run")?;
        if path
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_socket())
        {
            std::fs::remove_file(path)?;
        }
    } else if let Ok(entries) = std::fs::read_dir(&records) {
        // A clean close leaves only empty directories.
        for entry in entries.flatten() {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
    let claim = OwnedPath {
        path: claim_path,
        metadata: claim_file.metadata()?,
        preserve: false,
    };
    let tasks = records.join(format!(
        "{}_{}_{}",
        crate::tasks::boot()?,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::create_dir_all(&tasks)
        .with_context(|| format!("creating task records {}", tasks.display()))?;
    let listener = UnixListener::bind(path)
        .with_context(|| format!("claiming ZAP runtime socket {}", path.display()))?;
    let metadata = path.symlink_metadata()?;
    ensure!(metadata.file_type().is_socket(), "runtime socket replaced");
    let socket = OwnedPath {
        path: path.to_owned(),
        metadata,
        preserve: false,
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod 0660 {}", path.display()))?;
    ensure!(
        socket.still_bound() && claim.still_bound(),
        "runtime ownership changed"
    );
    Ok(ZapUnixListener {
        socket,
        listener,
        claim,
        claim_file,
        tasks,
        inherited,
        ready: None,
    })
}

#[cfg(unix)]
fn uid_in_supplementary_group(uid: u32, target_gid: u32) -> bool {
    let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
        return false;
    };
    let mut username: Option<&str> = None;
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(_pw), Some(uid_s), Some(gid_s)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if uid_s.parse::<u32>().ok() == Some(uid) {
            if gid_s.parse::<u32>().ok() == Some(target_gid) {
                return true;
            }
            username = Some(name);
            break;
        }
    }
    let Some(user) = username else {
        return false;
    };
    let Ok(group_file) = std::fs::read_to_string("/etc/group") else {
        return false;
    };
    for line in group_file.lines() {
        let mut fields = line.split(':');
        let (Some(_gname), Some(_pw), Some(gid_s), Some(members)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if gid_s.parse::<u32>().ok() == Some(target_gid) {
            return members.split(',').any(|m| m.trim() == user);
        }
    }
    false
}

#[cfg(unix)]
fn peer_cred_authorized(peer_uid: u32, peer_gid: u32, self_uid: u32, self_gid: u32) -> bool {
    peer_uid == 0
        || peer_uid == self_uid
        || peer_gid == self_gid
        || uid_in_supplementary_group(peer_uid, self_gid)
}

#[cfg(target_os = "linux")]
fn verify_unix_peer_cred(stream: &UnixStream) -> io::Result<()> {
    let cred = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let self_uid = rustix::process::geteuid().as_raw();
    let self_gid = rustix::process::getegid().as_raw();
    let peer_uid = cred.uid.as_raw();
    let peer_gid = cred.gid.as_raw();
    if peer_cred_authorized(peer_uid, peer_gid, self_uid, self_gid) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "vm.sock peer uid={peer_uid} gid={peer_gid} pid={} refused (requires root, uid={self_uid}, or gid={self_gid})",
                cred.pid.as_raw_nonzero()
            ),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn verify_unix_peer_cred(_stream: &UnixStream) -> io::Result<()> {
    Ok(())
}

/// Tracks active connection shutdown handles with O(active) memory so blocking
/// listeners and idle streams wake immediately on `Shutdown` with zero idle polling.
struct ListenerTracker<S> {
    next_id: AtomicU64,
    conns: Mutex<HashMap<u64, S>>,
}

impl<S> ListenerTracker<S> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            conns: Mutex::new(HashMap::new()),
        })
    }

    fn register(&self, stream: S) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.conns.held().insert(id, stream);
        id
    }

    fn unregister(&self, id: u64) -> Option<S> {
        self.conns.held().remove(&id)
    }

    fn drain_all(&self) -> Vec<S> {
        self.conns.held().drain().map(|(_, s)| s).collect()
    }
}

struct ConnGuard<S> {
    tracker: Arc<ListenerTracker<S>>,
    conn_id: Option<u64>,
}

impl<S> Drop for ConnGuard<S> {
    fn drop(&mut self) {
        if let Some(id) = self.conn_id.take() {
            self.tracker.unregister(id);
        }
    }
}

struct PoolState<T> {
    queue: VecDeque<T>,
    idle_workers: usize,
    total_workers: usize,
    closed: bool,
}

/// Elastic worker thread pool for ZAP connection handlers.
/// Reuses warm worker threads and per-worker scratch buffers across short-lived
/// connections while spawning additional workers on demand for concurrent persistent
/// streams, reclaiming idle workers after [`WORKER_IDLE_TIMEOUT`].
type PoolHandler<T> = Arc<dyn Fn(T, &mut Vec<u8>, &mut Vec<u8>) + Send + Sync>;

/// Takes an unwinding worker off the count; a returning one does so itself.
struct Unwound<'a, T>(&'a (Mutex<PoolState<T>>, Condvar));

impl<T> Drop for Unwound<'_, T> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let (lock, cvar) = self.0;
        let mut st = lock.held();
        st.total_workers = st.total_workers.saturating_sub(1);
        cvar.notify_all();
    }
}

struct WorkerPool<T: Send + 'static> {
    name: &'static str,
    max_workers: usize,
    state: Arc<(Mutex<PoolState<T>>, Condvar)>,
    handler: PoolHandler<T>,
}

impl<T: Send + 'static> WorkerPool<T> {
    fn new(
        name: &'static str,
        handler: impl Fn(T, &mut Vec<u8>, &mut Vec<u8>) + Send + Sync + 'static,
    ) -> Self {
        Self::new_bounded(name, usize::MAX, handler)
    }

    fn new_bounded(
        name: &'static str,
        max_workers: usize,
        handler: impl Fn(T, &mut Vec<u8>, &mut Vec<u8>) + Send + Sync + 'static,
    ) -> Self {
        Self {
            name,
            max_workers: max_workers.max(1),
            state: Arc::new((
                Mutex::new(PoolState {
                    queue: VecDeque::new(),
                    idle_workers: 0,
                    total_workers: 0,
                    closed: false,
                }),
                Condvar::new(),
            )),
            handler: Arc::new(handler),
        }
    }

    fn submit(&self, item: T) {
        let (lock, cvar) = &*self.state;
        let mut st = lock.held();
        if st.closed {
            return;
        }
        st.queue.push_back(item);
        if st.idle_workers >= st.queue.len() || st.total_workers >= self.max_workers {
            drop(st);
            cvar.notify_one();
            return;
        }
        st.total_workers += 1;
        drop(st);

        let state = Arc::clone(&self.state);
        let handler = Arc::clone(&self.handler);
        let spawn_res = std::thread::Builder::new()
            .name(self.name.into())
            .spawn(move || {
                let mut rx_buf = Vec::with_capacity(512);
                let mut tx_buf = Vec::with_capacity(512);
                let _unwound = Unwound(&state);
                let (lock, cvar) = &*state;
                loop {
                    let item = {
                        let mut st = lock.held();
                        loop {
                            if let Some(job) = st.queue.pop_front() {
                                break Some(job);
                            }
                            if st.closed {
                                st.total_workers = st.total_workers.saturating_sub(1);
                                if st.total_workers == 0 {
                                    cvar.notify_all();
                                }
                                break None;
                            }
                            st.idle_workers += 1;
                            let (guard, timeout) = cvar
                                .wait_timeout(st, WORKER_IDLE_TIMEOUT)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            st = guard;
                            st.idle_workers = st.idle_workers.saturating_sub(1);
                            if timeout.timed_out() && st.queue.is_empty() {
                                st.total_workers = st.total_workers.saturating_sub(1);
                                if st.total_workers == 0 {
                                    cvar.notify_all();
                                }
                                break None;
                            }
                        }
                    };
                    let Some(job) = item else {
                        break;
                    };
                    (handler)(job, &mut rx_buf, &mut tx_buf);
                }
            });
        if spawn_res.is_err() {
            let mut st = lock.held();
            st.total_workers = st.total_workers.saturating_sub(1);
            if st.total_workers == 0 {
                cvar.notify_all();
            }
        }
    }

    fn close_and_join(&self) {
        let (lock, cvar) = &*self.state;
        let mut st = lock.held();
        st.closed = true;
        st.queue.clear();
        cvar.notify_all();
        while st.total_workers > 0 {
            st = cvar
                .wait(st)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Serve native ZAP1 (`zap-v1`) Task & CRI RPC requests on a buffered stream
/// using zero-copy `BufRead` decoding and reusable per-worker scratch buffers.
fn serve_zap_buffered<S, IO>(
    io: &mut IO,
    transport: ZapTransport,
    service: &TaskService,
    tracker: &ListenerTracker<S>,
    conn_id: Option<u64>,
    rx_buf: &mut Vec<u8>,
    tx_buf: &mut Vec<u8>,
) -> bool
where
    IO: BufRead + Write,
{
    loop {
        if service.runtime().is_shutdown() {
            return true;
        }
        let (header, req) = match read_zap_request_frame_bufread(io, transport, rx_buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => return false,
            Err(e) => {
                if service.runtime().is_shutdown() {
                    return true;
                }
                if let Some(io_err) = e.downcast_ref::<io::Error>() {
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                }
                tracing::warn!(
                    "rejected invalid/non-ZAP frame on {} stream: {e:#}",
                    transport.as_str()
                );
                return false;
            }
        };

        // Temporarily detach this connection from the shutdown-abort table before
        // dispatching `Shutdown` so the shutdown waker never closes our socket
        // before we flush the `RpcCode::Ok` reply back to the caller.
        let held = if header.opcode == ZapOpcode::Shutdown {
            conn_id.and_then(|id| tracker.unregister(id))
        } else {
            None
        };

        let resp = service.dispatch(req);
        let write_res = write_zap_response_frame_fast(
            io,
            transport,
            header.opcode,
            header.request_id,
            &resp,
            tx_buf,
        );

        if service.runtime().is_shutdown() {
            return true;
        }
        if let (Some(id), Some(s)) = (conn_id, held) {
            tracker.conns.held().insert(id, s);
        }
        if let Err(e) = write_res {
            tracing::warn!("ZAP write error on {}: {e:#}", transport.as_str());
            return false;
        }
    }
}

/// Bounded worker concurrency for I/O-bound / blocking RPCs multiplexed on a single
/// persistent `zap+unix://` connection.
const MAX_ZAP_DISPATCH_WORKERS: usize = 64;

/// Fast in-memory RPCs and `Shutdown` execute inline on the reader thread (zero thread-hop
/// overhead, preserving sub-30us p50 latency). Potentially blocking or I/O-heavy RPCs
/// (image pulls, rootfs materialization, CNI, VM start/stop/exec/checkpoint) dispatch onto
/// the shared RPC pool so a slow call never head-of-line blocks subsequent requests sent on
/// the same multiplexed `zap+unix://` socket.
const fn runs_concurrently(req: &TaskRpcRequest) -> bool {
    // Verbose status samples process trees and smaps. A relist on the same
    // connection must not wait for a process blocked on filesystem I/O.
    if matches!(
        req,
        TaskRpcRequest::CriContainerStatus { verbose: true, .. }
    ) {
        return true;
    }
    !matches!(
        req.opcode(),
        ZapOpcode::Shutdown
            | ZapOpcode::Capabilities
            | ZapOpcode::Connect
            | ZapOpcode::State
            | ZapOpcode::Pids
            | ZapOpcode::Stats
            | ZapOpcode::Update
            | ZapOpcode::ResizePty
            | ZapOpcode::CloseIO
            | ZapOpcode::CriVersion
            | ZapOpcode::CriStatus
            | ZapOpcode::CriPodSandboxStatus
            | ZapOpcode::CriListPodSandbox
            | ZapOpcode::CriContainerStatus
            | ZapOpcode::CriListContainers
            | ZapOpcode::CriImageStatus
            | ZapOpcode::CriListImages
    )
}

struct UnixRpcJob {
    header: ZapFrameHeader,
    req: TaskRpcRequest,
    writer: Arc<Mutex<SharedUnixStream>>,
    cancelled: Arc<AtomicBool>,
    _conn_guard: Arc<ConnGuard<Arc<UnixStream>>>,
}

fn write_encoded_unix_frame(
    writer: &Mutex<SharedUnixStream>,
    tx_buf: &mut Vec<u8>,
) -> io::Result<()> {
    let res = {
        let mut w = writer.held();
        let result = w.write_all(tx_buf).and_then(|()| w.flush());
        if result.is_err() {
            // A partial frame makes this stream unusable. Close it before another
            // response takes the writer and wake the reader even on worker errors.
            let _ = w.0.shutdown(Shutdown::Both);
        }
        result
    };
    maybe_shrink_scratch(tx_buf);
    res
}

fn configure_unix_peer(stream: &UnixStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    // Idle clients are fine. A peer that stops consuming responses must
    // not tie up a reader and dispatch workers indefinitely.
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))
}

fn serve_zap_unix_conn(
    stream: UnixStream,
    service: &TaskService,
    tracker: &Arc<ListenerTracker<Arc<UnixStream>>>,
    dispatch_pool: &WorkerPool<UnixRpcJob>,
    rx_buf: &mut Vec<u8>,
    tx_buf: &mut Vec<u8>,
) {
    let shared = Arc::new(stream);
    let conn_id = Some(tracker.register(Arc::clone(&shared)));
    let conn_guard = Arc::new(ConnGuard {
        tracker: Arc::clone(tracker),
        conn_id,
    });
    let conn_cancelled = Arc::new(AtomicBool::new(false));
    let _cancel_guard = CancelOnDrop(Arc::clone(&conn_cancelled));
    let writer = Arc::new(Mutex::new(SharedUnixStream(Arc::clone(&shared))));
    let mut reader = BufReader::with_capacity(ZAP_READ_BUF_CAP, SharedUnixStream(shared));

    loop {
        if service.runtime().is_shutdown() {
            return;
        }
        let (header, req) =
            match read_zap_request_frame_bufread(&mut reader, ZapTransport::Unix, rx_buf) {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(e) => {
                    if service.runtime().is_shutdown() {
                        return;
                    }
                    if let Some(io_err) = e.downcast_ref::<io::Error>() {
                        if matches!(
                            io_err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) {
                            continue;
                        }
                    }
                    tracing::warn!("rejected invalid/non-ZAP frame on zap+unix stream: {e:#}");
                    return;
                }
            };

        if runs_concurrently(&req) {
            dispatch_pool.submit(UnixRpcJob {
                header,
                req,
                writer: Arc::clone(&writer),
                cancelled: Arc::clone(&conn_cancelled),
                _conn_guard: Arc::clone(&conn_guard),
            });
            continue;
        }

        let held = if header.opcode == ZapOpcode::Shutdown {
            conn_id.and_then(|id| tracker.unregister(id))
        } else {
            None
        };

        let resp = service.dispatch(req);
        let write_res = encode_zap_response_into(
            ZapTransport::Unix,
            header.opcode,
            header.request_id,
            &resp,
            tx_buf,
        )
        .and_then(|_| write_encoded_unix_frame(&writer, tx_buf).map_err(anyhow::Error::from));

        if service.runtime().is_shutdown() {
            return;
        }
        if let (Some(id), Some(s)) = (conn_id, held) {
            tracker.conns.held().insert(id, s);
        }
        if let Err(e) = write_res {
            tracing::warn!("ZAP write error on zap+unix: {e:#}");
            return;
        }
    }
}

/// Serve native ZAP1 (`zap-v1` / `zap+unix://`) Task & CRI RPC requests concurrently until `Shutdown`.
///
/// Waits on the listener and a private shutdown descriptor, with an elastic
/// connection pool and a bounded concurrent RPC dispatch pool so blocking calls
/// (such as `CriPullImage`) never head-of-line block other RPCs even on a single multiplexed socket.
/// Connections sending non-ZAP1 frames are cleanly rejected and closed without crashing the server.
pub fn serve_zap_unix_listener(listener: ZapUnixListener, service: Arc<TaskService>) -> Result<()> {
    use rustix::event::{poll, PollFd, PollFlags};

    let ZapUnixListener {
        socket,
        listener,
        mut claim,
        claim_file,
        ready,
        ..
    } = listener;
    let runtime = Arc::downgrade(service.runtime());
    let tracker = ListenerTracker::<Arc<UnixStream>>::new();
    let t_wake = Arc::clone(&tracker);
    // A closed private peer wakes the acceptor even if the socket was renamed.
    // No timeout or pathname reconnection is needed.
    let (stop, wake) = UnixStream::pair()?;
    listener.set_nonblocking(true)?;
    claim.preserve = true;
    service.runtime().on_shutdown(move || {
        drop(wake);
        for stream in t_wake.drain_all() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        // A forced stop with undrained tasks needs operator reconciliation.
        claim.preserve = !runtime.upgrade().is_some_and(|rt| rt.clean_shutdown());
        drop(socket);
        drop(claim);
        drop(claim_file);
    });

    let svc_rpc = Arc::clone(&service);
    let dispatch_pool = Arc::new(WorkerPool::new_bounded(
        "hc-zap-rpc",
        MAX_ZAP_DISPATCH_WORKERS,
        move |job: UnixRpcJob, _rx_buf, tx_buf| {
            if svc_rpc.runtime().is_shutdown() || job.cancelled.load(Ordering::Acquire) {
                return;
            }
            let resp = svc_rpc.dispatch_with_cancel(job.req, &job.cancelled);
            if job.cancelled.load(Ordering::Acquire) {
                return;
            }
            if let Err(e) = encode_zap_response_into(
                ZapTransport::Unix,
                job.header.opcode,
                job.header.request_id,
                &resp,
                tx_buf,
            ) {
                tracing::warn!("ZAP encode error on zap+unix: {e:#}");
                return;
            }
            if let Err(e) = write_encoded_unix_frame(&job.writer, tx_buf) {
                if !svc_rpc.runtime().is_shutdown() {
                    tracing::warn!("ZAP write error on zap+unix: {e:#}");
                }
            }
        },
    ));

    let svc_pool = Arc::clone(&service);
    let trk_pool = Arc::clone(&tracker);
    let rpc_pool = Arc::clone(&dispatch_pool);
    let pool = WorkerPool::new("hc-zap-unix", move |stream: UnixStream, rx_buf, tx_buf| {
        serve_zap_unix_conn(stream, &svc_pool, &trk_pool, &rpc_pool, rx_buf, tx_buf);
    });

    if let Some(ack) = ready {
        ensure!(
            !service.runtime().is_shutdown(),
            "runtime shut down before startup"
        );
        if let Err(err) = ack() {
            // No requests have been admitted on this socket.
            let _ = service.runtime().shutdown(false);
            return Err(err).context("acknowledging runtime startup");
        }
    }
    while !service.runtime().is_shutdown() {
        let mut events = [
            PollFd::new(&listener, PollFlags::IN),
            PollFd::new(&stop, PollFlags::IN),
        ];
        match poll(&mut events, None) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(err).context("waiting for runtime connections"),
            Ok(_) if !events[1].revents().is_empty() => break,
            Ok(_) => {}
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if service.runtime().is_shutdown() {
                    break;
                }
                if let Err(e) = verify_unix_peer_cred(&stream) {
                    tracing::warn!("rejected unauthorized zap+unix peer: {e}");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                if let Err(e) = configure_unix_peer(&stream) {
                    tracing::warn!("cannot configure ZAP peer: {e}");
                    continue;
                }
                pool.submit(stream);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue
            }
            Err(_) if service.runtime().is_shutdown() => break,
            Err(e) => return Err(e).context("accepting runtime connection"),
        }
    }
    pool.close_and_join();
    dispatch_pool.close_and_join();
    Ok(())
}

/// Bind a TCP socket listener for TLS 1.3 ML-KEM-1024 ZAP1 (`zap+tcp://`) Task & CRI RPC requests.
pub fn bind_tcp_socket(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr).with_context(|| format!("binding ZAP TCP socket {addr}"))
}

fn tcp_wakeup_addr(local: SocketAddr) -> SocketAddr {
    match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), local.port())
        }
        _ => local,
    }
}

/// Serve native ZAP1 (`zap-v1` / `zap+tcp://`) Task & CRI RPC requests concurrently over
/// mandatory TLS 1.3 + pure-PQ `MLKEM1024` until `Shutdown`.
///
/// Uses blocking `accept()` with an instant shutdown waker (~0% idle CPU, zero 10ms accept jitter),
/// an elastic worker pool, zero-copy `BufRead` over `rustls::StreamOwned`, and sets `TCP_NODELAY`
/// unconditionally on every accepted connection.
/// Plaintext TCP, TLS 1.2, hybrid, and classical key exchanges are rejected fail-closed.
pub fn serve_zap_tcp_listener(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    service: Arc<TaskService>,
) -> Result<()> {
    let wake_addr = listener.local_addr().ok().map(tcp_wakeup_addr);
    let tracker = ListenerTracker::<Arc<TcpStream>>::new();

    if let Some(addr) = wake_addr {
        let _ = listener.set_nonblocking(false);
        let t_wake = Arc::clone(&tracker);
        service.runtime().on_shutdown(move || {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            for s in t_wake.drain_all() {
                let _ = s.shutdown(Shutdown::Both);
            }
        });
    } else {
        let _ = listener.set_nonblocking(true);
        let t_wake = Arc::clone(&tracker);
        service.runtime().on_shutdown(move || {
            for s in t_wake.drain_all() {
                let _ = s.shutdown(Shutdown::Both);
            }
        });
    }

    let svc_pool = Arc::clone(&service);
    let trk_pool = Arc::clone(&tracker);
    let tls_pool = Arc::clone(&tls_config);
    let pool = WorkerPool::new("hc-zap-tcp", move |stream: TcpStream, rx_buf, tx_buf| {
        let shared = Arc::new(stream);
        let conn_id = Some(trk_pool.register(Arc::clone(&shared)));
        let _guard = ConnGuard {
            tracker: Arc::clone(&trk_pool),
            conn_id,
        };

        let _ = shared.set_read_timeout(Some(TLS_HANDSHAKE_TIMEOUT));
        let _ = shared.set_write_timeout(Some(TLS_HANDSHAKE_TIMEOUT));

        let mut conn = match ServerConnection::new(Arc::clone(&tls_pool)) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("ZAP TCP TLS init error: {e}");
                return;
            }
        };
        let mut io_stream = SharedTcpStream(Arc::clone(&shared));
        let handshake = (|| -> Result<()> {
            while conn.is_handshaking() {
                conn.complete_io(&mut io_stream)?;
            }
            verify_pq_tls_session(
                conn.protocol_version(),
                conn.negotiated_key_exchange_group(),
            )
        })();
        if let Err(e) = handshake {
            if !svc_pool.runtime().is_shutdown() {
                tracing::warn!("rejected ZAP TCP connection (PQ TLS 1.3 required): {e:#}");
            }
            return;
        }
        let _ = shared.set_read_timeout(None);
        let _ = shared.set_write_timeout(None);

        let mut tls_stream = StreamOwned::new(conn, io_stream);
        serve_zap_buffered(
            &mut tls_stream,
            ZapTransport::Tcp,
            &svc_pool,
            &trk_pool,
            conn_id,
            rx_buf,
            tx_buf,
        );
    });

    while !service.runtime().is_shutdown() {
        match listener.accept() {
            Ok((stream, _)) => {
                if service.runtime().is_shutdown() {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                pool.submit(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                if service.runtime().is_shutdown() {
                    break;
                }
                tracing::warn!("ZAP TCP accept error: {e}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    pool.close_and_join();
    Ok(())
}

/// Native ZAP1 (`zap-v1` / `zap+tcp://`) RPC client over mandatory TLS 1.3 + `MLKEM1024`.
pub struct ZapTcpClient {
    stream: StreamOwned<ClientConnection, TcpStream>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    next_request_id: u32,
}

impl ZapTcpClient {
    pub fn connect(addr: &str, server_name: &str, tls_config: Arc<ClientConfig>) -> Result<Self> {
        let mut tcp =
            TcpStream::connect(addr).with_context(|| format!("connecting to ZAP TCP {addr}"))?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(TLS_HANDSHAKE_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(TLS_HANDSHAKE_TIMEOUT));

        let sni = ServerName::try_from(server_name.to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name '{server_name}'"))?;
        let mut conn = ClientConnection::new(tls_config, sni)
            .context("initializing PQ TLS 1.3 client connection")?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .context("completing PQ TLS 1.3 handshake")?;
        }
        verify_pq_tls_session(conn.protocol_version(), conn.negotiated_key_exchange_group())?;
        let _ = tcp.set_read_timeout(None);
        let _ = tcp.set_write_timeout(None);

        Ok(Self {
            stream: StreamOwned::new(conn, tcp),
            tx_buf: Vec::with_capacity(512),
            rx_buf: Vec::with_capacity(512),
            next_request_id: 1,
        })
    }

    pub fn connect_address(
        address: &str,
        server_name: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self> {
        let addr = parse_zap_tcp_address(address)?;
        Self::connect(&addr, server_name, tls_config)
    }

    pub fn call(&mut self, req: &TaskRpcRequest) -> Result<TaskRpcResponse> {
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let req_header = write_zap_request_frame_fast(
            &mut self.stream,
            ZapTransport::Tcp,
            req_id,
            req,
            &mut self.tx_buf,
        )?;
        let (resp_header, resp) = read_zap_response_frame_bufread(
            &mut self.stream,
            ZapTransport::Tcp,
            &mut self.rx_buf,
        )?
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

/// Native ZAP1 (`zap-v1` / `zap+unix://`) RPC client for runtime control and integration testing.
pub struct ZapUnixClient {
    reader: BufReader<UnixStream>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    next_request_id: u32,
}

impl ZapUnixClient {
    /// Bound each blocking operation on the local control connection.
    pub fn set_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        let stream = self.reader.get_ref();
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))
    }

    pub fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connecting to ZAP socket {}", path.display()))?;
        Ok(Self {
            reader: BufReader::with_capacity(ZAP_READ_BUF_CAP, stream),
            tx_buf: Vec::with_capacity(512),
            rx_buf: Vec::with_capacity(512),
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
        let req_header = write_zap_request_frame_fast(
            self.reader.get_mut(),
            ZapTransport::Unix,
            req_id,
            req,
            &mut self.tx_buf,
        )?;
        let (resp_header, resp) = read_zap_response_frame_bufread(
            &mut self.reader,
            ZapTransport::Unix,
            &mut self.rx_buf,
        )?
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
    use crate::runtime::RuntimeConfig;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::collections::HashMap;
    use std::io::Cursor;

    #[test]
    fn process_sampling_leaves_the_reader_free_for_health_and_inventory() {
        let status = |verbose| TaskRpcRequest::CriContainerStatus {
            container_id: "working".into(),
            verbose,
        };
        assert!(runs_concurrently(&status(true)));
        assert!(!runs_concurrently(&status(false)));
        assert!(!runs_concurrently(&TaskRpcRequest::CriStatus {
            verbose: false
        }));
        assert!(!runs_concurrently(&TaskRpcRequest::CriListPodSandbox {
            filter: None
        }));
        assert!(!runs_concurrently(&TaskRpcRequest::CriListContainers {
            filter: None
        }));
    }

    #[test]
    fn failed_frame_closes_both_directions_before_releasing_the_writer() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        configure_unix_peer(&stream).unwrap();
        assert!(stream.read_timeout().unwrap().is_none());
        assert_eq!(
            stream.write_timeout().unwrap(),
            Some(Duration::from_secs(10))
        );
        let writer = Mutex::new(SharedUnixStream(Arc::new(stream)));
        peer.shutdown(Shutdown::Read).unwrap();
        assert!(write_encoded_unix_frame(&writer, &mut vec![1; 256]).is_err());
        assert!(peer.write_all(&[1]).is_err());
    }

    fn write_sandbox_bundle(dir: &Path) {
        std::fs::create_dir_all(dir.join("rootfs")).unwrap();
        let config_json = r#"{
  "ociVersion": "1.1.0",
  "root": { "path": "rootfs", "readonly": true },
  "process": { "args": ["/pause"], "cwd": "/", "noNewPrivileges": true },
  "linux": {
    "namespaces": [
      { "type": "pid" },
      { "type": "ipc" },
      { "type": "network", "path": "/var/run/netns/cni-rpc-test" }
    ]
  },
  "annotations": {
    "io.kubernetes.cri.container-type": "sandbox"
  }
}"#;
        std::fs::write(dir.join("config.json"), config_json).unwrap();
    }

    fn make_test_tls_material() -> (Arc<ServerConfig>, Arc<ClientConfig>, CertificateDer<'static>) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Hanzo ZAP Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut srv_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params.distinguished_name = DistinguishedName::new();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let ca_der = CertificateDer::from(ca_cert.der().to_vec());
        let srv_der = CertificateDer::from(srv_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der()));

        let provider = pq_tls_provider();
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![srv_der, ca_der.clone()], key_der)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        (srv_cfg, cli_cfg, ca_der)
    }

    fn client_cfg_with_kx(
        ca_der: CertificateDer<'static>,
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    fn tls12_client_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]);
        body.extend_from_slice(&[0x01, 0x00]);
        let ext = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03];
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x03]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn zap1_header_roundtrip_crc_and_non_zap_rejection() {
        let payload = b"deterministic-bin";
        let mut hdr = ZapFrameHeader::new(ZAP_FLAG_REQUEST, ZapOpcode::Create, 42, payload.len() as u32)
            .unwrap();
        let raw = hdr.to_bytes(payload);
        assert_eq!(&raw[0..4], b"ZAP1");
        assert_eq!(raw[4], 1);
        assert_eq!(raw[5], ZapOpcode::Create.as_u8());
        hdr.crc32 = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        assert_eq!(ZapFrameHeader::from_bytes(&raw).unwrap(), hdr);

        // Legacy 16-byte ZAP\x01 frame must be rejected cleanly
        let mut legacy_zap = [0u8; ZAP_HEADER_LEN];
        legacy_zap[0..4].copy_from_slice(b"ZAP\x01");
        assert!(ZapFrameHeader::from_bytes(&legacy_zap).is_err());

        // Legacy u32-length-prefixed JSON frame must be rejected cleanly
        let legacy_json = br#"{"method":"Connect","params":{"id":"x"}}"#;
        let mut legacy_wire = Vec::new();
        legacy_wire.extend_from_slice(&(legacy_json.len() as u32).to_be_bytes());
        legacy_wire.extend_from_slice(legacy_json);
        let err = read_zap_request_frame(&mut Cursor::new(legacy_wire), ZAP_UNIX_TRANSPORT)
            .unwrap_err();
        assert!(format!("{err:#}").contains("invalid ZAP frame magic"));

        // Unknown opcode must be rejected
        let mut bad_op = raw;
        bad_op[5] = 250;
        assert!(ZapFrameHeader::from_bytes(&bad_op).is_err());

        // Corrupted payload must fail CRC32 check
        let req = TaskRpcRequest::Connect { id: "pod-1".into() };
        let mut good_wire = Vec::new();
        write_zap_request_frame(&mut good_wire, ZAP_UNIX_TRANSPORT, 7, &req).unwrap();
        let last = good_wire.len() - 1;
        good_wire[last] ^= 0x01;
        let err = read_zap_request_frame(&mut Cursor::new(good_wire), ZAP_UNIX_TRANSPORT)
            .unwrap_err();
        assert!(format!("{err:#}").contains("CRC32 mismatch"));

        // Header/body opcode mismatch must be rejected
        let payload = encode_zap_payload(ZAP_UNIX_TRANSPORT, &req).unwrap();
        let mismatch_hdr =
            ZapFrameHeader::new(ZAP_FLAG_REQUEST, ZapOpcode::Pause, 7, payload.len() as u32)
                .unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&mismatch_hdr.to_bytes(&payload));
        wire.extend_from_slice(&payload);
        let err = read_zap_request_frame(&mut Cursor::new(wire), ZAP_UNIX_TRANSPORT).unwrap_err();
        assert!(format!("{err:#}").contains("ZAP opcode mismatch"));
    }

    #[test]
    fn zap_exec_payload_encoding_is_deterministic_binary() {
        let mut env_a = HashMap::new();
        env_a.insert("Z".into(), "last".into());
        env_a.insert("A".into(), "first".into());
        let mut env_b = HashMap::new();
        env_b.insert("A".into(), "first".into());
        env_b.insert("Z".into(), "last".into());

        let mk = |env| {
            TaskRpcRequest::Exec(ExecParams {
                container_id: "c1".into(),
                exec_id: "e1".into(),
                args: vec!["/bin/echo".into(), "ok".into()],
                env,
                cwd: Some("/workspace".into()),
                stdio: StdioSpec::default(),
            })
        };
        let ba = encode_zap_payload(ZAP_UNIX_TRANSPORT, &mk(env_a)).unwrap();
        let bb = encode_zap_payload(ZAP_UNIX_TRANSPORT, &mk(env_b)).unwrap();
        assert_eq!(ba, bb);
        assert!(
            !ba.windows(b"\"method\"".len()).any(|w| w == b"\"method\""),
            "ZAP1 wire payload must not contain JSON"
        );
    }

    #[test]
    fn zap_vsock_framing_and_address_helpers_enforce_zap_scheme() {
        let sock = PathBuf::from("/tmp/hc/test.sock");
        let addr = format_zap_unix_address(&sock);
        assert_eq!(addr, "zap+unix:///tmp/hc/test.sock");
        assert_eq!(parse_zap_unix_address(&addr).unwrap(), sock);
        assert!(parse_zap_unix_address("unix:///tmp/hc/test.sock").is_err());
        assert_eq!(format_zap_vsock_address(42, 1024), "zap+vsock://42:1024");

        let req = TaskRpcRequest::Stats { id: "pod-v".into() };
        let mut buf = Vec::new();
        let hdr = write_zap_request_frame(&mut buf, ZAP_VSOCK_TRANSPORT, 99, &req).unwrap();
        assert_eq!(hdr.flags, ZAP_FLAG_REQUEST | ZAP_FLAG_VSOCK);
        assert_eq!(hdr.opcode, ZapOpcode::Stats);

        assert!(read_zap_request_frame(&mut Cursor::new(buf.clone()), ZAP_UNIX_TRANSPORT).is_err());

        let (decoded_hdr, decoded_req) =
            read_zap_request_frame(&mut Cursor::new(buf), ZAP_VSOCK_TRANSPORT)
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

        // 0. Raw non-ZAP frame must be rejected cleanly without crashing server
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

        assert_eq!(
            client
                .call(&TaskRpcRequest::Connect {
                    id: "pod-rpc-1".into(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Create(CreateParams {
                    id: "pod-rpc-1".into(),
                    bundle: bundle_dir,
                    stdio: StdioSpec::default(),
                    restore_snapshot_dir: None,
                    restore_checkpoint_path: None,
                    sealing_key: None,
                }))
                .unwrap()
                .code,
            RpcCode::Ok
        );
        assert_eq!(
            client
                .call(&TaskRpcRequest::Start {
                    id: "pod-rpc-1".into(),
                    exec_id: String::new(),
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        match client
            .call(&TaskRpcRequest::State {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
            })
            .unwrap()
            .result
            .unwrap()
        {
            TaskRpcResult::State(st) => assert_eq!(st.status, TaskStatus::Running),
            other => panic!("unexpected result: {other:?}"),
        }
        assert_eq!(
            client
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
                .unwrap()
                .code,
            RpcCode::Ok
        );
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

        let err_resp = client
            .call(&TaskRpcRequest::State {
                id: "nonexistent-pod".into(),
                exec_id: String::new(),
            })
            .unwrap();
        assert_eq!(err_resp.code, RpcCode::NotFound);
        assert!(err_resp.error.is_some());

        for req in [
            TaskRpcRequest::Kill {
                id: "pod-rpc-1".into(),
                exec_id: "e1".into(),
                signal: 9,
                all: false,
            },
            TaskRpcRequest::Wait {
                id: "pod-rpc-1".into(),
                exec_id: "e1".into(),
            },
            TaskRpcRequest::Delete {
                id: "pod-rpc-1".into(),
                exec_id: "e1".into(),
            },
            TaskRpcRequest::Kill {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
                signal: 15,
                all: true,
            },
            TaskRpcRequest::Wait {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
            },
            TaskRpcRequest::Delete {
                id: "pod-rpc-1".into(),
                exec_id: String::new(),
            },
            TaskRpcRequest::Shutdown {
                id: "pod-rpc-1".into(),
                now: false,
            },
        ] {
            assert_eq!(client.call(&req).unwrap().code, RpcCode::Ok);
        }

        server_thread.join().unwrap();
    }

    #[test]
    fn zap_tcp_enforces_pure_pq_mlkem1024_tls13_and_rejects_plaintext_hybrid_classical_tls12() {
        let cfg = RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        };
        let rt = Arc::new(RuntimeManager::simulated(cfg));
        let svc = Arc::new(TaskService::new(rt));
        let (srv_tls, cli_tls, ca_der) = make_test_tls_material();
        let listener = bind_tcp_socket("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let zap_addr = format_zap_tcp_address(&addr);
        assert_eq!(parse_zap_tcp_address(&zap_addr).unwrap(), addr);

        let server_svc = Arc::clone(&svc);
        let server_thread = std::thread::spawn(move || {
            serve_zap_tcp_listener(listener, srv_tls, server_svc).unwrap();
        });

        // 1. Plaintext ZAP1 TCP client must be rejected fail-closed.
        {
            let mut plain = TcpStream::connect(&addr).unwrap();
            let _ = plain.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = write_zap_request_frame(
                &mut plain,
                ZAP_TCP_TRANSPORT,
                1,
                &TaskRpcRequest::Capabilities,
            );
            let mut buf = [0u8; 64];
            let res = plain.read(&mut buf);
            assert!(
                matches!(res, Ok(0) | Err(_))
                    || (res.is_ok() && !buf.starts_with(b"ZAP1")),
                "server must never speak plaintext ZAP1 over TCP"
            );
        }

        // 2. Hybrid X25519MLKEM768, classical X25519, and SECP256R1 clients must fail closed.
        for kx in [
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
        ] {
            let bad_cfg = client_cfg_with_kx(ca_der.clone(), vec![kx]);
            assert!(
                ZapTcpClient::connect_address(&zap_addr, "localhost", bad_cfg).is_err(),
                "non-MLKEM1024 kx group {:?} must be rejected",
                kx.name()
            );
        }

        // 3. Raw TLS 1.2 ClientHello must fail closed.
        {
            let mut raw = TcpStream::connect(&addr).unwrap();
            let _ = raw.set_read_timeout(Some(Duration::from_secs(2)));
            raw.write_all(&tls12_client_hello()).unwrap();
            let mut reply = [0u8; 64];
            let n = raw.read(&mut reply).unwrap_or(0);
            // Server sends a TLS fatal alert (0x15) or closes the socket — never ServerHello (0x16).
            assert!(n == 0 || reply[0] == 0x15, "expected alert or close, got {reply:?}");
        }

        // 4. verify_pq_tls_session itself rejects misconfigured non-MLKEM1024 / TLS 1.2 sessions.
        assert!(verify_pq_tls_session(
            Some(ProtocolVersion::TLSv1_2),
            Some(aws_lc_rs::kx_group::MLKEM1024)
        )
        .is_err());
        assert!(verify_pq_tls_session(
            Some(ProtocolVersion::TLSv1_3),
            Some(aws_lc_rs::kx_group::X25519MLKEM768)
        )
        .is_err());

        // 5. Pure-PQ MLKEM1024 TLS 1.3 client succeeds end-to-end.
        let mut client = ZapTcpClient::connect_address(&zap_addr, "localhost", cli_tls).unwrap();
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

    #[test]
    fn zap_unix_and_pq_tcp_roundtrip_microbenchmark() {
        use std::time::Instant;

        fn pct(sorted: &[f64], p: f64) -> f64 {
            let idx = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
            sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
        }

        let tmp = tempfile::tempdir().unwrap();
        let cfg = RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        };

        // 1. zap+unix:// persistent RPC roundtrip
        let unix_sock = tmp.path().join("bench-unix.sock");
        let rt_u = Arc::new(RuntimeManager::simulated(cfg.clone()));
        let svc_u = Arc::new(TaskService::with_state_dir(rt_u, tmp.path().join("u")));
        let u_listener = bind_unix_socket(&unix_sock).unwrap();
        let u_srv_svc = Arc::clone(&svc_u);
        let u_srv = std::thread::spawn(move || serve_zap_unix_listener(u_listener, u_srv_svc).unwrap());

        let mut u_client = ZapUnixClient::connect(&unix_sock).unwrap();
        let req = TaskRpcRequest::CriVersion {
            version: crate::cri::CRI_API_VERSION.into(),
        };
        for _ in 0..20 {
            assert_eq!(u_client.call(&req).unwrap().code, RpcCode::Ok);
        }
        let n = 500usize;
        let mut u_samples = Vec::with_capacity(n);
        let t_all = Instant::now();
        for _ in 0..n {
            let t0 = Instant::now();
            assert_eq!(u_client.call(&req).unwrap().code, RpcCode::Ok);
            u_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let u_ops = n as f64 / t_all.elapsed().as_secs_f64();
        u_samples.sort_by(|a, b| a.total_cmp(b));

        // Fresh connect+RPC over zap+unix://
        let m = 25usize;
        let mut c_samples = Vec::with_capacity(m);
        for _ in 0..m {
            let t0 = Instant::now();
            let mut c = ZapUnixClient::connect(&unix_sock).unwrap();
            assert_eq!(c.call(&req).unwrap().code, RpcCode::Ok);
            c_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        c_samples.sort_by(|a, b| a.total_cmp(b));

        assert_eq!(
            u_client
                .call(&TaskRpcRequest::Shutdown {
                    id: String::new(),
                    now: true,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        drop(u_client);
        u_srv.join().unwrap();

        // 2. zap+tcp:// (TLS 1.3 ML-KEM-1024) persistent RPC roundtrip
        let (srv_tls, cli_tls, _) = make_test_tls_material();
        let rt_t = Arc::new(RuntimeManager::simulated(cfg));
        let svc_t = Arc::new(TaskService::with_state_dir(rt_t, tmp.path().join("t")));
        let t_listener = bind_tcp_socket("127.0.0.1:0").unwrap();
        let t_addr = t_listener.local_addr().unwrap().to_string();
        let t_srv_svc = Arc::clone(&svc_t);
        let t_srv = std::thread::spawn(move || {
            serve_zap_tcp_listener(t_listener, srv_tls, t_srv_svc).unwrap()
        });

        let mut t_client = ZapTcpClient::connect(&t_addr, "localhost", cli_tls).unwrap();
        for _ in 0..20 {
            assert_eq!(t_client.call(&req).unwrap().code, RpcCode::Ok);
        }
        let mut t_samples = Vec::with_capacity(n);
        let t_all = Instant::now();
        for _ in 0..n {
            let t0 = Instant::now();
            assert_eq!(t_client.call(&req).unwrap().code, RpcCode::Ok);
            t_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        }
        let t_ops = n as f64 / t_all.elapsed().as_secs_f64();
        t_samples.sort_by(|a, b| a.total_cmp(b));

        assert_eq!(
            t_client
                .call(&TaskRpcRequest::Shutdown {
                    id: String::new(),
                    now: true,
                })
                .unwrap()
                .code,
            RpcCode::Ok
        );
        drop(t_client);
        t_srv.join().unwrap();

        eprintln!(
            "BENCH zap+unix rpc (n={n}): p50={:.2}us p95={:.2}us p99={:.2}us ops/s={:.0}",
            pct(&u_samples, 50.0),
            pct(&u_samples, 95.0),
            pct(&u_samples, 99.0),
            u_ops
        );
        eprintln!(
            "BENCH zap+unix conn+rpc (n={m}): p50={:.2}us p95={:.2}us p99={:.2}us",
            pct(&c_samples, 50.0),
            pct(&c_samples, 95.0),
            pct(&c_samples, 99.0),
        );
        eprintln!(
            "BENCH zap+tcp MLKEM1024 rpc (n={n}): p50={:.2}us p95={:.2}us p99={:.2}us ops/s={:.0}",
            pct(&t_samples, 50.0),
            pct(&t_samples, 95.0),
            pct(&t_samples, 99.0),
            t_ops
        );
    }

    #[test]
    fn shutdown_wakes_idle_listener_and_idle_connected_client_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("idle-wake.sock");
        let rt = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let svc = Arc::new(TaskService::with_state_dir(rt, tmp.path().join("s")));
        let listener = bind_unix_socket(&sock).unwrap();
        let srv_svc = Arc::clone(&svc);
        let srv = std::thread::spawn(move || serve_zap_unix_listener(listener, srv_svc).unwrap());

        // Keep an idle persistent client open on connection A while connection B shuts down.
        let mut idle_client = ZapUnixClient::connect(&sock).unwrap();
        assert_eq!(
            idle_client.call(&TaskRpcRequest::Capabilities).unwrap().code,
            RpcCode::Ok
        );

        let mut control_client = ZapUnixClient::connect(&sock).unwrap();
        let t0 = std::time::Instant::now();
        let resp = control_client
            .call(&TaskRpcRequest::Shutdown {
                id: String::new(),
                now: true,
            })
            .unwrap();
        assert_eq!(resp.code, RpcCode::Ok);
        srv.join().unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "shutdown should wake blocking listener & idle worker immediately, took {:?}",
            t0.elapsed()
        );
        drop(idle_client);
        drop(control_client);
    }

    #[test]
    fn zap1_cri_linux_container_security_context_round_trip() {
        let req = TaskRpcRequest::CriCreateContainer {
            pod_sandbox_id: "sb-1".into(),
            config: CriContainerConfig {
                metadata: CriContainerMetadata {
                    name: "sql".into(),
                    attempt: 0,
                },
                image: CriImageSpec {
                    image: "oci.hanzo.ai/hanzoai/sql:19.0.3".into(),
                    annotations: BTreeMap::new(),
                },
                linux: Some(CriLinuxContainerConfig {
                    resources: None,
                    security_context: Some(Box::new(CriLinuxContainerSecurityContext {
                        run_as_user: Some(1000),
                        run_as_group: Some(1000),
                        supplemental_groups: vec![1000, 2000],
                    })),
                }),
                ..Default::default()
            },
            sandbox_config: None,
        };
        let mut wire = Vec::new();
        write_zap_request_frame(&mut wire, ZAP_UNIX_TRANSPORT, 7, &req).unwrap();
        let (_hdr, decoded) = read_zap_request_frame(&mut Cursor::new(wire), ZAP_UNIX_TRANSPORT)
            .unwrap()
            .unwrap();
        match decoded {
            TaskRpcRequest::CriCreateContainer {
                pod_sandbox_id,
                config,
                ..
            } => {
                assert_eq!(pod_sandbox_id, "sb-1");
                let sc = config
                    .linux
                    .as_ref()
                    .and_then(|l| l.security_context.as_deref())
                    .expect("missing security_context");
                assert_eq!(
                    sc,
                    &CriLinuxContainerSecurityContext {
                        run_as_user: Some(1000),
                        run_as_group: Some(1000),
                        supplemental_groups: vec![1000, 2000],
                    }
                );
            }
            other => panic!("unexpected decoded request: {other:?}"),
        }
    }

    #[test]
    fn zap1_cri_dns_config_round_trip() {
        let req = TaskRpcRequest::CriRunPodSandbox {
            config: CriPodSandboxConfig {
                metadata: CriPodSandboxMetadata {
                    name: "dns-pod".into(),
                    uid: "uid-dns-1".into(),
                    namespace: "hanzo".into(),
                    attempt: 0,
                },
                hostname: "dns-pod".into(),
                dns_config: Some(CriDnsConfig {
                    servers: vec!["10.43.0.10".into(), "1.1.1.1".into()],
                    searches: vec![
                        "hanzo.svc.cluster.local".into(),
                        "svc.cluster.local".into(),
                        "cluster.local".into(),
                    ],
                    options: vec!["ndots:5".into()],
                }),
                ..Default::default()
            },
            runtime_handler: "hanzo-vm".into(),
        };
        let mut wire = Vec::new();
        write_zap_request_frame(&mut wire, ZAP_UNIX_TRANSPORT, 11, &req).unwrap();
        let (_hdr, decoded) = read_zap_request_frame(&mut Cursor::new(wire), ZAP_UNIX_TRANSPORT)
            .unwrap()
            .unwrap();
        match decoded {
            TaskRpcRequest::CriRunPodSandbox { config, .. } => {
                assert_eq!(
                    config.dns_config,
                    Some(CriDnsConfig {
                        servers: vec!["10.43.0.10".into(), "1.1.1.1".into()],
                        searches: vec![
                            "hanzo.svc.cluster.local".into(),
                            "svc.cluster.local".into(),
                            "cluster.local".into(),
                        ],
                        options: vec!["ndots:5".into()],
                    })
                );
            }
            other => panic!("unexpected decoded request: {other:?}"),
        }
    }

    #[test]
    fn unix_socket_concurrent_claim_keeps_one_owner_until_clean_close() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let barrier = std::sync::Barrier::new(2);
        let claim = || {
            barrier.wait();
            bind_unix_socket(&path)
        };
        let owner = std::thread::scope(|scope| {
            let other = scope.spawn(claim);
            match (claim(), other.join().unwrap()) {
                (Ok(owner), Err(_)) | (Err(_), Ok(owner)) => owner,
                _ => panic!("exactly one server must own the socket"),
            }
        });
        assert!(bind_unix_socket(&path).is_err());
        assert!(owner.socket.still_bound());
        let _client = UnixStream::connect(&path).unwrap();
        owner.listener.set_nonblocking(true).unwrap();
        owner.listener.accept().unwrap();
        drop(owner);
        assert!(!path.exists());
        let _restart = bind_unix_socket(&path).unwrap();
    }

    #[test]
    fn rejected_acknowledgement_returns_an_unused_claim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let runtime = Arc::new(RuntimeManager::simulated(RuntimeConfig {
            digest_cache_path: None,
            ..Default::default()
        }));
        let svc = Arc::new(TaskService::with_state_dir(
            Arc::clone(&runtime),
            dir.path().join("state"),
        ));
        let listener = bind_unix_socket(&path)
            .unwrap()
            .on_ready(|| Err(io::ErrorKind::BrokenPipe.into()));
        let err = serve_zap_unix_listener(listener, svc).unwrap_err();
        assert!(err.to_string().contains("acknowledging runtime startup"));
        assert!(runtime.clean_shutdown());
        let _retry = bind_unix_socket(&path).unwrap();
    }

    #[test]
    fn unix_socket_preserves_refused_socket_files_and_links() {
        use std::os::unix::fs::{symlink, MetadataExt};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        drop(UnixListener::bind(&path).unwrap());
        let stale = path.symlink_metadata().unwrap();
        assert!(UnixStream::connect(&path).is_err());
        assert!(bind_unix_socket(&path).is_err());
        assert_eq!(path.symlink_metadata().unwrap().ino(), stale.ino());

        let file = dir.path().join("file");
        std::fs::write(&file, b"keep").unwrap();
        let link = dir.path().join("link");
        symlink(&file, &link).unwrap();
        assert!(bind_unix_socket(&file).is_err());
        assert!(bind_unix_socket(&link).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        assert_eq!(std::fs::read_link(&link).unwrap(), file);
        std::fs::remove_file(&file).unwrap();
        assert!(bind_unix_socket(&link).is_err());
        assert!(link.is_symlink());
    }

    #[test]
    fn unix_socket_claim_covers_missing_path_and_directory_alias() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
        let owner = bind_unix_socket(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(bind_unix_socket(&alias.join("vm.sock")).is_err());
        drop(owner);
        let _restart = bind_unix_socket(&path).unwrap();
    }

    #[test]
    fn unix_socket_cleanup_leaves_a_replacement_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let owner = bind_unix_socket(&path).unwrap();
        std::fs::rename(&path, dir.path().join("old.sock")).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(owner);
        let _client = UnixStream::connect(&path).unwrap();
        replacement.set_nonblocking(true).unwrap();
        replacement.accept().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_socket_takeover_ends_a_dead_owners_workloads() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let mut owner = bind_unix_socket(&path).unwrap();
        assert!(!owner.inherited());

        let descriptors = Command::new("ls")
            .args(["-l", "/proc/self/fd"])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&descriptors.stdout);
        assert!(!listed.contains("vm.sock.owner"));

        let mut workload = Command::new("sh")
            .args(["-eu", "-c", crate::tasks::RECORD_SH, "--"])
            .arg(owner.tasks())
            .args(["sleep", "60"])
            .spawn()
            .unwrap();
        let record = owner.tasks().join(std::process::id().to_string());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !record.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "workload not recorded"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(bind_unix_socket(&path).is_err());
        assert!(workload.try_wait().unwrap().is_none());

        // What a crash leaves: both files, and nobody holding the lock.
        owner.socket.preserve = true;
        owner.claim.preserve = true;
        let records = owner.tasks().to_owned();
        drop(owner);
        let next = bind_unix_socket(&path).unwrap();
        assert!(next.inherited());
        assert_eq!(workload.wait().unwrap().signal(), Some(9));
        assert!(!records.exists());
        let _client = UnixStream::connect(&path).unwrap();
    }

    #[test]
    fn a_panicking_worker_does_not_hold_the_pool_open() {
        let (tx, rx) = std::sync::mpsc::channel();
        let pool = WorkerPool::new("faulty", move |(), _, _| {
            tx.send(()).unwrap();
            panic!("handler fault");
        });
        pool.submit(());
        rx.recv().unwrap();
        pool.close_and_join();
    }

    #[test]
    fn unix_socket_refuses_a_claim_that_recorded_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm.sock");
        let claim = dir.path().join("vm.sock.owner");
        std::fs::write(&claim, b"").unwrap();
        assert!(bind_unix_socket(&path).is_err());
        assert!(claim.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recording_leaves_the_environment_alone() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new("sh")
            .args(["-eu", "-c", crate::tasks::RECORD_SH, "--"])
            .arg(dir.path())
            .args(["env"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("STAT", "one")
            .env("REST", "two")
            .env("FILE", "three")
            .output()
            .unwrap();
        assert!(output.status.success());
        let env = String::from_utf8(output.stdout).unwrap();
        for kept in ["PATH=/usr/bin:/bin", "STAT=one", "REST=two", "FILE=three"] {
            assert!(
                env.lines().any(|line| line == kept),
                "{kept} missing: {env}"
            );
        }
        assert!(!env.contains("__hanzo"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_renamed_record_directory_stops_a_late_launch() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let status = std::process::Command::new("sh")
            .args(["-eu", "-c", crate::tasks::RECORD_SH, "--"])
            .arg(dir.path().join("gone"))
            .arg("touch")
            .arg(&ran)
            .status()
            .unwrap();
        assert!(!status.success());
        assert!(!ran.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_binds_0660_and_peer_cred_enforces_owner_group_or_root() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vm.sock");
        let _ln = bind_unix_socket(&sock).unwrap();
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660, "vm.sock must be mode 0660, got {mode:o}");
        assert!(peer_cred_authorized(0, 0, 980, 980));
        assert!(peer_cred_authorized(980, 980, 980, 980));
        assert!(peer_cred_authorized(1000, 980, 980, 980));
        assert!(!peer_cred_authorized(65534, 65534, 980, 980));
    }
}
