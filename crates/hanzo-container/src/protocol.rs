//! Native ZAP1 binary runtime protocol (`zap-v1`) over `zap+unix://`, `zap+tcp://`, and `zap+vsock://`.
//!
//! Implements the complete 19-method `hanzo-container` Task service contract:
//! `State`, `Create`, `Start`, `Delete`, `Pids`, `Pause`, `Resume`, `Checkpoint`,
//! `Kill`, `Exec`, `ResizePty`, `CloseIO`, `Update`, `Wait`, `Stats`, `Connect`,
//! `Shutdown`, native `Restore`, and `Capabilities` over pure deterministic ZAP1
//! binary framing matching `hanzo/node/daemon/src/ha/zap.rs` (zero JSON on wire).
//!
//! ## Wire Frame Layout (`ZAP1`, 20-byte header)
//!
//! ```text
//! Bytes  0..4  : magic       = *b"ZAP1"
//! Byte   4     : version     = 1u8
//! Byte   5     : opcode      = u8 (1..=19 mapped to ZapOpcode)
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

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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
            TaskRpcRequest::Capabilities => Ok(TaskRpcResult::Capabilities(current_capabilities())),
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
        VmmBackend::VmLinux => 0,
        VmmBackend::VmCh => 1,
        VmmBackend::VmDarwin => 2,
    });
}

fn decode_vmm_backend(r: &mut BinReader<'_>) -> io::Result<VmmBackend> {
    match r.u8()? {
        0 => Ok(VmmBackend::VmLinux),
        1 => Ok(VmmBackend::VmCh),
        2 => Ok(VmmBackend::VmDarwin),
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
}

fn decode_stdio(r: &mut BinReader<'_>) -> io::Result<StdioSpec> {
    Ok(StdioSpec {
        stdin: r.str()?,
        stdout: r.str()?,
        stderr: r.str()?,
        terminal: r.bool()?,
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
            _ => Err(invalid_tag("zap: invalid TaskRpcResult tag")),
        }
    }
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

/// Encode a canonical ZAP1 binary payload carrying explicit `wire_protocol = "zap-v1"`,
/// `transport` (`"zap+unix"`, `"zap+tcp"`, or `"zap+vsock"`), and deterministic binary body bytes.
pub fn encode_zap_payload<T: BinCodec>(transport: &str, msg: &T) -> Result<Vec<u8>> {
    validate_transport_name(transport)?;
    let body = msg.to_bin_bytes();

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
    payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
    payload.extend_from_slice(&body);
    Ok(payload)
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

/// Write a complete ZAP1 request frame (20-byte CRC header + binary payload) to `writer`.
pub fn write_zap_request_frame(
    writer: &mut impl Write,
    transport: &str,
    request_id: u32,
    req: &TaskRpcRequest,
) -> Result<ZapFrameHeader> {
    let transport_flag = validate_transport_name(transport)?;
    let payload = encode_zap_payload(transport, req)?;
    let mut header = ZapFrameHeader::new(
        ZAP_FLAG_REQUEST | transport_flag,
        req.opcode(),
        request_id,
        payload.len() as u32,
    )?;
    let hdr_bytes = header.to_bytes(&payload);
    header.crc32 = u32::from_le_bytes([hdr_bytes[16], hdr_bytes[17], hdr_bytes[18], hdr_bytes[19]]);
    writer.write_all(&hdr_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(header)
}

/// Read a CRC-verified ZAP1 request frame from `reader`, returning `Ok(None)` on clean EOF.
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

/// Write a complete ZAP1 response frame (20-byte CRC header + binary payload) to `writer`.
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
    let mut header = ZapFrameHeader::new(
        ZAP_FLAG_RESPONSE | transport_flag | err_flag,
        opcode,
        request_id,
        payload.len() as u32,
    )?;
    let hdr_bytes = header.to_bytes(&payload);
    header.crc32 = u32::from_le_bytes([hdr_bytes[16], hdr_bytes[17], hdr_bytes[18], hdr_bytes[19]]);
    writer.write_all(&hdr_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(header)
}

/// Read a CRC-verified ZAP1 response frame from `reader`, returning `Ok(None)` on clean EOF.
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
        .context("reading 20-byte ZAP1 frame header")?;
    let header = ZapFrameHeader::from_bytes(&header_buf)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    reader
        .read_exact(&mut payload)
        .context("reading ZAP1 frame payload")?;
    let got_crc = compute_frame_crc(&header_buf, &payload);
    ensure!(
        got_crc == header.crc32,
        "ZAP1 frame CRC32 mismatch: want {:08x}, got {:08x}",
        header.crc32,
        got_crc
    );
    Ok(Some((header, payload)))
}

// ---------------------------------------------------------------------------
// Pure-PQ ML-KEM-1024 TLS 1.3 helpers for `zap+tcp://`
// ---------------------------------------------------------------------------

/// Crypto provider restricted exclusively to pure post-quantum `MLKEM1024`.
pub fn pq_tls_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
    Arc::new(provider)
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

/// Serve native ZAP1 (`zap-v1`) Task RPC requests on a single bidirectional stream.
fn serve_zap_stream<S: Read + Write>(
    stream: &mut S,
    transport: &str,
    service: &TaskService,
) -> bool {
    loop {
        let (header, req) = match read_zap_request_frame(stream, transport) {
            Ok(Some(frame)) => frame,
            Ok(None) => return false,
            Err(e) => {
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

/// Serve native ZAP1 (`zap-v1` / `zap+unix://`) Task RPC requests on `listener` until `Shutdown` succeeds.
///
/// Connections sending non-ZAP1 frames are cleanly rejected and closed without crashing the server.
pub fn serve_zap_unix_listener(listener: UnixListener, service: Arc<TaskService>) -> Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("ZAP accept error: {e}");
                continue;
            }
        };
        if serve_zap_stream(&mut stream, ZAP_UNIX_TRANSPORT, &service)
            || service.runtime().is_shutdown()
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Bind a TCP socket listener for TLS 1.3 ML-KEM-1024 ZAP1 (`zap+tcp://`) Task RPC requests.
pub fn bind_tcp_socket(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr).with_context(|| format!("binding ZAP TCP socket {addr}"))
}

/// Serve native ZAP1 (`zap-v1` / `zap+tcp://`) Task RPC requests over mandatory
/// TLS 1.3 + pure-PQ `MLKEM1024` until `Shutdown` succeeds.
///
/// Plaintext TCP, TLS 1.2, hybrid, and classical key exchanges are rejected fail-closed.
pub fn serve_zap_tcp_listener(
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    service: Arc<TaskService>,
) -> Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("ZAP TCP accept error: {e}");
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(TLS_HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(TLS_HANDSHAKE_TIMEOUT));

        let mut conn = match ServerConnection::new(Arc::clone(&tls_config)) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("ZAP TCP TLS init error: {e}");
                continue;
            }
        };
        let handshake = (|| -> Result<()> {
            while conn.is_handshaking() {
                conn.complete_io(&mut stream)?;
            }
            verify_pq_tls_session(conn.protocol_version(), conn.negotiated_key_exchange_group())
        })();
        if let Err(e) = handshake {
            tracing::warn!("rejected ZAP TCP connection (PQ TLS 1.3 required): {e:#}");
            continue;
        }
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);

        let mut tls_stream = StreamOwned::new(conn, stream);
        if serve_zap_stream(&mut tls_stream, ZAP_TCP_TRANSPORT, &service)
            || service.runtime().is_shutdown()
        {
            return Ok(());
        }
    }
    Ok(())
}

/// Native ZAP1 (`zap-v1` / `zap+tcp://`) RPC client over mandatory TLS 1.3 + `MLKEM1024`.
pub struct ZapTcpClient {
    stream: StreamOwned<ClientConnection, TcpStream>,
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

/// Native ZAP1 (`zap-v1` / `zap+unix://`) RPC client for runtime control and integration testing.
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
    use crate::runtime::RuntimeConfig;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use std::collections::HashMap;
    use std::io::Cursor;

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
}
