//! containerd Runtime v2 (`io.containerd.hanzo-vm.v2`) shim protocol bridge.
//!
//! Translates upstream k3s `containerd` `ttrpc` v1 + `containerd.task.v2.Task`
//! (and `v3`) protobuf RPCs directly into `hanzo-container`'s native ZAP
//! [`TaskService`] / [`RuntimeManager`] with zero external `ttrpc`/`prost`
//! dependencies and `#![deny(unsafe_code)]`.
//!
//! Architecture:
//! - Single binary (`containerd-shim-hanzo-vm-v2`) discovered by containerd for
//!   `runtime_type = "io.containerd.hanzo-vm.v2"` (`RuntimeClass/vm`).
//! - Groups all containers in a Kubernetes Pod under one shim daemon & one
//!   Pod Sandbox by reading `io.kubernetes.cri.sandbox-id` from `config.json`.
//! - Multiplexes concurrent ttrpc streams per connection (`Wait` never blocks
//!   `State`/`Start`/`Exec`/`Kill`/`Stats`/`Delete`/`Shutdown`).
//! - Mounts ephemeral `CreateTaskRequest.rootfs` overlays statelessly onto
//!   `<bundle>/rootfs` and unmounts them cleanly on `Delete` (zero persistent
//!   host system disks).
//! - Exposes a co-located native `zap+unix://` socket on the same `TaskService`
//!   so Hanzo ZAP tools can inspect or checkpoint any live k3s pod directly.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::oci::{OciProcess, OciSpec, CRI_SANDBOX_ID};
use crate::protocol::{
    bind_unix_socket, format_zap_unix_address, serve_zap_unix_listener, RpcCode, TaskRpcRequest,
    TaskRpcResponse, TaskRpcResult, TaskService,
};
use crate::runtime::{
    CheckpointParams, CreateParams, ExecParams, ExitOutcome, ProcessInfo, StdioSpec, TaskState,
    TaskStatus, UpdateResourcesParams,
};

/// Maximum ttrpc v1 frame payload length (4 MiB, matching upstream containerd/ttrpc).
pub const MAX_TTRPC_FRAME_BYTES: u32 = 4 * 1024 * 1024;
const TTRPC_HEADER_LEN: usize = 10;
const TTRPC_MSG_REQUEST: u8 = 1;
const TTRPC_MSG_RESPONSE: u8 = 2;

const TASK_V2_SERVICE: &str = "containerd.task.v2.Task";
const TASK_V3_SERVICE: &str = "containerd.task.v3.Task";
const CRIO_SANDBOX_ID: &str = "io.kubernetes.cri-o.SandboxID";

// ---------------------------------------------------------------------------
// Minimal zero-dependency Protobuf v3 wire encoder/decoder
// ---------------------------------------------------------------------------

pub(crate) mod pb {
    use anyhow::{bail, ensure, Result};

    pub const WIRE_VARINT: u32 = 0;
    pub const WIRE_I64: u32 = 1;
    pub const WIRE_LEN: u32 = 2;
    pub const WIRE_I32: u32 = 5;

    pub fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    pub fn encode_tag(field: u32, wire_type: u32, out: &mut Vec<u8>) {
        encode_varint(((field as u64) << 3) | (wire_type as u64), out);
    }

    pub fn encode_u32(field: u32, v: u32, out: &mut Vec<u8>) {
        if v != 0 {
            encode_tag(field, WIRE_VARINT, out);
            encode_varint(v as u64, out);
        }
    }

    pub fn encode_i32(field: u32, v: i32, out: &mut Vec<u8>) {
        if v != 0 {
            encode_tag(field, WIRE_VARINT, out);
            encode_varint(v as i64 as u64, out);
        }
    }

    pub fn encode_i64(field: u32, v: i64, out: &mut Vec<u8>) {
        if v != 0 {
            encode_tag(field, WIRE_VARINT, out);
            encode_varint(v as u64, out);
        }
    }

    pub fn encode_u64(field: u32, v: u64, out: &mut Vec<u8>) {
        if v != 0 {
            encode_tag(field, WIRE_VARINT, out);
            encode_varint(v, out);
        }
    }

    pub fn encode_bool(field: u32, v: bool, out: &mut Vec<u8>) {
        if v {
            encode_tag(field, WIRE_VARINT, out);
            out.push(1);
        }
    }

    pub fn encode_bytes(field: u32, data: &[u8], out: &mut Vec<u8>) {
        if !data.is_empty() {
            encode_tag(field, WIRE_LEN, out);
            encode_varint(data.len() as u64, out);
            out.extend_from_slice(data);
        }
    }

    pub fn encode_bytes_always(field: u32, data: &[u8], out: &mut Vec<u8>) {
        encode_tag(field, WIRE_LEN, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    pub fn encode_string(field: u32, s: &str, out: &mut Vec<u8>) {
        encode_bytes(field, s.as_bytes(), out);
    }

    /// Encode a `google.protobuf.Timestamp` from Unix nanoseconds.
    pub fn encode_timestamp_ns(field: u32, unix_ns: u64, out: &mut Vec<u8>) {
        if unix_ns == 0 {
            return;
        }
        let secs = (unix_ns / 1_000_000_000) as i64;
        let nanos = (unix_ns % 1_000_000_000) as i32;
        let mut msg = Vec::with_capacity(16);
        encode_i64(1, secs, &mut msg);
        encode_i32(2, nanos, &mut msg);
        encode_bytes_always(field, &msg, out);
    }

    /// Encode a `google.protobuf.Any { type_url, value }`.
    pub fn encode_any(field: u32, type_url: &str, value: &[u8], out: &mut Vec<u8>) {
        let mut msg = Vec::with_capacity(type_url.len() + value.len() + 16);
        encode_string(1, type_url, &mut msg);
        encode_bytes(2, value, &mut msg);
        encode_bytes_always(field, &msg, out);
    }

    pub struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        pub fn is_eof(&self) -> bool {
            self.pos >= self.buf.len()
        }

        pub fn read_varint(&mut self) -> Result<u64> {
            let mut result: u64 = 0;
            let mut shift = 0u32;
            while self.pos < self.buf.len() {
                let b = self.buf[self.pos];
                self.pos += 1;
                result |= ((b & 0x7f) as u64) << shift;
                if b & 0x80 == 0 {
                    return Ok(result);
                }
                shift += 7;
                if shift >= 64 {
                    bail!("protobuf varint overflow");
                }
            }
            bail!("unexpected EOF reading protobuf varint");
        }

        pub fn read_tag(&mut self) -> Result<(u32, u32)> {
            let raw = self.read_varint()?;
            let field = (raw >> 3) as u32;
            let wire_type = (raw & 0x07) as u32;
            ensure!(field != 0, "invalid protobuf field number 0");
            Ok((field, wire_type))
        }

        pub fn read_bytes(&mut self) -> Result<&'a [u8]> {
            let len = self.read_varint()? as usize;
            let end = self
                .pos
                .checked_add(len)
                .filter(|&e| e <= self.buf.len())
                .ok_or_else(|| anyhow::anyhow!("protobuf length-delimited field exceeds buffer"))?;
            let slice = &self.buf[self.pos..end];
            self.pos = end;
            Ok(slice)
        }

        pub fn read_string(&mut self) -> Result<String> {
            let b = self.read_bytes()?;
            Ok(String::from_utf8_lossy(b).into_owned())
        }

        pub fn skip(&mut self, wire_type: u32) -> Result<()> {
            match wire_type {
                WIRE_VARINT => {
                    self.read_varint()?;
                }
                WIRE_I64 => {
                    ensure!(self.pos + 8 <= self.buf.len(), "EOF skipping 64-bit field");
                    self.pos += 8;
                }
                WIRE_LEN => {
                    self.read_bytes()?;
                }
                WIRE_I32 => {
                    ensure!(self.pos + 4 <= self.buf.len(), "EOF skipping 32-bit field");
                    self.pos += 4;
                }
                other => bail!("unsupported protobuf wire type {other}"),
            }
            Ok(())
        }
    }

    pub fn decode_any(bytes: &[u8]) -> Result<(String, Vec<u8>)> {
        let mut r = Reader::new(bytes);
        let mut type_url = String::new();
        let mut value = Vec::new();
        while !r.is_eof() {
            let (f, wt) = r.read_tag()?;
            match (f, wt) {
                (1, WIRE_LEN) => type_url = r.read_string()?,
                (2, WIRE_LEN) => value = r.read_bytes()?.to_vec(),
                _ => r.skip(wt)?,
            }
        }
        Ok((type_url, value))
    }
}

// ---------------------------------------------------------------------------
// ttrpc v1 framing & messages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtrpcRequest {
    pub service: String,
    pub method: String,
    pub payload: Vec<u8>,
    pub timeout_nano: u64,
    pub metadata: Vec<(String, String)>,
}

impl TtrpcRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.service.len() + self.method.len() + self.payload.len() + 24);
        pb::encode_string(1, &self.service, &mut out);
        pb::encode_string(2, &self.method, &mut out);
        pb::encode_bytes(3, &self.payload, &mut out);
        pb::encode_u64(4, self.timeout_nano, &mut out);
        for (k, v) in &self.metadata {
            let mut kv = Vec::with_capacity(k.len() + v.len() + 8);
            pb::encode_string(1, k, &mut kv);
            pb::encode_string(2, v, &mut kv);
            pb::encode_bytes(5, &kv, &mut out);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = pb::Reader::new(buf);
        let mut req = Self {
            service: String::new(),
            method: String::new(),
            payload: Vec::new(),
            timeout_nano: 0,
            metadata: Vec::new(),
        };
        while !r.is_eof() {
            let (f, wt) = r.read_tag()?;
            match (f, wt) {
                (1, pb::WIRE_LEN) => req.service = r.read_string()?,
                (2, pb::WIRE_LEN) => req.method = r.read_string()?,
                (3, pb::WIRE_LEN) => req.payload = r.read_bytes()?.to_vec(),
                (4, pb::WIRE_VARINT) => req.timeout_nano = r.read_varint()?,
                (5, pb::WIRE_LEN) => {
                    let kv_bytes = r.read_bytes()?;
                    let mut kr = pb::Reader::new(kv_bytes);
                    let mut k = String::new();
                    let mut v = String::new();
                    while !kr.is_eof() {
                        let (kf, kwt) = kr.read_tag()?;
                        match (kf, kwt) {
                            (1, pb::WIRE_LEN) => k = kr.read_string()?,
                            (2, pb::WIRE_LEN) => v = kr.read_string()?,
                            _ => kr.skip(kwt)?,
                        }
                    }
                    req.metadata.push((k, v));
                }
                _ => r.skip(wt)?,
            }
        }
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtrpcStatus {
    pub code: i32,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtrpcResponse {
    pub status: Option<TtrpcStatus>,
    pub payload: Vec<u8>,
}

impl TtrpcResponse {
    pub fn ok(payload: Vec<u8>) -> Self {
        Self {
            status: None,
            payload,
        }
    }

    pub fn err(code: i32, message: impl Into<String>) -> Self {
        Self {
            status: Some(TtrpcStatus {
                code,
                message: message.into(),
            }),
            payload: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 32);
        if let Some(ref st) = self.status {
            let mut sb = Vec::with_capacity(st.message.len() + 12);
            pb::encode_i32(1, st.code, &mut sb);
            pb::encode_string(2, &st.message, &mut sb);
            pb::encode_bytes_always(1, &sb, &mut out);
        }
        pb::encode_bytes(2, &self.payload, &mut out);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = pb::Reader::new(buf);
        let mut status = None;
        let mut payload = Vec::new();
        while !r.is_eof() {
            let (f, wt) = r.read_tag()?;
            match (f, wt) {
                (1, pb::WIRE_LEN) => {
                    let sb = r.read_bytes()?;
                    let mut sr = pb::Reader::new(sb);
                    let mut code = 0i32;
                    let mut message = String::new();
                    while !sr.is_eof() {
                        let (sf, swt) = sr.read_tag()?;
                        match (sf, swt) {
                            (1, pb::WIRE_VARINT) => code = sr.read_varint()? as i32,
                            (2, pb::WIRE_LEN) => message = sr.read_string()?,
                            _ => sr.skip(swt)?,
                        }
                    }
                    status = Some(TtrpcStatus { code, message });
                }
                (2, pb::WIRE_LEN) => payload = r.read_bytes()?.to_vec(),
                _ => r.skip(wt)?,
            }
        }
        Ok(Self { status, payload })
    }
}

pub fn read_ttrpc_frame(reader: &mut impl Read) -> Result<Option<(u32, u8, Vec<u8>)>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => unreachable!(),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut hdr = [0u8; TTRPC_HEADER_LEN];
    hdr[0] = first[0];
    reader
        .read_exact(&mut hdr[1..])
        .context("reading 10-byte ttrpc frame header")?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let stream_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let msg_type = hdr[8];
    ensure!(
        len <= MAX_TTRPC_FRAME_BYTES,
        "ttrpc frame length {len} exceeds {MAX_TTRPC_FRAME_BYTES}"
    );
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .context("reading ttrpc frame payload")?;
    }
    Ok(Some((stream_id, msg_type, payload)))
}

pub fn write_ttrpc_frame(
    writer: &mut impl Write,
    stream_id: u32,
    msg_type: u8,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        payload.len() <= MAX_TTRPC_FRAME_BYTES as usize,
        "ttrpc response length {} exceeds {MAX_TTRPC_FRAME_BYTES}",
        payload.len()
    );
    let mut hdr = [0u8; TTRPC_HEADER_LEN];
    hdr[0..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    hdr[4..8].copy_from_slice(&stream_id.to_be_bytes());
    hdr[8] = msg_type;
    hdr[9] = 0;
    writer.write_all(&hdr)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// containerd.task.v2.Task protobuf messages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerdMount {
    pub mount_type: String,
    pub source: String,
    pub target: String,
    pub options: Vec<String>,
}

impl ContainerdMount {
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = pb::Reader::new(buf);
        let mut m = Self::default();
        while !r.is_eof() {
            let (f, wt) = r.read_tag()?;
            match (f, wt) {
                (1, pb::WIRE_LEN) => m.mount_type = r.read_string()?,
                (2, pb::WIRE_LEN) => m.source = r.read_string()?,
                (3, pb::WIRE_LEN) => m.target = r.read_string()?,
                (4, pb::WIRE_LEN) => m.options.push(r.read_string()?),
                _ => r.skip(wt)?,
            }
        }
        Ok(m)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        pb::encode_string(1, &self.mount_type, &mut out);
        pb::encode_string(2, &self.source, &mut out);
        pb::encode_string(3, &self.target, &mut out);
        for opt in &self.options {
            pb::encode_string(4, opt, &mut out);
        }
        out
    }
}

#[derive(Debug, Clone, Default)]
struct CreateTaskPb {
    id: String,
    bundle: String,
    rootfs: Vec<ContainerdMount>,
    terminal: bool,
    stdin: String,
    stdout: String,
    stderr: String,
    checkpoint: String,
}

impl CreateTaskPb {
    fn decode(buf: &[u8]) -> Result<Self> {
        let mut r = pb::Reader::new(buf);
        let mut m = Self::default();
        while !r.is_eof() {
            let (f, wt) = r.read_tag()?;
            match (f, wt) {
                (1, pb::WIRE_LEN) => m.id = r.read_string()?,
                (2, pb::WIRE_LEN) => m.bundle = r.read_string()?,
                (3, pb::WIRE_LEN) => m.rootfs.push(ContainerdMount::decode(r.read_bytes()?)?),
                (4, pb::WIRE_VARINT) => m.terminal = r.read_varint()? != 0,
                (5, pb::WIRE_LEN) => m.stdin = r.read_string()?,
                (6, pb::WIRE_LEN) => m.stdout = r.read_string()?,
                (7, pb::WIRE_LEN) => m.stderr = r.read_string()?,
                (8, pb::WIRE_LEN) => m.checkpoint = r.read_string()?,
                _ => r.skip(wt)?,
            }
        }
        Ok(m)
    }
}

fn decode_id_exec(buf: &[u8]) -> Result<(String, String)> {
    let mut r = pb::Reader::new(buf);
    let mut id = String::new();
    let mut exec_id = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, pb::WIRE_LEN) => id = r.read_string()?,
            (2, pb::WIRE_LEN) => exec_id = r.read_string()?,
            _ => r.skip(wt)?,
        }
    }
    Ok((id, exec_id))
}

fn decode_only_id(buf: &[u8]) -> Result<String> {
    let mut r = pb::Reader::new(buf);
    let mut id = String::new();
    while !r.is_eof() {
        let (f, wt) = r.read_tag()?;
        match (f, wt) {
            (1, pb::WIRE_LEN) => id = r.read_string()?,
            _ => r.skip(wt)?,
        }
    }
    Ok(id)
}

fn task_status_to_pb(status: TaskStatus) -> u32 {
    match status {
        TaskStatus::Unknown => 0,
        TaskStatus::Created => 1,
        TaskStatus::Running => 2,
        TaskStatus::Stopped => 3,
        TaskStatus::Paused => 4,
        TaskStatus::Pausing => 5,
    }
}

pub fn encode_state_response(st: &TaskState) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    pb::encode_string(1, &st.id, &mut out);
    pb::encode_string(2, &st.bundle.to_string_lossy(), &mut out);
    pb::encode_u32(3, st.pid, &mut out);
    pb::encode_u32(4, task_status_to_pb(st.status), &mut out);
    pb::encode_string(5, &st.stdin, &mut out);
    pb::encode_string(6, &st.stdout, &mut out);
    pb::encode_string(7, &st.stderr, &mut out);
    pb::encode_bool(8, st.terminal, &mut out);
    pb::encode_u32(9, st.exit_status, &mut out);
    pb::encode_timestamp_ns(10, st.exited_at_unix_ns, &mut out);
    pb::encode_string(11, &st.exec_id, &mut out);
    out
}

pub fn encode_delete_response(exit: &ExitOutcome) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    pb::encode_u32(1, exit.pid, &mut out);
    pb::encode_u32(2, exit.exit_status, &mut out);
    pb::encode_timestamp_ns(3, exit.exited_at_unix_ns, &mut out);
    out
}

pub fn encode_wait_response(exit: &ExitOutcome) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    pb::encode_u32(1, exit.exit_status, &mut out);
    pb::encode_timestamp_ns(2, exit.exited_at_unix_ns, &mut out);
    out
}

pub fn encode_pid_response(pid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    pb::encode_u32(1, pid, &mut out);
    out
}

pub fn encode_pids_response(procs: &[ProcessInfo]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in procs {
        let mut item = Vec::with_capacity(8);
        pb::encode_u32(1, p.pid, &mut item);
        pb::encode_bytes_always(1, &item, &mut out);
    }
    out
}

pub fn encode_connect_response(shim_pid: u32, task_pid: u32, version: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    pb::encode_u32(1, shim_pid, &mut out);
    pb::encode_u32(2, task_pid, &mut out);
    pb::encode_string(3, version, &mut out);
    out
}

pub fn encode_task_exit_event(
    container_id: &str,
    exec_or_id: &str,
    exit: &ExitOutcome,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(container_id.len() + exec_or_id.len() + 32);
    pb::encode_string(1, container_id, &mut out);
    pb::encode_string(2, exec_or_id, &mut out);
    pb::encode_u32(3, exit.pid, &mut out);
    pb::encode_u32(4, exit.exit_status, &mut out);
    pb::encode_timestamp_ns(5, exit.exited_at_unix_ns, &mut out);
    out
}

fn rpc_code_to_grpc(code: RpcCode) -> i32 {
    match code {
        RpcCode::Ok => 0,
        RpcCode::InvalidArgument => 3,
        RpcCode::NotFound => 5,
        RpcCode::AlreadyExists => 6,
        RpcCode::PermissionDenied => 7,
        RpcCode::FailedPrecondition => 9,
        RpcCode::Unimplemented => 12,
        RpcCode::Internal => 13,
    }
}

// ---------------------------------------------------------------------------
// Ephemeral stateless rootfs mount manager (zero unsafe, zero persistent disks)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct MountTracker {
    mounted: Mutex<HashMap<String, Vec<PathBuf>>>,
}

impl MountTracker {
    pub fn mount_rootfs(
        &self,
        container_id: &str,
        bundle: &Path,
        mounts: &[ContainerdMount],
    ) -> Result<()> {
        if mounts.is_empty() {
            return Ok(());
        }
        let default_target = bundle.join("rootfs");
        std::fs::create_dir_all(&default_target).with_context(|| {
            format!(
                "creating ephemeral rootfs mountpoint {}",
                default_target.display()
            )
        })?;

        let mount_bin = find_sys_binary("mount")
            .ok_or_else(|| anyhow::anyhow!("mount binary not found in standard system paths"))?;

        let mut applied: Vec<PathBuf> = Vec::new();
        for m in mounts {
            let target = if m.target.is_empty() {
                default_target.clone()
            } else if Path::new(&m.target).is_absolute() {
                PathBuf::from(&m.target)
            } else {
                default_target.join(&m.target)
            };
            std::fs::create_dir_all(&target)?;

            let mut cmd = Command::new(&mount_bin);
            if !m.mount_type.is_empty() && m.mount_type != "bind" {
                cmd.arg("-t").arg(&m.mount_type);
            }
            if !m.options.is_empty() {
                cmd.arg("-o").arg(m.options.join(","));
            } else if m.mount_type == "bind" {
                cmd.arg("--bind");
            }
            let src = if m.source.is_empty() {
                if m.mount_type.is_empty() {
                    "none"
                } else {
                    m.mount_type.as_str()
                }
            } else {
                m.source.as_str()
            };
            cmd.arg(src).arg(&target);

            let out = cmd
                .output()
                .with_context(|| format!("mounting {} onto {}", m.mount_type, target.display()))?;
            if !out.status.success() {
                // Roll back any mounts already applied for this container.
                for prev in applied.into_iter().rev() {
                    umount_path(&prev);
                }
                let stderr = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "mount -t {} {} {} failed: {}",
                    m.mount_type,
                    src,
                    target.display(),
                    stderr.trim()
                );
            }
            applied.push(target);
        }

        self.mounted
            .lock()
            .unwrap()
            .insert(container_id.to_string(), applied);
        Ok(())
    }

    pub fn unmount_rootfs(&self, container_id: &str) {
        if let Some(paths) = self.mounted.lock().unwrap().remove(container_id) {
            for p in paths.into_iter().rev() {
                umount_path(&p);
            }
        }
    }

    pub fn unmount_all(&self) {
        let mut map = self.mounted.lock().unwrap();
        for (_, paths) in map.drain() {
            for p in paths.into_iter().rev() {
                umount_path(&p);
            }
        }
    }
}

fn find_sys_binary(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn umount_path(target: &Path) {
    let Some(umount_bin) = find_sys_binary("umount") else {
        return;
    };
    let ok = Command::new(&umount_bin)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let _ = Command::new(&umount_bin)
            .arg("-l")
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ---------------------------------------------------------------------------
// Shim context & socket derivation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ShimContext {
    pub namespace: String,
    pub address: String,
    pub publish_binary: String,
}

/// Derive a short Unix socket path (`<state_dir>/<sha256_24>.sock`) guaranteed
/// to stay well below Linux's 108-byte `sun_path` limit.
pub fn derive_shim_socket_path(state_dir: &Path, namespace: &str, sandbox_id: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(namespace.as_bytes());
    h.update(b"/");
    h.update(sandbox_id.as_bytes());
    let hex = format!("{:x}", h.finalize());
    state_dir.join(format!("{}.sock", &hex[..24]))
}

/// Derive the co-located native ZAP Unix socket path (`<state_dir>/<sha256_24>.zap.sock`).
pub fn derive_shim_zap_socket_path(state_dir: &Path, namespace: &str, sandbox_id: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(namespace.as_bytes());
    h.update(b"/");
    h.update(sandbox_id.as_bytes());
    let hex = format!("{:x}", h.finalize());
    state_dir.join(format!("{}.zap.sock", &hex[..24]))
}

/// Resolve the Pod Sandbox ID for grouping all containers in a Pod onto one shim.
///
/// Inspects `<bundle>/config.json` (or `CWD/config.json`) for CRI sandbox annotations;
/// falls back to `container_id` when running standalone or creating the sandbox itself.
pub fn resolve_sandbox_id(bundle: Option<&Path>, container_id: &str) -> String {
    let dir = bundle
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok());
    if let Some(d) = dir {
        let cfg_path = d.join("config.json");
        if let Ok(raw) = std::fs::read(&cfg_path) {
            if let Ok(spec) = serde_json::from_slice::<OciSpec>(&raw) {
                if let Some(sb) = spec
                    .annotations
                    .get(CRI_SANDBOX_ID)
                    .or_else(|| spec.annotations.get(CRIO_SANDBOX_ID))
                {
                    if !sb.is_empty() {
                        return sb.clone();
                    }
                }
            }
        }
    }
    container_id.to_string()
}

/// Parse containerd Runtime v2 CLI flags, supporting BOTH single-dash Go flags
/// (`-namespace`, `-id`, `-address`, `-publish-binary`, `-bundle`, `-socket`, `-debug`, `-v`)
/// and double-dash GNU flags (`--namespace`, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShimCliArgs {
    pub version: bool,
    pub namespace: String,
    pub id: String,
    pub address: String,
    pub publish_binary: String,
    pub bundle: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub debug: bool,
    pub simulate: bool,
    pub command: String,
}

pub fn parse_shim_args<I, S>(args: I) -> Result<ShimCliArgs>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = ShimCliArgs {
        namespace: "k8s.io".to_string(),
        address: "/run/containerd/containerd.sock".to_string(),
        state_dir: PathBuf::from(
            std::env::var("HANZO_VM_SHIM_DIR").unwrap_or_else(|_| "/run/hanzo-vm".to_string()),
        ),
        ..Default::default()
    };

    let mut it = args.into_iter().skip(1).peekable();
    while let Some(raw) = it.next() {
        let arg = raw.as_ref();
        if let Some(stripped) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) {
            let (name, inline_val) = match stripped.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (stripped, None),
            };
            let take_val = |inline: Option<String>,
                            iter: &mut std::iter::Peekable<std::iter::Skip<I::IntoIter>>|
             -> Result<String> {
                if let Some(v) = inline {
                    return Ok(v);
                }
                iter.next()
                    .map(|s| s.as_ref().to_string())
                    .ok_or_else(|| anyhow::anyhow!("missing value for flag -{name}"))
            };
            match name {
                "v" | "version" => out.version = true,
                "debug" => out.debug = true,
                "simulate" => out.simulate = true,
                "namespace" => out.namespace = take_val(inline_val, &mut it)?,
                "id" => out.id = take_val(inline_val, &mut it)?,
                "address" => out.address = take_val(inline_val, &mut it)?,
                "publish-binary" => out.publish_binary = take_val(inline_val, &mut it)?,
                "bundle" => out.bundle = Some(PathBuf::from(take_val(inline_val, &mut it)?)),
                "socket" => out.socket = Some(PathBuf::from(take_val(inline_val, &mut it)?)),
                "state-dir" => out.state_dir = PathBuf::from(take_val(inline_val, &mut it)?),
                // Ignore unknown containerd flags safely (e.g., `-ttrpc-address`).
                _ => {
                    if inline_val.is_none() {
                        if let Some(next) = it.peek() {
                            if !next.as_ref().starts_with('-')
                                && !matches!(next.as_ref(), "start" | "delete" | "serve")
                            {
                                let _ = it.next();
                            }
                        }
                    }
                }
            }
        } else if out.command.is_empty() {
            out.command = arg.to_string();
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ttrpc -> native ZAP TaskService dispatcher & multiplexed Unix server
// ---------------------------------------------------------------------------

pub struct ShimBridge {
    service: Arc<TaskService>,
    mounts: Arc<MountTracker>,
    ctx: ShimContext,
}

impl ShimBridge {
    pub fn new(service: Arc<TaskService>, ctx: ShimContext) -> Self {
        Self {
            service,
            mounts: Arc::new(MountTracker::default()),
            ctx,
        }
    }

    pub fn service(&self) -> &Arc<TaskService> {
        &self.service
    }

    pub fn mounts(&self) -> &Arc<MountTracker> {
        &self.mounts
    }

    pub fn dispatch(&self, req: &TtrpcRequest) -> TtrpcResponse {
        if req.service != TASK_V2_SERVICE && req.service != TASK_V3_SERVICE {
            return TtrpcResponse::err(
                12,
                format!("unsupported ttrpc service '{}'", req.service),
            );
        }
        match req.method.as_str() {
            "State" => self.handle_state(&req.payload),
            "Create" => self.handle_create(&req.payload),
            "Start" => self.handle_start(&req.payload),
            "Delete" => self.handle_delete(&req.payload),
            "Pids" => self.handle_pids(&req.payload),
            "Pause" => self.handle_pause(&req.payload),
            "Resume" => self.handle_resume(&req.payload),
            "Checkpoint" => self.handle_checkpoint(&req.payload),
            "Kill" => self.handle_kill(&req.payload),
            "Exec" => self.handle_exec(&req.payload),
            "ResizePty" => self.handle_resize_pty(&req.payload),
            "CloseIO" => self.handle_close_io(&req.payload),
            "Update" => self.handle_update(&req.payload),
            "Wait" => self.handle_wait(&req.payload),
            "Stats" => self.handle_stats(&req.payload),
            "Connect" => self.handle_connect(&req.payload),
            "Shutdown" => self.handle_shutdown(&req.payload),
            other => TtrpcResponse::err(12, format!("unimplemented method '{other}'")),
        }
    }

    fn map_zap_err(resp: TaskRpcResponse) -> TtrpcResponse {
        let code = rpc_code_to_grpc(resp.code);
        let msg = resp.error.unwrap_or_else(|| format!("{:?}", resp.code));
        TtrpcResponse::err(code, msg)
    }

    fn handle_state(&self, payload: &[u8]) -> TtrpcResponse {
        let (id, exec_id) = match decode_id_exec(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::State { id, exec_id });
        match resp.result {
            Some(TaskRpcResult::State(st)) if resp.code == RpcCode::Ok => {
                TtrpcResponse::ok(encode_state_response(&st))
            }
            _ => Self::map_zap_err(resp),
        }
    }

    fn handle_create(&self, payload: &[u8]) -> TtrpcResponse {
        let req = match CreateTaskPb::decode(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let bundle = PathBuf::from(&req.bundle);
        if let Err(e) = self.mounts.mount_rootfs(&req.id, &bundle, &req.rootfs) {
            return TtrpcResponse::err(13, e.to_string());
        }
        let restore_dir = if req.checkpoint.is_empty() {
            None
        } else {
            Some(PathBuf::from(&req.checkpoint))
        };
        let resp = self.service.dispatch(TaskRpcRequest::Create(CreateParams {
            id: req.id.clone(),
            bundle,
            stdio: StdioSpec {
                stdin: req.stdin,
                stdout: req.stdout,
                stderr: req.stderr,
                terminal: req.terminal,
                cri_log_format: false,
            },
            restore_snapshot_dir: restore_dir,
            restore_checkpoint_path: None,
            sealing_key: None,
        }));
        match resp.result {
            Some(TaskRpcResult::Pid { pid }) if resp.code == RpcCode::Ok => {
                TtrpcResponse::ok(encode_pid_response(pid))
            }
            _ => {
                self.mounts.unmount_rootfs(&req.id);
                Self::map_zap_err(resp)
            }
        }
    }

    fn handle_start(&self, payload: &[u8]) -> TtrpcResponse {
        let (id, exec_id) = match decode_id_exec(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::Start { id, exec_id });
        match resp.result {
            Some(TaskRpcResult::Pid { pid }) if resp.code == RpcCode::Ok => {
                TtrpcResponse::ok(encode_pid_response(pid))
            }
            _ => Self::map_zap_err(resp),
        }
    }

    fn handle_delete(&self, payload: &[u8]) -> TtrpcResponse {
        let (id, exec_id) = match decode_id_exec(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let is_main = exec_id.is_empty();
        let resp = self.service.dispatch(TaskRpcRequest::Delete {
            id: id.clone(),
            exec_id,
        });
        match resp.result {
            Some(TaskRpcResult::Exit(exit)) if resp.code == RpcCode::Ok => {
                if is_main {
                    self.mounts.unmount_rootfs(&id);
                }
                TtrpcResponse::ok(encode_delete_response(&exit))
            }
            _ => Self::map_zap_err(resp),
        }
    }

    fn handle_pids(&self, payload: &[u8]) -> TtrpcResponse {
        let id = match decode_only_id(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::Pids { id });
        match resp.result {
            Some(TaskRpcResult::Pids { processes }) if resp.code == RpcCode::Ok => {
                TtrpcResponse::ok(encode_pids_response(&processes))
            }
            _ => Self::map_zap_err(resp),
        }
    }

    fn handle_pause(&self, payload: &[u8]) -> TtrpcResponse {
        let id = match decode_only_id(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::Pause { id });
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_resume(&self, payload: &[u8]) -> TtrpcResponse {
        let id = match decode_only_id(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::Resume { id });
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_checkpoint(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut path = String::new();
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => path = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }
        let resp = self
            .service
            .dispatch(TaskRpcRequest::Checkpoint(CheckpointParams {
                id,
                checkpoint_dir: PathBuf::from(path),
                owner: self.ctx.namespace.clone(),
                sealing_key: None,
                include_memory: true,
            }));
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_kill(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut exec_id = String::new();
        let mut signal = 15u32;
        let mut all = false;
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => exec_id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((3, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => signal = v as u32,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((4, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => all = v != 0,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }
        let resp = self.service.dispatch(TaskRpcRequest::Kill {
            id,
            exec_id,
            signal,
            all,
        });
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_exec(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut stdin = String::new();
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut terminal = false;
        let mut spec_any = Vec::new();
        let mut exec_id = String::new();
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => stdin = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((3, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => stdout = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((4, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => stderr = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((5, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => terminal = v != 0,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((6, pb::WIRE_LEN)) => match r.read_bytes() {
                    Ok(b) => spec_any = b.to_vec(),
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((7, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => exec_id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }

        let (_, spec_json) = match pb::decode_any(&spec_any) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, format!("invalid exec spec Any: {e}")),
        };
        let proc_spec: OciProcess = match serde_json::from_slice(&spec_json) {
            Ok(p) => p,
            Err(e) => return TtrpcResponse::err(3, format!("invalid OCI Process JSON in Exec: {e}")),
        };
        let mut env = HashMap::new();
        for entry in &proc_spec.env {
            if let Some((k, v)) = entry.split_once('=') {
                env.insert(k.to_string(), v.to_string());
            }
        }
        let cwd = if proc_spec.cwd.is_empty() {
            None
        } else {
            Some(proc_spec.cwd)
        };
        let resp = self.service.dispatch(TaskRpcRequest::Exec(ExecParams {
            container_id: id,
            exec_id,
            args: proc_spec.args,
            env,
            cwd,
            stdio: StdioSpec {
                stdin,
                stdout,
                stderr,
                terminal: terminal || proc_spec.terminal,
                cri_log_format: false,
            },
        }));
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_resize_pty(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut exec_id = String::new();
        let mut width = 0u32;
        let mut height = 0u32;
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => exec_id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((3, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => width = v as u32,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((4, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => height = v as u32,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }
        let resp = self.service.dispatch(TaskRpcRequest::ResizePty {
            id,
            exec_id,
            width,
            height,
        });
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_close_io(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut exec_id = String::new();
        let mut stdin = false;
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => exec_id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((3, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => stdin = v != 0,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }
        let resp = self
            .service
            .dispatch(TaskRpcRequest::CloseIO { id, exec_id, stdin });
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_update(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut res_any = Vec::new();
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_LEN)) => match r.read_bytes() {
                    Ok(b) => res_any = b.to_vec(),
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }

        let mut cpus = None;
        let mut memory_mb = None;
        if let Ok((_, raw)) = pb::decode_any(&res_any) {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                if let Some(quota) = val.pointer("/cpu/quota").and_then(|v| v.as_i64()) {
                    if quota > 0 {
                        let period = val
                            .pointer("/cpu/period")
                            .and_then(|v| v.as_u64())
                            .filter(|&p| p > 0)
                            .unwrap_or(100_000);
                        cpus = Some((quota as u64).div_ceil(period).max(1) as usize);
                    }
                }
                if let Some(limit) = val.pointer("/memory/limit").and_then(|v| v.as_i64()) {
                    if limit > 0 {
                        memory_mb = Some((limit as u64).div_ceil(1024 * 1024).max(128));
                    }
                }
            }
        }

        let resp = self
            .service
            .dispatch(TaskRpcRequest::Update(UpdateResourcesParams {
                id,
                cpus,
                memory_mb,
            }));
        if resp.code == RpcCode::Ok {
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn handle_wait(&self, payload: &[u8]) -> TtrpcResponse {
        let (id, exec_id) = match decode_id_exec(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        match self.service.runtime().wait_blocking(&id, &exec_id) {
            Ok(exit) => {
                self.publish_exit_event(&id, &exec_id, &exit);
                TtrpcResponse::ok(encode_wait_response(&exit))
            }
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("not found") { 5 } else { 13 };
                TtrpcResponse::err(code, msg)
            }
        }
    }

    fn handle_stats(&self, payload: &[u8]) -> TtrpcResponse {
        let id = match decode_only_id(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let resp = self.service.dispatch(TaskRpcRequest::Stats { id });
        match resp.result {
            Some(TaskRpcResult::Stats(stats)) if resp.code == RpcCode::Ok => {
                let json = serde_json::to_vec(&stats).unwrap_or_default();
                let mut out = Vec::with_capacity(json.len() + 64);
                pb::encode_any(1, "hanzo.ai/hanzo-vm.ContainerStats", &json, &mut out);
                TtrpcResponse::ok(out)
            }
            _ => Self::map_zap_err(resp),
        }
    }

    fn handle_connect(&self, payload: &[u8]) -> TtrpcResponse {
        let id = match decode_only_id(payload) {
            Ok(v) => v,
            Err(e) => return TtrpcResponse::err(3, e.to_string()),
        };
        let task_pid = match self.service.dispatch(TaskRpcRequest::Connect { id }) {
            TaskRpcResponse {
                code: RpcCode::Ok,
                result: Some(TaskRpcResult::Connect { task_pid, .. }),
                ..
            } => task_pid,
            _ => 0,
        };
        TtrpcResponse::ok(encode_connect_response(
            std::process::id(),
            task_pid,
            "2",
        ))
    }

    fn handle_shutdown(&self, payload: &[u8]) -> TtrpcResponse {
        let mut r = pb::Reader::new(payload);
        let mut id = String::new();
        let mut now = false;
        while !r.is_eof() {
            match r.read_tag() {
                Ok((1, pb::WIRE_LEN)) => match r.read_string() {
                    Ok(s) => id = s,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((2, pb::WIRE_VARINT)) => match r.read_varint() {
                    Ok(v) => now = v != 0,
                    Err(e) => return TtrpcResponse::err(3, e.to_string()),
                },
                Ok((_, wt)) => {
                    if let Err(e) = r.skip(wt) {
                        return TtrpcResponse::err(3, e.to_string());
                    }
                }
                Err(e) => return TtrpcResponse::err(3, e.to_string()),
            }
        }
        let resp = self.service.dispatch(TaskRpcRequest::Shutdown { id, now });
        if resp.code == RpcCode::Ok {
            self.mounts.unmount_all();
            TtrpcResponse::ok(Vec::new())
        } else {
            Self::map_zap_err(resp)
        }
    }

    fn publish_exit_event(&self, container_id: &str, exec_id: &str, exit: &ExitOutcome) {
        if self.ctx.publish_binary.is_empty() || self.ctx.address.is_empty() {
            return;
        }
        let bin = self.ctx.publish_binary.clone();
        let addr = self.ctx.address.clone();
        let ns = self.ctx.namespace.clone();
        let target_id = if exec_id.is_empty() {
            container_id.to_string()
        } else {
            exec_id.to_string()
        };
        let event_bytes = encode_task_exit_event(container_id, &target_id, exit);
        let _ = std::thread::Builder::new()
            .name("hc-ttrpc-pub".into())
            .spawn(move || {
                if let Ok(mut child) = Command::new(&bin)
                    .args([
                        "--address",
                        &addr,
                        "publish",
                        "--topic",
                        "/tasks/exit",
                        "--namespace",
                        &ns,
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&event_bytes);
                    }
                    let _ = child.wait();
                }
            });
    }
}

/// Serve multiplexed containerd `ttrpc` v1 over a Unix socket until `Shutdown`.
pub fn serve_ttrpc_listener(listener: UnixListener, bridge: Arc<ShimBridge>) -> Result<()> {
    listener
        .set_nonblocking(true)
        .context("setting ttrpc UnixListener nonblocking")?;

    loop {
        if bridge.service().runtime().is_shutdown() {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let b = Arc::clone(&bridge);
                let _ = std::thread::Builder::new()
                    .name("hc-ttrpc-conn".into())
                    .spawn(move || serve_ttrpc_connection(stream, b));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    }
    bridge.mounts().unmount_all();
    Ok(())
}

/// Serve BOTH the upstream containerd `ttrpc` socket AND a co-located native ZAP
/// socket (`zap+unix://`) backed by the same `TaskService` until `Shutdown`.
pub fn serve_dual_shim(
    ttrpc_sock: &Path,
    zap_sock: Option<&Path>,
    bridge: Arc<ShimBridge>,
) -> Result<()> {
    let ttrpc_listener = bind_unix_socket(ttrpc_sock)?;
    let zap_thread = if let Some(zs) = zap_sock {
        let zap_listener = bind_unix_socket(zs)?;
        let svc = Arc::clone(bridge.service());
        let zs_owned = zs.to_path_buf();
        tracing::info!(
            "hanzo-vm shim native ZAP listener on {}",
            format_zap_unix_address(&zs_owned)
        );
        Some((
            zs_owned,
            std::thread::Builder::new()
                .name("hc-shim-zap".into())
                .spawn(move || serve_zap_unix_listener(zap_listener, svc))?,
        ))
    } else {
        None
    };

    tracing::info!("hanzo-vm containerd v2 ttrpc shim listening on unix://{}", ttrpc_sock.display());
    let res = serve_ttrpc_listener(ttrpc_listener, bridge);
    let _ = std::fs::remove_file(ttrpc_sock);
    if let Some((zs, handle)) = zap_thread {
        let _ = std::fs::remove_file(&zs);
        let _ = handle.join();
    }
    res
}

fn serve_ttrpc_connection(mut reader: UnixStream, bridge: Arc<ShimBridge>) {
    let Ok(writer_stream) = reader.try_clone() else {
        return;
    };
    let writer = Arc::new(Mutex::new(writer_stream));

    loop {
        if bridge.service().runtime().is_shutdown() {
            break;
        }
        let frame = match read_ttrpc_frame(&mut reader) {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => break,
        };
        let (stream_id, msg_type, payload) = frame;
        if msg_type != TTRPC_MSG_REQUEST {
            continue;
        }
        let req = match TtrpcRequest::decode(&payload) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = TtrpcResponse::err(3, format!("invalid ttrpc Request: {e}"));
                if let Ok(mut w) = writer.lock() {
                    let _ = write_ttrpc_frame(&mut *w, stream_id, TTRPC_MSG_RESPONSE, &err_resp.encode());
                }
                continue;
            }
        };

        // Dispatch every ttrpc stream on its own thread so blocking `Wait` calls
        // never head-of-line block concurrent `State`, `Kill`, `Exec`, or `Delete`.
        let b = Arc::clone(&bridge);
        let w = Arc::clone(&writer);
        let _ = std::thread::Builder::new()
            .name(format!("hc-ttrpc-{stream_id}"))
            .spawn(move || {
                let resp = b.dispatch(&req);
                let encoded = resp.encode();
                if let Ok(mut guard) = w.lock() {
                    let _ = write_ttrpc_frame(&mut *guard, stream_id, TTRPC_MSG_RESPONSE, &encoded);
                }
            });
    }
}

/// Wait up to `timeout` for a Unix socket to accept connections (used by `start`).
pub fn wait_for_unix_socket(sock: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(sock).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    bail!(
        "timed out waiting for shim socket {} to accept connections",
        sock.display()
    );
}

/// Minimal synchronous ttrpc v1 client over Unix socket (used by `delete` & integration tests).
pub struct TtrpcClient {
    stream: UnixStream,
    next_stream_id: u32,
}

impl TtrpcClient {
    pub fn connect(sock: &Path) -> Result<Self> {
        let stream = UnixStream::connect(sock)
            .with_context(|| format!("connecting to ttrpc shim socket {}", sock.display()))?;
        Ok(Self {
            stream,
            next_stream_id: 1,
        })
    }

    pub fn call(&mut self, service: &str, method: &str, payload: Vec<u8>) -> Result<TtrpcResponse> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(2);
        let req = TtrpcRequest {
            service: service.to_string(),
            method: method.to_string(),
            payload,
            timeout_nano: 0,
            metadata: Vec::new(),
        };
        write_ttrpc_frame(&mut self.stream, stream_id, TTRPC_MSG_REQUEST, &req.encode())?;
        loop {
            let Some((got_id, msg_type, resp_bytes)) = read_ttrpc_frame(&mut self.stream)? else {
                bail!("EOF waiting for ttrpc response on stream {stream_id}");
            };
            if msg_type == TTRPC_MSG_RESPONSE && got_id == stream_id {
                return TtrpcResponse::decode(&resp_bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oci::{OciLinux, OciNamespace, OciRoot, OciUser, CRI_CONTAINER_TYPE};
    use crate::protocol::ZapUnixClient;
    use crate::runtime::{RuntimeConfig, RuntimeManager};
    use crate::VmAssets;
    use std::collections::BTreeMap;

    fn make_bundle(dir: &Path, role: &str, sandbox_id: &str) {
        std::fs::create_dir_all(dir.join("rootfs")).unwrap();
        let mut annotations = BTreeMap::new();
        annotations.insert(CRI_CONTAINER_TYPE.to_string(), role.to_string());
        annotations.insert(CRI_SANDBOX_ID.to_string(), sandbox_id.to_string());
        let spec = OciSpec {
            oci_version: "1.0.2".into(),
            process: Some(OciProcess {
                terminal: false,
                user: OciUser {
                    uid: 1000,
                    gid: 1000,
                    additional_gids: vec![],
                },
                args: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                env: vec!["PATH=/usr/bin:/bin".into()],
                cwd: "/".into(),
                capabilities: None,
                rlimits: vec![],
                no_new_privileges: true,
                oom_score_adj: None,
            }),
            root: Some(OciRoot {
                path: "rootfs".into(),
                readonly: true,
            }),
            hostname: Some("pod-test".into()),
            mounts: vec![],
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
                        path: None,
                    },
                    OciNamespace {
                        ns_type: "mount".into(),
                        path: None,
                    },
                ],
                resources: None,
                devices: vec![],
                seccomp: None,
                ..Default::default()
            }),
            annotations,
        };
        std::fs::write(
            dir.join("config.json"),
            serde_json::to_vec_pretty(&spec).unwrap(),
        )
        .unwrap();
    }

    fn encode_create_req(id: &str, bundle: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        pb::encode_string(1, id, &mut out);
        pb::encode_string(2, &bundle.to_string_lossy(), &mut out);
        out
    }

    fn encode_id_exec_req(id: &str, exec_id: &str) -> Vec<u8> {
        let mut out = Vec::new();
        pb::encode_string(1, id, &mut out);
        pb::encode_string(2, exec_id, &mut out);
        out
    }

    fn decode_first_u32(buf: &[u8]) -> u32 {
        let mut r = pb::Reader::new(buf);
        while !r.is_eof() {
            let (f, wt) = r.read_tag().unwrap();
            if f == 1 && wt == pb::WIRE_VARINT {
                return r.read_varint().unwrap() as u32;
            }
            r.skip(wt).unwrap();
        }
        0
    }

    #[test]
    fn parses_containerd_single_and_double_dash_flags() {
        let parsed = parse_shim_args([
            "containerd-shim-hanzo-vm-v2",
            "-namespace",
            "k8s.io",
            "-id",
            "pod-123",
            "-address",
            "/run/k3s/containerd/containerd.sock",
            "-publish-binary",
            "/bin/k3s",
            "-bundle=/tmp/b1",
            "-debug",
            "start",
        ])
        .unwrap();
        assert_eq!(parsed.namespace, "k8s.io");
        assert_eq!(parsed.id, "pod-123");
        assert_eq!(parsed.address, "/run/k3s/containerd/containerd.sock");
        assert_eq!(parsed.publish_binary, "/bin/k3s");
        assert_eq!(parsed.bundle, Some(PathBuf::from("/tmp/b1")));
        assert!(parsed.debug);
        assert_eq!(parsed.command, "start");
    }

    #[test]
    fn groups_workload_containers_by_cri_sandbox_id() {
        let tmp = tempfile::tempdir().unwrap();
        let b = tmp.path().join("workload");
        make_bundle(&b, "container", "sandbox-abc");
        assert_eq!(resolve_sandbox_id(Some(&b), "workload-1"), "sandbox-abc");
        assert_eq!(resolve_sandbox_id(None, "standalone-1"), "standalone-1");
    }

    #[test]
    fn sandbox_scoped_cri_mounts_are_strictly_isolated() {
        use crate::oci::{OciMount, SecurityPolicy, VmPlan};
        let tmp = tempfile::tempdir().unwrap();
        let b = tmp.path().join("wl");
        std::fs::create_dir_all(b.join("rootfs")).unwrap();

        let make_spec = |source: &str, dest: &str| {
            let mut annotations = BTreeMap::new();
            annotations.insert(CRI_CONTAINER_TYPE.to_string(), "container".to_string());
            annotations.insert(CRI_SANDBOX_ID.to_string(), "sb-own-123".to_string());
            OciSpec {
                oci_version: "1.0.2".into(),
                process: Some(OciProcess {
                    args: vec!["/bin/true".into()],
                    ..Default::default()
                }),
                root: Some(OciRoot {
                    path: "rootfs".into(),
                    readonly: true,
                }),
                mounts: vec![OciMount {
                    destination: dest.into(),
                    mount_type: "bind".into(),
                    source: source.into(),
                    options: vec!["rbind".into(), "ro".into()],
                }],
                linux: Some(OciLinux {
                    namespaces: vec![
                        OciNamespace { ns_type: "pid".into(), path: None },
                        OciNamespace { ns_type: "ipc".into(), path: None },
                    ],
                    ..Default::default()
                }),
                annotations,
                ..Default::default()
            }
        };

        let policy = SecurityPolicy::hip1146_strict();
        // Own sandbox resolv.conf & shm are allowed.
        for (src, dst) in [
            ("/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/resolv.conf", "/etc/resolv.conf"),
            ("/var/lib/hanzo/k3s/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/shm", "/dev/shm"),
        ] {
            let spec = make_spec(src, dst);
            let raw = serde_json::to_vec(&spec).unwrap();
            assert!(VmPlan::from_oci_spec("c1", &b, &spec, &raw, &policy).is_ok(), "expected allow for {src}");
        }
        // Cross-sandbox or containerd.sock MUST be rejected fail-closed.
        for src in [
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/other-pod-999/resolv.conf",
            "/run/k3s/containerd/containerd.sock",
            "/run/k3s/containerd/io.containerd.grpc.v1.cri/sandboxes/sb-own-123/config.json",
        ] {
            let spec = make_spec(src, "/etc/resolv.conf");
            let raw = serde_json::to_vec(&spec).unwrap();
            assert!(VmPlan::from_oci_spec("c1", &b, &spec, &raw, &policy).is_err(), "expected deny for {src}");
        }
    }

    #[test]
    fn ttrpc_request_response_and_mount_roundtrip() {
        let req = TtrpcRequest {
            service: TASK_V2_SERVICE.into(),
            method: "Create".into(),
            payload: vec![1, 2, 3, 4],
            timeout_nano: 5_000_000,
            metadata: vec![("k".into(), "v".into())],
        };
        let dec = TtrpcRequest::decode(&req.encode()).unwrap();
        assert_eq!(dec, req);

        let m = ContainerdMount {
            mount_type: "overlay".into(),
            source: "overlay".into(),
            target: "".into(),
            options: vec!["lowerdir=/a".into(), "upperdir=/b".into()],
        };
        let m_dec = ContainerdMount::decode(&m.encode()).unwrap();
        assert_eq!(m_dec, m);

        let resp = TtrpcResponse::err(5, "not found");
        let r_dec = TtrpcResponse::decode(&resp.encode()).unwrap();
        assert_eq!(r_dec, resp);
    }

    #[test]
    fn end_to_end_multiplexed_ttrpc_and_colocated_zap_pod_lifecycle() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("Image");
        let rootfs_img = tmp.path().join("rootfs.ext4");
        std::fs::write(&kernel, vec![0x11u8; 4096]).unwrap();
        std::fs::write(&rootfs_img, vec![0x22u8; 4096]).unwrap();

        let sb_bundle = tmp.path().join("sb-bundle");
        let app_bundle = tmp.path().join("app-bundle");
        make_bundle(&sb_bundle, "sandbox", "sb-pod-1");
        make_bundle(&app_bundle, "container", "sb-pod-1");

        let cfg = RuntimeConfig {
            assets: VmAssets {
                kernel_path: kernel,
                rootfs_image_path: rootfs_img,
                initrd_path: None,
                nbd_uri: None,
                verbose_console: false,
            },
            digest_cache_path: None,
            ..Default::default()
        };
        let rt = Arc::new(RuntimeManager::simulated(cfg));
        let svc = Arc::new(TaskService::with_state_dir(rt, tmp.path().to_path_buf()));
        let bridge = Arc::new(ShimBridge::new(
            svc,
            ShimContext {
                namespace: "k8s.io".into(),
                address: String::new(),
                publish_binary: String::new(),
            },
        ));

        let ttrpc_sock = derive_shim_socket_path(tmp.path(), "k8s.io", "sb-pod-1");
        let zap_sock = derive_shim_zap_socket_path(tmp.path(), "k8s.io", "sb-pod-1");
        let t_sock = ttrpc_sock.clone();
        let z_sock = zap_sock.clone();
        let b_srv = Arc::clone(&bridge);
        let server = std::thread::spawn(move || {
            serve_dual_shim(&t_sock, Some(&z_sock), b_srv).unwrap();
        });

        wait_for_unix_socket(&ttrpc_sock, Duration::from_secs(3)).unwrap();
        wait_for_unix_socket(&zap_sock, Duration::from_secs(3)).unwrap();

        let mut client = TtrpcClient::connect(&ttrpc_sock).unwrap();

        // 1. Connect
        let conn = client
            .call(TASK_V2_SERVICE, "Connect", encode_id_exec_req("sb-pod-1", ""))
            .unwrap();
        assert!(conn.status.is_none());
        assert_eq!(decode_first_u32(&conn.payload), std::process::id());

        // 2. Create + Start sandbox
        let r = client
            .call(TASK_V2_SERVICE, "Create", encode_create_req("sb-pod-1", &sb_bundle))
            .unwrap();
        assert!(r.status.is_none(), "{:?}", r.status);
        let r = client
            .call(TASK_V2_SERVICE, "Start", encode_id_exec_req("sb-pod-1", ""))
            .unwrap();
        assert!(r.status.is_none(), "{:?}", r.status);
        assert!(decode_first_u32(&r.payload) > 0);

        // 3. Create + Start workload container inside the same sandbox
        let r = client
            .call(TASK_V2_SERVICE, "Create", encode_create_req("app-1", &app_bundle))
            .unwrap();
        assert!(r.status.is_none(), "{:?}", r.status);
        let r = client
            .call(TASK_V2_SERVICE, "Start", encode_id_exec_req("app-1", ""))
            .unwrap();
        assert!(r.status.is_none(), "{:?}", r.status);

        // 4. Verify co-located native ZAP socket sees the exact same running container!
        let mut zap_client = ZapUnixClient::connect(&zap_sock).unwrap();
        let zap_state = zap_client
            .call(&TaskRpcRequest::State {
                id: "app-1".into(),
                exec_id: String::new(),
            })
            .unwrap();
        assert_eq!(zap_state.code, RpcCode::Ok);

        // 5. Prove multiplexed non-blocking Wait: open a single multiplexed socket,
        //    send Wait(app-1) on stream 1, then State(app-1) + Kill(app-1) on streams 3 & 5!
        let mut mux_stream = UnixStream::connect(&ttrpc_sock).unwrap();
        let wait_req = TtrpcRequest {
            service: TASK_V2_SERVICE.into(),
            method: "Wait".into(),
            payload: encode_id_exec_req("app-1", ""),
            timeout_nano: 0,
            metadata: vec![],
        };
        write_ttrpc_frame(&mut mux_stream, 1, TTRPC_MSG_REQUEST, &wait_req.encode()).unwrap();

        let state_req = TtrpcRequest {
            service: TASK_V2_SERVICE.into(),
            method: "State".into(),
            payload: encode_id_exec_req("app-1", ""),
            timeout_nano: 0,
            metadata: vec![],
        };
        write_ttrpc_frame(&mut mux_stream, 3, TTRPC_MSG_REQUEST, &state_req.encode()).unwrap();

        // Stream 3 (State) MUST return while Stream 1 (Wait) is still blocked!
        let (sid, mtype, body) = read_ttrpc_frame(&mut mux_stream).unwrap().unwrap();
        assert_eq!(mtype, TTRPC_MSG_RESPONSE);
        assert_eq!(sid, 3, "State on stream 3 must not be blocked by Wait on stream 1");
        let st_resp = TtrpcResponse::decode(&body).unwrap();
        assert!(st_resp.status.is_none());

        // Now send Kill(app-1, SIGKILL) on stream 5; both stream 5 and stream 1 must complete!
        let mut kill_payload = Vec::new();
        pb::encode_string(1, "app-1", &mut kill_payload);
        pb::encode_u32(3, 9, &mut kill_payload);
        let kill_req = TtrpcRequest {
            service: TASK_V2_SERVICE.into(),
            method: "Kill".into(),
            payload: kill_payload,
            timeout_nano: 0,
            metadata: vec![],
        };
        write_ttrpc_frame(&mut mux_stream, 5, TTRPC_MSG_REQUEST, &kill_req.encode()).unwrap();

        let mut seen = Vec::new();
        for _ in 0..2 {
            let (sid, _, body) = read_ttrpc_frame(&mut mux_stream).unwrap().unwrap();
            let resp = TtrpcResponse::decode(&body).unwrap();
            assert!(resp.status.is_none(), "stream {sid} err: {:?}", resp.status);
            seen.push(sid);
        }
        seen.sort();
        assert_eq!(seen, vec![1, 5]);
        drop(mux_stream);

        // 6. Delete workload -> Kill + Delete sandbox -> Shutdown
        let del_app = client
            .call(TASK_V2_SERVICE, "Delete", encode_id_exec_req("app-1", ""))
            .unwrap();
        assert!(del_app.status.is_none(), "{:?}", del_app.status);

        let mut kill_sb = Vec::new();
        pb::encode_string(1, "sb-pod-1", &mut kill_sb);
        pb::encode_u32(3, 9, &mut kill_sb);
        let _ = client.call(TASK_V2_SERVICE, "Kill", kill_sb).unwrap();
        let del_sb = client
            .call(TASK_V2_SERVICE, "Delete", encode_id_exec_req("sb-pod-1", ""))
            .unwrap();
        assert!(del_sb.status.is_none(), "{:?}", del_sb.status);

        let mut shut = Vec::new();
        pb::encode_string(1, "sb-pod-1", &mut shut);
        pb::encode_bool(2, true, &mut shut);
        let sh_resp = client.call(TASK_V2_SERVICE, "Shutdown", shut).unwrap();
        assert!(sh_resp.status.is_none(), "{:?}", sh_resp.status);

        server.join().unwrap();
    }
}
