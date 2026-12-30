//! Canonical Zero-Copy Application Protocol (`ZAP\0` v2) views, builders,
//! and RFC 6455 Binary WebSocket (`OP_BIN = 0x2`) framing (via `hanzoai/zap`).
//!
//! Byte-identical with `lux/zap` (`zap.go` & `builder.go`):
//! - 16-byte header: `[b"ZAP\0"][version: u16 LE = 2][flags: u16 LE][root_offset: u32 LE][size: u32 LE]`
//! - 8-byte aligned fixed root struct slots with inline scalars and relative
//!   `{rel_offset: u32 LE, len: u32 LE}` variable pointers into the same contiguous buffer.
//! - Zero HTTP verbs, zero URLs, zero headers, zero JSON, zero base64, and zero
//!   intermediate struct serialization/deserialization: message buffers ARE the in-memory views.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, Read, Write};

use crate::frame::{self, ZAP_HEADER_SIZE};

pub use zap::ws::{
    accept as ws_server_accept, accept_key as ws_accept_key,
    connect_handshake as ws_client_handshake, write_client_bin as ws_write_client_bin,
    write_server_bin as ws_write_server_bin, write_server_frame as ws_write_server_frame, WsEvent,
    OP_BIN as WS_OP_BIN, OP_CLOSE as WS_OP_CLOSE, OP_CONT as WS_OP_CONT, OP_PING as WS_OP_PING,
    OP_PONG as WS_OP_PONG, OP_TEXT as WS_OP_TEXT,
};

/// Canonical 4-byte ZAP magic (`lux/zap/zap.go`).
pub const MAGIC: [u8; 4] = *b"ZAP\0";
/// Canonical ZAP header byte length.
pub const HEADER_SIZE: usize = 16;
/// ZAP v1 header version.
pub const VERSION_1: u16 = 1;
/// ZAP v2 header version (`lux/zap/zap.go` `Version2`, discriminator at `root + 0`).
pub const VERSION_2: u16 = 2;
/// Data segment alignment (`lux/zap/zap.go`).
pub const ALIGNMENT: usize = 8;

/// High byte of `flags` identifying native zero-copy ZAP RPC frames
/// (distinct from `200` router envelopes).
pub const KIND_NATIVE_RPC: u8 = 0x80;
pub const FLAGS_NATIVE_RPC: u16 = (KIND_NATIVE_RPC as u16) << 8;

/// Maximum permitted native ZAP control message size (64 MiB).
pub const MAX_CONTROL_SIZE: usize = 64 << 20;

// --- Native zero-copy ZAP VM control opcodes (`root + 0` discriminator) ---

pub const OP_PING_REQ: u8 = 0x01;
pub const OP_PING_RESP: u8 = 0x02;
pub const OP_EXEC_REQ: u8 = 0x03;
pub const OP_EXEC_RESP: u8 = 0x04;
pub const OP_SPAWN_REQ: u8 = 0x05;
pub const OP_SPAWN_RESP: u8 = 0x06;
pub const OP_WAIT_REQ: u8 = 0x07;
pub const OP_WAIT_RESP: u8 = 0x08;
pub const OP_KILL_REQ: u8 = 0x09;
pub const OP_KILL_RESP: u8 = 0x0A;
pub const OP_ERR_RESP: u8 = 0x0D;
pub const OP_SHUTDOWN_REQ: u8 = 0x0E;
pub const OP_SHUTDOWN_RESP: u8 = 0x0F;
pub const OP_PAUSE_REQ: u8 = 0x10;
pub const OP_RESUME_REQ: u8 = 0x11;
pub const OP_SNAPSHOT_REQ: u8 = 0x12;
pub const OP_CHECKPOINT_REQ: u8 = 0x13;
pub const OP_ACK_RESP: u8 = 0x1F;

// --- Native VM state & capability bitmask constants ---

pub const VM_STATE_STOPPED: u8 = 0;
pub const VM_STATE_RUNNING: u8 = 1;
pub const VM_STATE_PAUSED: u8 = 2;
pub const VM_STATE_ERROR: u8 = 3;
pub const VM_STATE_UNKNOWN: u8 = 255;

pub const VM_CAP_HEALTHY: u16 = 1 << 0;
pub const VM_CAP_CAN_PAUSE: u16 = 1 << 1;
pub const VM_CAP_CAN_RESUME: u16 = 1 << 2;

#[inline]
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[inline]
const fn align8(n: usize) -> usize {
    (n + (ALIGNMENT - 1)) & !(ALIGNMENT - 1)
}

/// Zero-copy view over a validated `ZAP\0` v2 message buffer (`0` allocations).
#[derive(Debug, Clone, Copy)]
pub struct ZapMessage<'a> {
    data: &'a [u8],
    root_off: usize,
    flags: u16,
}

impl<'a> ZapMessage<'a> {
    /// Validate a `ZAP\0` v2 message in place without copying (`lux/zap.ParseHeader`).
    #[inline]
    pub fn parse(buf: &'a [u8]) -> io::Result<Self> {
        if buf.len() < HEADER_SIZE {
            return Err(invalid("zap: buffer smaller than 16-byte header"));
        }
        if buf[0..4] != MAGIC {
            return Err(invalid("zap: invalid magic (expected ZAP\\0)"));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VERSION_2 {
            return Err(invalid("zap: unsupported version (expected v2)"));
        }
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        if (flags >> 8) as u8 != KIND_NATIVE_RPC {
            return Err(invalid("zap: non-native frame kind rejected"));
        }
        let root_off = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let size = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        if size < HEADER_SIZE + 8 || size > buf.len() {
            return Err(invalid("zap: invalid declared message size"));
        }
        if root_off < HEADER_SIZE || (root_off & 7) != 0 || root_off + 8 > size {
            return Err(invalid("zap: invalid root object offset"));
        }
        Ok(Self {
            data: &buf[..size],
            root_off,
            flags,
        })
    }

    #[inline]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    #[inline]
    pub fn flags(&self) -> u16 {
        self.flags
    }

    #[inline]
    pub fn root(&self) -> ZapObject<'a> {
        ZapObject {
            data: self.data,
            off: self.root_off,
        }
    }

    /// Common `root + 0` RPC opcode discriminator.
    #[inline]
    pub fn op(&self) -> u8 {
        self.root().u8_at(0)
    }

    /// Common `root + 1` sub-field (`ok`, `state`, `exited`, `nonblocking`).
    #[inline]
    pub fn sub(&self) -> u8 {
        self.root().u8_at(1)
    }

    /// Common `root + 2` 16-bit code/capability field.
    #[inline]
    pub fn code(&self) -> u16 {
        self.root().u16_at(2)
    }

    /// Common `root + 4` 32-bit request correlation ID.
    #[inline]
    pub fn req_id(&self) -> u32 {
        self.root().u32_at(4)
    }
}

/// Zero-copy view into an 8-byte aligned ZAP struct (`lux/zap.Object`).
#[derive(Debug, Clone, Copy)]
pub struct ZapObject<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> ZapObject<'a> {
    #[inline]
    pub fn u8_at(&self, field_off: usize) -> u8 {
        let pos = self.off.saturating_add(field_off);
        self.data.get(pos).copied().unwrap_or(0)
    }

    #[inline]
    pub fn u16_at(&self, field_off: usize) -> u16 {
        let pos = self.off.saturating_add(field_off);
        let Some(s) = self.data.get(pos..pos + 2) else {
            return 0;
        };
        u16::from_le_bytes([s[0], s[1]])
    }

    #[inline]
    pub fn u32_at(&self, field_off: usize) -> u32 {
        let pos = self.off.saturating_add(field_off);
        let Some(s) = self.data.get(pos..pos + 4) else {
            return 0;
        };
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    #[inline]
    pub fn i32_at(&self, field_off: usize) -> i32 {
        self.u32_at(field_off) as i32
    }

    #[inline]
    pub fn u64_at(&self, field_off: usize) -> u64 {
        let pos = self.off.saturating_add(field_off);
        let Some(s) = self.data.get(pos..pos + 8) else {
            return 0;
        };
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    /// Zero-copy variable byte slice at `field_off` (`{rel_offset: u32 LE, len: u32 LE}`).
    #[inline]
    pub fn bytes_at(&self, field_off: usize) -> io::Result<&'a [u8]> {
        let pos = self
            .off
            .checked_add(field_off)
            .ok_or_else(|| invalid("zap: field offset overflow"))?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| invalid("zap: bytes slot out of bounds"))?;
        let rel = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) as usize;
        let len = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        if rel == 0 {
            if len != 0 {
                return Err(invalid("zap: null pointer with non-zero length"));
            }
            return Ok(&[]);
        }
        let abs = pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: bytes pointer overflow"))?;
        let end = abs
            .checked_add(len)
            .ok_or_else(|| invalid("zap: bytes length overflow"))?;
        if abs < HEADER_SIZE || end > self.data.len() {
            return Err(invalid("zap: bytes slice out of bounds"));
        }
        Ok(&self.data[abs..end])
    }

    /// Zero-copy UTF-8 `&str` slice at `field_off` (`0` allocations).
    #[inline]
    pub fn text_at(&self, field_off: usize) -> io::Result<&'a str> {
        std::str::from_utf8(self.bytes_at(field_off)?)
            .map_err(|_| invalid("zap: invalid UTF-8 in text slot"))
    }

    /// Zero-copy list of UTF-8 strings at `field_off` (`ListStride` with `minStride = 8`).
    #[inline]
    pub fn text_list_at(&self, field_off: usize) -> io::Result<ZapTextList<'a>> {
        let pos = self
            .off
            .checked_add(field_off)
            .ok_or_else(|| invalid("zap: list slot overflow"))?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| invalid("zap: list slot out of bounds"))?;
        let rel = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) as usize;
        let count = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        if rel == 0 {
            if count != 0 {
                return Err(invalid("zap: null list with non-zero count"));
            }
            return Ok(ZapTextList {
                data: self.data,
                table_off: HEADER_SIZE,
                count: 0,
            });
        }
        let table_off = pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: list offset overflow"))?;
        let table_bytes = count
            .checked_mul(8)
            .ok_or_else(|| invalid("zap: list stride overflow"))?;
        let table_end = table_off
            .checked_add(table_bytes)
            .ok_or_else(|| invalid("zap: list table end overflow"))?;
        if table_off < HEADER_SIZE || (table_off & 7) != 0 || table_end > self.data.len() {
            return Err(invalid("zap: list descriptor table out of bounds"));
        }
        Ok(ZapTextList {
            data: self.data,
            table_off,
            count,
        })
    }
}

/// Zero-copy view over a `ZAP\0` list of text slices (`0` `Vec<String>` allocations).
#[derive(Debug, Clone, Copy)]
pub struct ZapTextList<'a> {
    data: &'a [u8],
    table_off: usize,
    count: usize,
}

impl<'a> ZapTextList<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn get(&self, index: usize) -> io::Result<&'a str> {
        if index >= self.count {
            return Err(invalid("zap: list index out of bounds"));
        }
        let desc_pos = self.table_off + index * 8;
        let desc = &self.data[desc_pos..desc_pos + 8];
        let rel = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]) as usize;
        let len = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]) as usize;
        if rel == 0 {
            if len != 0 {
                return Err(invalid("zap: null list element with non-zero len"));
            }
            return Ok("");
        }
        let abs = desc_pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: list element offset overflow"))?;
        let end = abs
            .checked_add(len)
            .ok_or_else(|| invalid("zap: list element length overflow"))?;
        if abs < HEADER_SIZE || end > self.data.len() {
            return Err(invalid("zap: list element out of bounds"));
        }
        std::str::from_utf8(&self.data[abs..end])
            .map_err(|_| invalid("zap: invalid UTF-8 in list element"))
    }

    /// Validate every element upfront and return an infallible zero-copy `&'a str` iterator.
    #[inline]
    pub fn iter_valid(&self) -> io::Result<ZapTextIter<'a>> {
        for i in 0..self.count {
            let _ = self.get(i)?;
        }
        Ok(ZapTextIter {
            list: *self,
            idx: 0,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ZapTextIter<'a> {
    list: ZapTextList<'a>,
    idx: usize,
}

impl<'a> Iterator for ZapTextIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.list.count {
            return None;
        }
        let i = self.idx;
        self.idx += 1;
        self.list.get(i).ok()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.list.count.saturating_sub(self.idx);
        (rem, Some(rem))
    }
}

impl<'a> ExactSizeIterator for ZapTextIter<'a> {}

// --- Zero-allocation stack builders for fixed-size native ZAP messages ---

#[inline]
fn write_fixed_24(op: u8, sub: u8, code: u16, req_id: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..4].copy_from_slice(&MAGIC);
    b[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    b[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    b[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    b[12..16].copy_from_slice(&24u32.to_le_bytes());
    b[16] = op;
    b[17] = sub;
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&req_id.to_le_bytes());
    b
}

#[inline]
fn write_fixed_32(op: u8, sub: u8, code: u16, req_id: u32, w0: u32, w1: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&MAGIC);
    b[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    b[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    b[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    b[12..16].copy_from_slice(&32u32.to_le_bytes());
    b[16] = op;
    b[17] = sub;
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&req_id.to_le_bytes());
    b[24..28].copy_from_slice(&w0.to_le_bytes());
    b[28..32].copy_from_slice(&w1.to_le_bytes());
    b
}

#[inline]
pub fn encode_ping_req(req_id: u32) -> [u8; 24] {
    write_fixed_24(OP_PING_REQ, 0, 0, req_id)
}

#[inline]
pub fn encode_ping_resp(req_id: u32, state: u8, cap_flags: u16) -> [u8; 24] {
    write_fixed_24(OP_PING_RESP, state, cap_flags, req_id)
}

#[inline]
pub fn encode_shutdown_req(req_id: u32) -> [u8; 24] {
    write_fixed_24(OP_SHUTDOWN_REQ, 0, 0, req_id)
}

#[inline]
pub fn encode_shutdown_resp(req_id: u32) -> [u8; 24] {
    write_fixed_24(OP_SHUTDOWN_RESP, 1, 0, req_id)
}

#[inline]
pub fn encode_simple_req(op: u8, req_id: u32) -> [u8; 24] {
    write_fixed_24(op, 0, 0, req_id)
}

#[inline]
pub fn encode_ack_resp(req_id: u32) -> [u8; 24] {
    write_fixed_24(OP_ACK_RESP, 1, 0, req_id)
}

#[inline]
pub fn encode_spawn_resp(req_id: u32, pid: u32) -> [u8; 32] {
    write_fixed_32(OP_SPAWN_RESP, 1, 0, req_id, pid, 0)
}

#[inline]
pub fn encode_wait_req(req_id: u32, pid: u32, nonblocking: bool, timeout_ms: u32) -> [u8; 32] {
    write_fixed_32(
        OP_WAIT_REQ,
        u8::from(nonblocking),
        0,
        req_id,
        pid,
        timeout_ms,
    )
}

#[inline]
pub fn encode_wait_resp(req_id: u32, pid: u32, exited: bool, exit_code: i32) -> [u8; 32] {
    write_fixed_32(
        OP_WAIT_RESP,
        u8::from(exited),
        0,
        req_id,
        pid,
        exit_code as u32,
    )
}

#[inline]
pub fn encode_kill_req(req_id: u32, pid: u32) -> [u8; 32] {
    write_fixed_32(OP_KILL_REQ, 0, 0, req_id, pid, 0)
}

#[inline]
pub fn encode_kill_resp(req_id: u32, pid: u32, ok: bool) -> [u8; 32] {
    write_fixed_32(OP_KILL_RESP, u8::from(ok), 0, req_id, pid, 0)
}

// --- Reusable-slab builders for variable-tail native ZAP messages ---

fn init_header_and_root(
    buf: &mut Vec<u8>,
    root_size: usize,
    op: u8,
    sub: u8,
    code: u16,
    req_id: u32,
) {
    let fixed = HEADER_SIZE + align8(root_size);
    buf.clear();
    buf.resize(fixed, 0);
    buf[0..4].copy_from_slice(&MAGIC);
    buf[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    buf[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[16] = op;
    buf[17] = sub;
    buf[18..20].copy_from_slice(&code.to_le_bytes());
    buf[20..24].copy_from_slice(&req_id.to_le_bytes());
}

#[inline]
fn patch_total_size(buf: &mut [u8]) {
    let total = buf.len() as u32;
    buf[12..16].copy_from_slice(&total.to_le_bytes());
}

#[inline]
fn patch_slot(buf: &mut [u8], slot_abs: usize, target_abs: usize, len: usize) {
    if len == 0 {
        buf[slot_abs..slot_abs + 8].fill(0);
        return;
    }
    let rel = (target_abs - slot_abs) as u32;
    let l = len as u32;
    buf[slot_abs..slot_abs + 4].copy_from_slice(&rel.to_le_bytes());
    buf[slot_abs + 4..slot_abs + 8].copy_from_slice(&l.to_le_bytes());
}

/// Build an `OP_EXEC_REQ` or `OP_SPAWN_REQ` message directly into caller's reusable `buf`.
pub fn encode_argv_req_into<'a, I>(op: u8, req_id: u32, argv: I, buf: &mut Vec<u8>)
where
    I: IntoIterator<Item = &'a str>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = argv.into_iter();
    let count = iter.len();
    init_header_and_root(buf, 16, op, 0, 0, req_id);
    if count > 0 {
        let table_off = buf.len();
        buf.resize(table_off + count * 8, 0);
        patch_slot(buf, HEADER_SIZE + 8, table_off, count);
        for (idx, arg) in iter.enumerate() {
            let bytes = arg.as_bytes();
            if !bytes.is_empty() {
                let start = buf.len();
                buf.extend_from_slice(bytes);
                patch_slot(buf, table_off + idx * 8, start, bytes.len());
            }
        }
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

/// Build a single-text request (`OP_SNAPSHOT_REQ` / `OP_CHECKPOINT_REQ`) into `buf`.
pub fn encode_text_req_into(op: u8, req_id: u32, text: &str, buf: &mut Vec<u8>) {
    init_header_and_root(buf, 16, op, 0, 0, req_id);
    let bytes = text.as_bytes();
    if !bytes.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(bytes);
        patch_slot(buf, HEADER_SIZE + 8, start, bytes.len());
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

/// Build an `OP_ERR_RESP` message into `buf`.
pub fn encode_err_resp_into(req_id: u32, err_code: u16, message: &str, buf: &mut Vec<u8>) {
    init_header_and_root(buf, 16, OP_ERR_RESP, 0, err_code, req_id);
    let bytes = message.as_bytes();
    if !bytes.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(bytes);
        patch_slot(buf, HEADER_SIZE + 8, start, bytes.len());
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

/// Build an `OP_EXEC_RESP` message into `buf` from existing slices.
pub fn encode_exec_resp_into(
    req_id: u32,
    ok: bool,
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
    buf: &mut Vec<u8>,
) {
    init_header_and_root(buf, 32, OP_EXEC_RESP, u8::from(ok), 0, req_id);
    buf[HEADER_SIZE + 8..HEADER_SIZE + 12].copy_from_slice(&exit_code.to_le_bytes());
    if !stdout.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(stdout);
        patch_slot(buf, HEADER_SIZE + 16, start, stdout.len());
    }
    if !stderr.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(stderr);
        patch_slot(buf, HEADER_SIZE + 24, start, stderr.len());
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

/// Zero-copy direct streamer for `OP_EXEC_RESP`.
pub struct ExecRespDirectWriter<'a> {
    buf: &'a mut Vec<u8>,
    stdout_start: usize,
}

impl<'a> ExecRespDirectWriter<'a> {
    pub fn begin(req_id: u32, buf: &'a mut Vec<u8>) -> Self {
        init_header_and_root(buf, 32, OP_EXEC_RESP, 1, 0, req_id);
        let stdout_start = buf.len();
        Self { buf, stdout_start }
    }

    pub fn finish_ok(self, exit_code: i32, stderr: &[u8]) {
        let stdout_len = self.buf.len() - self.stdout_start;
        self.buf[HEADER_SIZE + 8..HEADER_SIZE + 12].copy_from_slice(&exit_code.to_le_bytes());
        if stdout_len > 0 {
            patch_slot(self.buf, HEADER_SIZE + 16, self.stdout_start, stdout_len);
        }
        if !stderr.is_empty() {
            let err_start = self.buf.len();
            self.buf.extend_from_slice(stderr);
            patch_slot(self.buf, HEADER_SIZE + 24, err_start, stderr.len());
        }
        let padded = align8(self.buf.len());
        self.buf.resize(padded, 0);
        patch_total_size(self.buf);
    }

    pub fn finish_err(self, err_msg: &str) {
        init_header_and_root(self.buf, 32, OP_EXEC_RESP, 0, 500, self.req_id());
        self.buf[HEADER_SIZE + 8..HEADER_SIZE + 12].copy_from_slice(&(-1i32).to_le_bytes());
        let bytes = err_msg.as_bytes();
        if !bytes.is_empty() {
            let start = self.buf.len();
            self.buf.extend_from_slice(bytes);
            patch_slot(self.buf, HEADER_SIZE + 24, start, bytes.len());
        }
        let padded = align8(self.buf.len());
        self.buf.resize(padded, 0);
        patch_total_size(self.buf);
    }

    #[inline]
    fn req_id(&self) -> u32 {
        u32::from_le_bytes([self.buf[20], self.buf[21], self.buf[22], self.buf[23]])
    }
}

impl Write for ExecRespDirectWriter<'_> {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Self-framing zero-copy `ZAP\0` v2 stream reader into caller's reusable `buf`.
pub fn read_zap_into(r: &mut impl Read, max_size: usize, buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.resize(HEADER_SIZE, 0);
    let mut got = 0usize;
    while got < HEADER_SIZE {
        match r.read(&mut buf[got..HEADER_SIZE]) {
            Ok(0) => {
                if got == 0 {
                    buf.clear();
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zap: truncated 16-byte header",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if buf[0..4] != MAGIC {
        return Err(invalid("zap: invalid magic (expected ZAP\\0)"));
    }
    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != VERSION_2 {
        return Err(invalid("zap: unsupported version (expected v2)"));
    }
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    if (flags >> 8) as u8 != KIND_NATIVE_RPC {
        return Err(invalid("zap: non-native frame kind rejected"));
    }
    let size = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    if size < HEADER_SIZE + 8 || size > max_size {
        return Err(invalid("zap: message size out of bounds"));
    }
    buf.resize(size, 0);
    if size > HEADER_SIZE {
        r.read_exact(&mut buf[HEADER_SIZE..size])?;
    }
    let _ = ZapMessage::parse(buf)?;
    Ok(true)
}

/// Inbound WebSocket event when reading pure binary `ZAP\0` v2 messages.
pub enum WsZapRead {
    /// Complete unmasked `ZAP\0` v2 message now in `buf`.
    Message,
    /// Inbound RFC 6455 `PING` frame (payload <= 125 bytes in `buf`) requiring `PONG`.
    Ping,
    /// Clean EOF or `CLOSE` frame.
    Closed,
}

/// Read one complete binary WebSocket message (`OP_BIN`, supporting fragmentation)
/// directly into caller's reusable `buf` via `::zap::ws::read_event_into`,
/// validating `ZapMessage::parse(buf)`. Rejects `OP_TEXT` fail-closed.
pub fn ws_read_zap_into(
    r: &mut impl Read,
    max_size: usize,
    buf: &mut Vec<u8>,
) -> io::Result<WsZapRead> {
    match ::zap::ws::read_event_into(r, max_size, buf)? {
        WsEvent::Binary => {
            let _ = ZapMessage::parse(buf)?;
            Ok(WsZapRead::Message)
        }
        WsEvent::Ping => Ok(WsZapRead::Ping),
        WsEvent::Closed => Ok(WsZapRead::Closed),
    }
}

// --- Zero-alloc AF_VSOCK EXEC_REQ direct encoder & zero-copy guest view ---

#[allow(clippy::too_many_arguments)]
pub fn encode_vsock_exec_frame_into<'a, I>(
    flags: u16,
    req_id: u32,
    argv: I,
    base_env: &HashMap<String, String>,
    extra_env: &HashMap<String, String>,
    tty: Option<(u16, u16)>,
    cwd: Option<&str>,
    buf: &mut Vec<u8>,
) -> io::Result<()>
where
    I: IntoIterator<Item = &'a str>,
    I::IntoIter: ExactSizeIterator,
{
    buf.clear();
    buf.resize(ZAP_HEADER_SIZE, 0);

    let argv_iter = argv.into_iter();
    buf.extend_from_slice(&(argv_iter.len() as u32).to_le_bytes());
    for arg in argv_iter {
        buf.extend_from_slice(&(arg.len() as u32).to_le_bytes());
        buf.extend_from_slice(arg.as_bytes());
    }

    if base_env.is_empty() && extra_env.is_empty() {
        buf.extend_from_slice(&0u32.to_le_bytes());
    } else if extra_env.is_empty() && base_env.len() == 1 {
        buf.extend_from_slice(&1u32.to_le_bytes());
        if let Some((k, v)) = base_env.iter().next() {
            buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
            buf.extend_from_slice(v.as_bytes());
        }
    } else {
        let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(base_env.len() + extra_env.len());
        for (k, v) in base_env {
            if !extra_env.contains_key(k.as_str()) {
                pairs.push((k.as_str(), v.as_str()));
            }
        }
        for (k, v) in extra_env {
            pairs.push((k.as_str(), v.as_str()));
        }
        pairs.sort_unstable_by_key(|(k, _)| *k);
        buf.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
        for (k, v) in pairs {
            buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
            buf.extend_from_slice(v.as_bytes());
        }
    }

    match tty {
        None => {
            buf.extend_from_slice(&[0u8, 0u8, 0u8]);
        }
        Some((rows, cols)) => {
            buf.extend_from_slice(&[1u8, 1u8]);
            buf.push(1u8);
            buf.extend_from_slice(&rows.to_le_bytes());
            buf.push(1u8);
            buf.extend_from_slice(&cols.to_le_bytes());
        }
    }

    match cwd {
        None => buf.push(0u8),
        Some(dir) => {
            buf.push(1u8);
            buf.extend_from_slice(&(dir.len() as u32).to_le_bytes());
            buf.extend_from_slice(dir.as_bytes());
        }
    }

    let plen = buf.len() - ZAP_HEADER_SIZE;
    if plen > frame::MAX_FRAME {
        return Err(invalid("zap: vsock EXEC_REQ exceeds MAX_FRAME"));
    }
    let hdr = frame::encode_header(frame::EXEC_REQ, flags, req_id, &buf[ZAP_HEADER_SIZE..]);
    buf[..ZAP_HEADER_SIZE].copy_from_slice(&hdr);
    Ok(())
}

/// Zero-copy `EXEC_REQ` payload view for `vm-guest`.
#[derive(Debug, Clone, Copy)]
pub struct ExecReqView<'a> {
    buf: &'a [u8],
    argv_count: usize,
    argv_off: usize,
    env_count: usize,
    env_off: usize,
    tty: Option<bool>,
    rows: Option<u16>,
    cols: Option<u16>,
    cwd: Option<&'a str>,
    uid: Option<u32>,
    gid: Option<u32>,
    gids_count: usize,
    gids_off: usize,
    no_new_privileges: bool,
    rlimits_count: usize,
    rlimits_off: usize,
}

impl<'a> ExecReqView<'a> {
    pub fn parse(buf: &'a [u8]) -> io::Result<Self> {
        let mut off = 0usize;
        let argv_count = read_u32_at(buf, &mut off)? as usize;
        if argv_count > (buf.len().saturating_sub(off)) / 4 {
            return Err(invalid("zap: truncated argv count"));
        }
        let argv_off = off;
        for _ in 0..argv_count {
            let _ = read_str_at(buf, &mut off)?;
        }

        let env_count = read_u32_at(buf, &mut off)? as usize;
        if env_count > (buf.len().saturating_sub(off)) / 8 {
            return Err(invalid("zap: truncated env count"));
        }
        let env_off = off;
        for _ in 0..env_count {
            let _ = read_str_at(buf, &mut off)?;
            let _ = read_str_at(buf, &mut off)?;
        }

        let tty = match read_u8_at(buf, &mut off)? {
            0 => None,
            1 => Some(match read_u8_at(buf, &mut off)? {
                0 => false,
                1 => true,
                _ => return Err(invalid("zap: invalid tty bool")),
            }),
            _ => return Err(invalid("zap: invalid tty option tag")),
        };
        let rows = match read_u8_at(buf, &mut off)? {
            0 => None,
            1 => Some(read_u16_at(buf, &mut off)?),
            _ => return Err(invalid("zap: invalid rows option tag")),
        };
        let cols = match read_u8_at(buf, &mut off)? {
            0 => None,
            1 => Some(read_u16_at(buf, &mut off)?),
            _ => return Err(invalid("zap: invalid cols option tag")),
        };
        let cwd = match read_u8_at(buf, &mut off)? {
            0 => None,
            1 => Some(read_str_at(buf, &mut off)?),
            _ => return Err(invalid("zap: invalid cwd option tag")),
        };

        let (uid, gid, gids_count, gids_off, no_new_privileges, rlimits_count, rlimits_off) =
            if off < buf.len() {
                let uid = match read_u8_at(buf, &mut off)? {
                    0 => None,
                    1 => Some(read_u32_at(buf, &mut off)?),
                    _ => return Err(invalid("zap: invalid uid option tag")),
                };
                let gid = match read_u8_at(buf, &mut off)? {
                    0 => None,
                    1 => Some(read_u32_at(buf, &mut off)?),
                    _ => return Err(invalid("zap: invalid gid option tag")),
                };
                let gids_count = read_u32_at(buf, &mut off)? as usize;
                if gids_count > (buf.len().saturating_sub(off)) / 4 {
                    return Err(invalid("zap: truncated additional_gids count"));
                }
                let gids_off = off;
                off += gids_count * 4;
                let no_new_privileges = match read_u8_at(buf, &mut off)? {
                    0 => false,
                    1 => true,
                    _ => return Err(invalid("zap: invalid no_new_privileges bool")),
                };
                let rlimits_count = read_u32_at(buf, &mut off)? as usize;
                if rlimits_count > (buf.len().saturating_sub(off)) / 20 {
                    return Err(invalid("zap: truncated rlimits count"));
                }
                let rlimits_off = off;
                for _ in 0..rlimits_count {
                    let _ = read_str_at(buf, &mut off)?;
                    let _ = read_u64_at(buf, &mut off)?;
                    let _ = read_u64_at(buf, &mut off)?;
                }
                (
                    uid,
                    gid,
                    gids_count,
                    gids_off,
                    no_new_privileges,
                    rlimits_count,
                    rlimits_off,
                )
            } else {
                (None, None, 0, off, false, 0, off)
            };

        if off != buf.len() {
            return Err(invalid("zap: trailing bytes in ExecReqView"));
        }

        Ok(Self {
            buf,
            argv_count,
            argv_off,
            env_count,
            env_off,
            tty,
            rows,
            cols,
            cwd,
            uid,
            gid,
            gids_count,
            gids_off,
            no_new_privileges,
            rlimits_count,
            rlimits_off,
        })
    }

    #[inline]
    pub fn argv_len(&self) -> usize {
        self.argv_count
    }

    #[inline]
    pub fn is_tty(&self) -> bool {
        self.tty.unwrap_or(false)
    }

    #[inline]
    pub fn rows(&self) -> Option<u16> {
        self.rows
    }

    #[inline]
    pub fn cols(&self) -> Option<u16> {
        self.cols
    }

    #[inline]
    pub fn cwd(&self) -> Option<&'a str> {
        self.cwd
    }

    #[inline]
    pub fn uid(&self) -> Option<u32> {
        self.uid
    }

    #[inline]
    pub fn gid(&self) -> Option<u32> {
        self.gid
    }

    #[inline]
    pub fn no_new_privileges(&self) -> bool {
        self.no_new_privileges
    }

    #[inline]
    pub fn additional_gids(&self) -> ExecU32Iter<'a> {
        ExecU32Iter {
            buf: self.buf,
            off: self.gids_off,
            rem: self.gids_count,
        }
    }

    #[inline]
    pub fn rlimits(&self) -> ExecRlimitIter<'a> {
        ExecRlimitIter {
            buf: self.buf,
            off: self.rlimits_off,
            rem: self.rlimits_count,
        }
    }

    #[inline]
    pub fn argv(&self) -> ExecStrIter<'a> {
        ExecStrIter {
            buf: self.buf,
            off: self.argv_off,
            rem: self.argv_count,
        }
    }

    #[inline]
    pub fn env(&self) -> ExecEnvIter<'a> {
        ExecEnvIter {
            buf: self.buf,
            off: self.env_off,
            rem: self.env_count,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExecStrIter<'a> {
    buf: &'a [u8],
    off: usize,
    rem: usize,
}

impl<'a> Iterator for ExecStrIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem == 0 {
            return None;
        }
        self.rem -= 1;
        read_str_at(self.buf, &mut self.off).ok()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.rem, Some(self.rem))
    }
}

impl<'a> ExactSizeIterator for ExecStrIter<'a> {}

#[derive(Debug, Clone, Copy)]
pub struct ExecEnvIter<'a> {
    buf: &'a [u8],
    off: usize,
    rem: usize,
}

impl<'a> Iterator for ExecEnvIter<'a> {
    type Item = (&'a str, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem == 0 {
            return None;
        }
        self.rem -= 1;
        let k = read_str_at(self.buf, &mut self.off).ok()?;
        let v = read_str_at(self.buf, &mut self.off).ok()?;
        Some((k, v))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.rem, Some(self.rem))
    }
}

impl<'a> ExactSizeIterator for ExecEnvIter<'a> {}

#[derive(Debug, Clone, Copy)]
pub struct ExecU32Iter<'a> {
    buf: &'a [u8],
    off: usize,
    rem: usize,
}

impl<'a> Iterator for ExecU32Iter<'a> {
    type Item = u32;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem == 0 {
            return None;
        }
        self.rem -= 1;
        read_u32_at(self.buf, &mut self.off).ok()
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.rem, Some(self.rem))
    }
}

impl<'a> ExactSizeIterator for ExecU32Iter<'a> {}

#[derive(Debug, Clone, Copy)]
pub struct ExecRlimitIter<'a> {
    buf: &'a [u8],
    off: usize,
    rem: usize,
}

impl<'a> Iterator for ExecRlimitIter<'a> {
    type Item = (&'a str, u64, u64);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem == 0 {
            return None;
        }
        self.rem -= 1;
        let resource = read_str_at(self.buf, &mut self.off).ok()?;
        let soft = read_u64_at(self.buf, &mut self.off).ok()?;
        let hard = read_u64_at(self.buf, &mut self.off).ok()?;
        Some((resource, soft, hard))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.rem, Some(self.rem))
    }
}

impl<'a> ExactSizeIterator for ExecRlimitIter<'a> {}

#[inline]
fn read_u64_at(buf: &[u8], off: &mut usize) -> io::Result<u64> {
    let Some(s) = buf.get(*off..*off + 8) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "zap: truncated u64",
        ));
    };
    *off += 8;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn read_u8_at(buf: &[u8], off: &mut usize) -> io::Result<u8> {
    let Some(&b) = buf.get(*off) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "zap: truncated byte",
        ));
    };
    *off += 1;
    Ok(b)
}

#[inline]
fn read_u16_at(buf: &[u8], off: &mut usize) -> io::Result<u16> {
    let Some(s) = buf.get(*off..*off + 2) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "zap: truncated u16",
        ));
    };
    *off += 2;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_at(buf: &[u8], off: &mut usize) -> io::Result<u32> {
    let Some(s) = buf.get(*off..*off + 4) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "zap: truncated u32",
        ));
    };
    *off += 4;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_str_at<'a>(buf: &'a [u8], off: &mut usize) -> io::Result<&'a str> {
    let len = read_u32_at(buf, off)? as usize;
    let end = off
        .checked_add(len)
        .ok_or_else(|| invalid("zap: string len overflow"))?;
    let Some(slice) = buf.get(*off..end) else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "zap: truncated string",
        ));
    };
    *off = end;
    std::str::from_utf8(slice).map_err(|_| invalid("zap: invalid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn zero_copy_ping_and_shutdown_are_24_byte_zap_v2_frames() {
        let ping = encode_ping_req(42);
        assert_eq!(&ping[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([ping[4], ping[5]]), VERSION_2);
        assert_eq!(
            u32::from_le_bytes([ping[8], ping[9], ping[10], ping[11]]),
            16
        );
        assert_eq!(
            u32::from_le_bytes([ping[12], ping[13], ping[14], ping[15]]),
            24
        );

        let view = ZapMessage::parse(&ping).unwrap();
        assert_eq!(view.op(), OP_PING_REQ);
        assert_eq!(view.req_id(), 42);

        let resp = encode_ping_resp(42, VM_STATE_RUNNING, VM_CAP_HEALTHY | VM_CAP_CAN_PAUSE);
        let rview = ZapMessage::parse(&resp).unwrap();
        assert_eq!(rview.op(), OP_PING_RESP);
        assert_eq!(rview.sub(), VM_STATE_RUNNING);
        assert_eq!(rview.code(), VM_CAP_HEALTHY | VM_CAP_CAN_PAUSE);
        assert_eq!(rview.req_id(), 42);
    }

    #[test]
    fn zero_copy_exec_req_and_direct_streamed_resp_roundtrip_without_allocating_strings() {
        let mut req_buf = Vec::new();
        let argv = ["/bin/echo", "zero-copy", "ZAP\0-safe"];
        encode_argv_req_into(OP_EXEC_REQ, 99, argv.iter().copied(), &mut req_buf);

        let mut cur = Cursor::new(&req_buf);
        let mut read_slab = Vec::new();
        assert!(read_zap_into(&mut cur, MAX_CONTROL_SIZE, &mut read_slab).unwrap());

        let msg = ZapMessage::parse(&read_slab).unwrap();
        assert_eq!(msg.op(), OP_EXEC_REQ);
        assert_eq!(msg.req_id(), 99);
        let list = msg.root().text_list_at(8).unwrap();
        assert_eq!(list.len(), 3);
        let collected: Vec<&str> = list.iter_valid().unwrap().collect();
        assert_eq!(collected, argv);

        let mut resp_buf = Vec::new();
        let mut direct = ExecRespDirectWriter::begin(99, &mut resp_buf);
        direct.write_all(b"chunk-1\n").unwrap();
        direct.write_all(b"chunk-2\0binary\xff").unwrap();
        direct.finish_ok(0, b"warn-line\n");

        let rmsg = ZapMessage::parse(&resp_buf).unwrap();
        assert_eq!(rmsg.op(), OP_EXEC_RESP);
        assert_eq!(rmsg.sub(), 1);
        assert_eq!(rmsg.req_id(), 99);
        assert_eq!(rmsg.root().i32_at(8), 0);
        assert_eq!(
            rmsg.root().bytes_at(16).unwrap(),
            b"chunk-1\nchunk-2\0binary\xff"
        );
        assert_eq!(rmsg.root().bytes_at(24).unwrap(), b"warn-line\n");
    }

    #[test]
    fn rejects_zaphttp_frames_and_malformed_pointers() {
        let mut zaphttp = [0u8; 24];
        zaphttp[0..4].copy_from_slice(b"ZAP\0");
        zaphttp[4..6].copy_from_slice(&2u16.to_le_bytes());
        zaphttp[6..8].copy_from_slice(&(0x01u16 << 8).to_le_bytes());
        zaphttp[8..12].copy_from_slice(&16u32.to_le_bytes());
        zaphttp[12..16].copy_from_slice(&24u32.to_le_bytes());
        assert!(ZapMessage::parse(&zaphttp).is_err());

        let mut bad_list = [0u8; 32];
        bad_list[0..4].copy_from_slice(b"ZAP\0");
        bad_list[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
        bad_list[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
        bad_list[8..12].copy_from_slice(&16u32.to_le_bytes());
        bad_list[12..16].copy_from_slice(&32u32.to_le_bytes());
        bad_list[16] = OP_EXEC_REQ;
        bad_list[24..28].copy_from_slice(&8u32.to_le_bytes());
        bad_list[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        let msg = ZapMessage::parse(&bad_list).unwrap();
        assert!(msg.root().text_list_at(8).is_err());
    }

    #[test]
    fn binary_websocket_upgrade_and_zero_copy_zap_v2_roundtrip() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        let (mut cli, srv) = std::os::unix::net::UnixStream::pair().unwrap();
        let srv_thread = std::thread::spawn(move || {
            let mut w = srv.try_clone().unwrap();
            let mut r = std::io::BufReader::new(srv);
            ws_server_accept(&mut r, &mut w).unwrap();

            let mut slab = Vec::new();
            assert!(matches!(
                ws_read_zap_into(&mut r, MAX_CONTROL_SIZE, &mut slab).unwrap(),
                WsZapRead::Message
            ));
            let msg = ZapMessage::parse(&slab).unwrap();
            assert_eq!(msg.op(), OP_EXEC_REQ);
            assert_eq!(msg.root().text_list_at(8).unwrap().get(0).unwrap(), "uname");

            let mut out = Vec::new();
            encode_exec_resp_into(msg.req_id(), true, 0, b"Linux\n", b"", &mut out);
            ws_write_server_bin(&mut w, &out).unwrap();
        });

        let mut cli_r = std::io::BufReader::new(cli.try_clone().unwrap());
        ws_client_handshake(&mut cli_r, &mut cli, "localhost", "/zap", [0x42; 16]).unwrap();

        let mut req = Vec::new();
        let mut scratch = Vec::new();
        let argv = ["uname", "-s"];
        encode_argv_req_into(OP_EXEC_REQ, 55, argv.iter().copied(), &mut req);
        ws_write_client_bin(&mut cli, &req, [0x11, 0x22, 0x33, 0x44], &mut scratch).unwrap();

        let mut resp = Vec::new();
        assert!(matches!(
            ws_read_zap_into(&mut cli_r, MAX_CONTROL_SIZE, &mut resp).unwrap(),
            WsZapRead::Message
        ));
        let rmsg = ZapMessage::parse(&resp).unwrap();
        assert_eq!((rmsg.op(), rmsg.req_id()), (OP_EXEC_RESP, 55));
        assert_eq!(rmsg.root().bytes_at(16).unwrap(), b"Linux\n");

        srv_thread.join().unwrap();
    }

    #[test]
    fn direct_vsock_exec_encoder_matches_exec_request_and_zero_copy_view() {
        let mut base = HashMap::new();
        base.insert("GPU".to_string(), "cuda".to_string());
        base.insert("SHARED".to_string(), "old".to_string());
        let mut extra = HashMap::new();
        extra.insert("SHARED".to_string(), "new".to_string());
        extra.insert("A_FIRST".to_string(), "1".to_string());

        let mut direct_frame = Vec::new();
        let argv = ["/bin/sh", "-lc", "echo fast"];
        encode_vsock_exec_frame_into(
            frame::EXEC_FLAG_NO_STDIN,
            7,
            argv.iter().copied(),
            &base,
            &extra,
            None,
            Some("/app"),
            &mut direct_frame,
        )
        .unwrap();

        let mut merged = base.clone();
        merged.extend(extra.clone());
        let legacy_req = crate::ExecRequest {
            argv: argv.iter().map(|s| (*s).to_string()).collect(),
            env: merged,
            tty: None,
            rows: None,
            cols: None,
            cwd: Some("/app".to_string()),
            uid: None,
            gid: None,
            additional_gids: Vec::new(),
            no_new_privileges: false,
            rlimits: Vec::new(),
        };
        let mut legacy_frame = Vec::new();
        frame::send_bin_with_flags(
            &mut legacy_frame,
            frame::EXEC_REQ,
            frame::EXEC_FLAG_NO_STDIN,
            7,
            &legacy_req,
        )
        .unwrap();

        assert_eq!(direct_frame, legacy_frame);

        let payload = &direct_frame[ZAP_HEADER_SIZE..];
        let view = ExecReqView::parse(payload).unwrap();
        assert!(!view.is_tty());
        assert_eq!(view.cwd(), Some("/app"));
        assert_eq!(view.argv().collect::<Vec<_>>(), argv);
        assert_eq!(
            view.env().collect::<Vec<_>>(),
            vec![("A_FIRST", "1"), ("GPU", "cuda"), ("SHARED", "new")]
        );
    }
}
