//! Pure Native Binary ZAP v2 (`0x82`/`0x83`/`0x84`) codec and `git-worker` wire structs.
//!
//! Outer framing and `OpRequest` / `OpResponse` / `StreamFrame` layouts are byte-for-byte
//! identical to `hanzo-container::cri::oci_zap` and `hanzoai/git/modules/zapserver/wire.go`:
//! - Outer frame: `[be32 frame_len][ZAP\0 v2 message]` (max 64 MiB).
//! - 16-byte ZAP header: `[b"ZAP\0"][version: u16 LE = 2][flags: u16 LE][root_off: u32 LE = 16][size: u32 LE]`.
//! - `flags = (msg_type << 8)` with `0x82` (`OpRequest`), `0x83` (`OpResponse`), `0x84` (`StreamFrame`).
//! - Zero HTTP, zero JSON, zero base64 on any control or data frame.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

// ---------------------------------------------------------------------------
// Canonical ZAP v2 wire constants
// ---------------------------------------------------------------------------

/// ZAP binary message magic (`"ZAP\0"`).
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP\0";

/// Fixed ZAP binary header size in bytes.
pub const ZAP_HEADER_SIZE: usize = 16;

/// Supported ZAP binary wire versions (`Version1` accepted on read, `Version2` emitted).
pub const ZAP_VERSION_1: u16 = 1;
pub const ZAP_VERSION_2: u16 = 2;

/// Native binary ZAP message types (carried in upper byte of 16-bit header flags).
pub const MSG_TYPE_OP_REQUEST: u16 = 0x82;
pub const MSG_TYPE_OP_RESPONSE: u16 = 0x83;
pub const MSG_TYPE_STREAM_FRAME: u16 = 0x84;

/// Edge flag indicating streaming `0x84` frames accompany the exchange.
pub const EDGE_FLAG_STREAMING: u32 = 1 << 2;

/// `StreamFrame.flags` bitmask constants.
pub const STREAM_FLAG_DATA: u32 = 1 << 0;
pub const STREAM_FLAG_END: u32 = 1 << 1;
pub const STREAM_FLAG_CANCEL: u32 = 1 << 2;
/// Worker-to-client `StreamFrame` carrying an immutable `.pack`/`.idx`/`.bitmap` artifact.
pub const STREAM_FLAG_ARTIFACT: u32 = 1 << 8;

/// Maximum single binary ZAP frame size (64 MiB).
pub const MAX_FRAME_SIZE: usize = 64 << 20;

/// Default streaming chunk size (64 KiB) for `0x84` pack/stdout frames.
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum stderr bytes captured and returned in `GitWorkerResponse`.
pub const MAX_STDERR_BYTES: usize = 8 * 1024;

/// Default `AF_VSOCK` port served by `git-worker`.
pub const DEFAULT_VSOCK_PORT: u32 = 5252;

// Fixed aligned offsets for OpRequest / OpResponse / StreamFrame (identical to oci_zap.rs).
const OP_REQ_IS_ADMIN: usize = 0;
const OP_REQ_EDGE_FLAGS: usize = 4;
const OP_REQ_PERMISSIONS: usize = 8;
const OP_REQ_OP_ID: usize = 16;
const OP_REQ_TENANT_ID: usize = 24;
const OP_REQ_USER_ID: usize = 32;
const OP_REQ_STREAM_ID: usize = 40;
const OP_REQ_HEADERS: usize = 48;
const OP_REQ_PAYLOAD: usize = 56;
const OP_REQ_SLOT_SIZE: usize = 64;

const OP_RESP_STATUS: usize = 0;
const OP_RESP_EDGE_FLAGS: usize = 4;
const OP_RESP_HEADERS: usize = 8;
const OP_RESP_PAYLOAD: usize = 16;
const OP_RESP_SLOT_SIZE: usize = 24;

const SF_SEQ: usize = 0;
const SF_FLAGS: usize = 8;
const SF_STREAM_ID: usize = 16;
const SF_DATA: usize = 24;
const SF_SLOT_SIZE: usize = 32;

// ---------------------------------------------------------------------------
// Git worker opcodes, request flags, and artifact/manifest entry kinds
// ---------------------------------------------------------------------------

/// Git operation executed by the worker sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GitOp {
    UploadPack = 1,
    ReceivePack = 2,
    Repack = 3,
    Archive = 4,
}

impl GitOp {
    pub fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::UploadPack),
            2 => Ok(Self::ReceivePack),
            3 => Ok(Self::Repack),
            4 => Ok(Self::Archive),
            _ => Err(invalid_data("git-worker: unknown op_code")),
        }
    }

    pub const fn as_op_id(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
            Self::Repack => "git-repack",
            Self::Archive => "git-archive",
        }
    }
}

/// Request flags carried in byte 1 of `GitWorkerRequest`.
pub const REQ_FLAG_ADVERTISE_REFS: u8 = 1 << 0;
pub const REQ_FLAG_STATELESS_RPC: u8 = 1 << 1;
pub const REQ_FLAG_HAS_STDIN: u8 = 1 << 2;
pub const REQ_FLAG_INLINE_PACKS: u8 = 1 << 3;
pub const REQ_FLAG_SINGLE_SHOT: u8 = 1 << 4;

/// Pack manifest / artifact entry kind discriminators.
pub const PACK_KIND_PACK: u8 = 1;
pub const PACK_KIND_IDX: u8 = 2;
pub const PACK_KIND_LOOSE: u8 = 3;
pub const PACK_KIND_ARCHIVE_SPEC: u8 = 4;
pub const PACK_KIND_BITMAP: u8 = 5;

#[inline]
fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// ---------------------------------------------------------------------------
// Zero-copy ZAP v2 frame views & builders
// ---------------------------------------------------------------------------

/// Zero-copy validated view of a `ZAP\0` v2 binary message.
#[derive(Debug, Clone, Copy)]
pub struct ZapMessageView<'a> {
    data: &'a [u8],
    version: u16,
    flags: u16,
    root_offset: usize,
}

impl<'a> ZapMessageView<'a> {
    pub fn parse(raw: &'a [u8]) -> io::Result<Self> {
        if raw.len() < ZAP_HEADER_SIZE {
            return Err(invalid_data("zap: buffer smaller than 16-byte header"));
        }
        if raw[0..4] != ZAP_MAGIC {
            return Err(invalid_data("zap: invalid magic bytes"));
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != ZAP_VERSION_1 && version != ZAP_VERSION_2 {
            return Err(invalid_data("zap: unsupported version"));
        }
        let flags = u16::from_le_bytes([raw[6], raw[7]]);
        let root_offset = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        if size < ZAP_HEADER_SIZE || size > raw.len() {
            return Err(invalid_data("zap: invalid declared size"));
        }
        if root_offset < ZAP_HEADER_SIZE || root_offset > size {
            return Err(invalid_data("zap: root offset out of bounds"));
        }
        Ok(Self {
            data: &raw[..size],
            version,
            flags,
            root_offset,
        })
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn flags(&self) -> u16 {
        self.flags
    }

    pub fn msg_type(&self) -> u16 {
        self.flags >> 8
    }

    pub fn root(&self) -> ZapObjectView<'a> {
        ZapObjectView {
            data: self.data,
            offset: self.root_offset,
        }
    }
}

/// Zero-copy view into a ZAP struct at `offset`.
#[derive(Debug, Clone, Copy)]
pub struct ZapObjectView<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ZapObjectView<'a> {
    pub fn bool_at(&self, field_offset: usize) -> bool {
        self.offset
            .checked_add(field_offset)
            .and_then(|p| self.data.get(p).copied())
            .unwrap_or(0)
            != 0
    }

    pub fn u32_at(&self, field_offset: usize) -> u32 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(s) = self.data.get(pos..pos + 4) else {
            return 0;
        };
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    pub fn u64_at(&self, field_offset: usize) -> u64 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(s) = self.data.get(pos..pos + 8) else {
            return 0;
        };
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    pub fn i64_at(&self, field_offset: usize) -> i64 {
        self.u64_at(field_offset) as i64
    }

    pub fn bytes_at(&self, field_offset: usize) -> io::Result<&'a [u8]> {
        let pos = self
            .offset
            .checked_add(field_offset)
            .ok_or_else(|| invalid_data("zap: field offset overflow"))?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| invalid_data("zap: bytes slot out of bounds"))?;
        let rel_offset = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) as usize;
        let length = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        if rel_offset == 0 {
            if length != 0 {
                return Err(invalid_data("zap: null pointer with non-zero length"));
            }
            return Ok(&[]);
        }
        let abs_pos = pos
            .checked_add(rel_offset)
            .ok_or_else(|| invalid_data("zap: bytes pointer overflow"))?;
        if abs_pos < ZAP_HEADER_SIZE {
            return Err(invalid_data("zap: bytes target aliases header"));
        }
        let end = abs_pos
            .checked_add(length)
            .ok_or_else(|| invalid_data("zap: bytes length overflow"))?;
        self.data
            .get(abs_pos..end)
            .ok_or_else(|| invalid_data("zap: bytes slice exceeds message size"))
    }

    pub fn text_at(&self, field_offset: usize) -> io::Result<&'a str> {
        let raw = self.bytes_at(field_offset)?;
        if raw.is_empty() {
            return Ok("");
        }
        std::str::from_utf8(raw).map_err(|_| invalid_data("zap: invalid utf-8 text field"))
    }
}

/// Zero-copy decoded `MsgTypeOpRequest (0x82)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpRequestView<'a> {
    pub is_admin: bool,
    pub edge_flags: u32,
    pub permissions: i64,
    pub op_id: &'a str,
    pub tenant_id: &'a str,
    pub user_id: &'a str,
    pub stream_id: &'a str,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

/// Zero-copy decoded `MsgTypeOpResponse (0x83)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpResponseView<'a> {
    pub status: u32,
    pub edge_flags: u32,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

/// Zero-copy decoded `MsgTypeStreamFrame (0x84)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFrameView<'a> {
    pub seq: u64,
    pub flags: u32,
    pub stream_id: &'a str,
    pub data: &'a [u8],
}

/// Encode binary KV headers as `[u16 LE count][u16 LE klen][key][u16 LE vlen][val]...`.
pub fn encode_headers_binary(dst: &mut Vec<u8>, pairs: &[(&str, &str)]) {
    let n = pairs.len().min(u16::MAX as usize);
    dst.extend_from_slice(&(n as u16).to_le_bytes());
    for &(k, v) in &pairs[..n] {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(u16::MAX as usize);
        let vl = vb.len().min(u16::MAX as usize);
        dst.extend_from_slice(&(kl as u16).to_le_bytes());
        dst.extend_from_slice(&kb[..kl]);
        dst.extend_from_slice(&(vl as u16).to_le_bytes());
        dst.extend_from_slice(&vb[..vl]);
    }
}

/// Decode binary KV headers produced by [`encode_headers_binary`].
pub fn decode_headers_binary(raw: &[u8]) -> io::Result<Vec<(&str, &str)>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut cur = Cursor::new(raw);
    let count = cur.read_u16()? as usize;
    if count > cur.remaining() / 4 {
        return Err(invalid_data("zap: truncated binary headers"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let k = cur.read_str_u16()?;
        let v = cur.read_str_u16()?;
        out.push((k, v));
    }
    if !cur.is_empty() {
        return Err(invalid_data("zap: trailing bytes in binary headers"));
    }
    Ok(out)
}

#[inline]
fn write_var_field(buf: &mut Vec<u8>, root_pos: usize, field_offset: usize, bytes: &[u8]) {
    let field_abs = root_pos + field_offset;
    if bytes.is_empty() {
        buf[field_abs..field_abs + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[field_abs + 4..field_abs + 8].copy_from_slice(&0u32.to_le_bytes());
        return;
    }
    let data_pos = buf.len();
    buf.extend_from_slice(bytes);
    let rel_offset = (data_pos - field_abs) as u32;
    buf[field_abs..field_abs + 4].copy_from_slice(&rel_offset.to_le_bytes());
    buf[field_abs + 4..field_abs + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
}

#[inline]
fn finish_zap_header(buf: &mut [u8], flags: u16, root_offset: usize) {
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4..6].copy_from_slice(&ZAP_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&flags.to_le_bytes());
    buf[8..12].copy_from_slice(&(root_offset as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&total_len.to_le_bytes());
}

/// Encode `MsgTypeOpRequest (0x82)` byte-identically to `oci_zap::encode_op_request`.
pub fn encode_op_request(
    edge_flags: u32,
    op_id: &str,
    stream_id: &str,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    let est = ZAP_HEADER_SIZE
        + OP_REQ_SLOT_SIZE
        + op_id.len()
        + stream_id.len()
        + hdr_bytes.len()
        + payload.len();
    let mut buf = Vec::with_capacity(est);
    buf.resize(ZAP_HEADER_SIZE + OP_REQ_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_REQ_IS_ADMIN] = 0;
    buf[root + OP_REQ_EDGE_FLAGS..root + OP_REQ_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());
    buf[root + OP_REQ_PERMISSIONS..root + OP_REQ_PERMISSIONS + 8]
        .copy_from_slice(&0i64.to_le_bytes());

    write_var_field(&mut buf, root, OP_REQ_OP_ID, op_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_TENANT_ID, &[]);
    write_var_field(&mut buf, root, OP_REQ_USER_ID, &[]);
    write_var_field(&mut buf, root, OP_REQ_STREAM_ID, stream_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_HEADERS, &hdr_bytes);
    write_var_field(&mut buf, root, OP_REQ_PAYLOAD, payload);

    finish_zap_header(&mut buf, MSG_TYPE_OP_REQUEST << 8, root);
    buf
}

/// Decode `MsgTypeOpRequest (0x82)`.
pub fn decode_op_request(raw: &[u8]) -> io::Result<OpRequestView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_OP_REQUEST {
        return Err(invalid_data("zap: expected MsgTypeOpRequest (0x82)"));
    }
    let root = msg.root();
    Ok(OpRequestView {
        is_admin: root.bool_at(OP_REQ_IS_ADMIN),
        edge_flags: root.u32_at(OP_REQ_EDGE_FLAGS),
        permissions: root.i64_at(OP_REQ_PERMISSIONS),
        op_id: root.text_at(OP_REQ_OP_ID)?,
        tenant_id: root.text_at(OP_REQ_TENANT_ID)?,
        user_id: root.text_at(OP_REQ_USER_ID)?,
        stream_id: root.text_at(OP_REQ_STREAM_ID)?,
        headers_raw: root.bytes_at(OP_REQ_HEADERS)?,
        payload: root.bytes_at(OP_REQ_PAYLOAD)?,
    })
}

/// Encode `MsgTypeOpResponse (0x83)` byte-identically to `oci_zap::encode_op_response`.
pub fn encode_op_response(
    status: u32,
    edge_flags: u32,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let status = if status == 0 { 200 } else { status };
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    let mut buf =
        Vec::with_capacity(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE + hdr_bytes.len() + payload.len());
    buf.resize(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_RESP_STATUS..root + OP_RESP_STATUS + 4].copy_from_slice(&status.to_le_bytes());
    buf[root + OP_RESP_EDGE_FLAGS..root + OP_RESP_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());

    write_var_field(&mut buf, root, OP_RESP_HEADERS, &hdr_bytes);
    write_var_field(&mut buf, root, OP_RESP_PAYLOAD, payload);

    finish_zap_header(&mut buf, MSG_TYPE_OP_RESPONSE << 8, root);
    buf
}

/// Decode `MsgTypeOpResponse (0x83)`.
pub fn decode_op_response(raw: &[u8]) -> io::Result<OpResponseView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_OP_RESPONSE {
        return Err(invalid_data("zap: expected MsgTypeOpResponse (0x83)"));
    }
    let root = msg.root();
    Ok(OpResponseView {
        status: root.u32_at(OP_RESP_STATUS),
        edge_flags: root.u32_at(OP_RESP_EDGE_FLAGS),
        headers_raw: root.bytes_at(OP_RESP_HEADERS)?,
        payload: root.bytes_at(OP_RESP_PAYLOAD)?,
    })
}

/// Encode `MsgTypeStreamFrame (0x84)` byte-identically to `oci_zap::encode_stream_frame`.
pub fn encode_stream_frame(stream_id: &str, seq: u64, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZAP_HEADER_SIZE + SF_SLOT_SIZE + stream_id.len() + data.len());
    buf.resize(ZAP_HEADER_SIZE + SF_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + SF_SEQ..root + SF_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
    buf[root + SF_FLAGS..root + SF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    write_var_field(&mut buf, root, SF_STREAM_ID, stream_id.as_bytes());
    write_var_field(&mut buf, root, SF_DATA, data);

    finish_zap_header(&mut buf, MSG_TYPE_STREAM_FRAME << 8, root);
    buf
}

/// Decode `MsgTypeStreamFrame (0x84)`.
pub fn decode_stream_frame(raw: &[u8]) -> io::Result<StreamFrameView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_STREAM_FRAME {
        return Err(invalid_data("zap: expected MsgTypeStreamFrame (0x84)"));
    }
    let root = msg.root();
    Ok(StreamFrameView {
        seq: root.u64_at(SF_SEQ),
        flags: root.u32_at(SF_FLAGS),
        stream_id: root.text_at(SF_STREAM_ID)?,
        data: root.bytes_at(SF_DATA)?,
    })
}

/// Read one `[be32 frame_len][ZAP message]` frame into `buf`.
/// Returns `Ok(false)` on clean EOF at the frame boundary.
pub fn read_zap_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<bool> {
    let mut len_hdr = [0u8; 4];
    match reader.read_exact(&mut len_hdr[..1]) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    reader.read_exact(&mut len_hdr[1..])?;
    let frame_len = u32::from_be_bytes(len_hdr) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_SIZE {
        return Err(invalid_data("zap: frame length out of bounds"));
    }
    buf.resize(frame_len, 0);
    reader.read_exact(buf)?;
    Ok(true)
}

/// Write one `[be32 frame_len][ZAP message]` frame coalesced into `wbuf`.
pub fn write_zap_frame<W: Write>(writer: &mut W, wbuf: &mut Vec<u8>, msg: &[u8]) -> io::Result<()> {
    if msg.is_empty() || msg.len() > MAX_FRAME_SIZE {
        return Err(invalid_data("zap: outbound frame length out of bounds"));
    }
    wbuf.clear();
    wbuf.reserve(4 + msg.len());
    wbuf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    wbuf.extend_from_slice(msg);
    writer.write_all(wbuf)?;
    writer.flush()
}

// ---------------------------------------------------------------------------
// Binary GitWorkerRequest / PackManifest / GitWorkerResponse codecs
// ---------------------------------------------------------------------------

/// Binary `0x82` payload carried inside `OpRequest.payload`.
///
/// Exact byte layout:
/// `[op_code: u8][flags: u8][repo_key_len: u16 LE][repo_key]`
/// `[refs_blob_len: u32 LE][refs_blob][s3_endpoint_len: u16 LE][s3_endpoint]`
/// `[pack_manifest_len: u32 LE][pack_manifest]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitWorkerRequest {
    pub op: GitOp,
    pub flags: u8,
    pub repo_key: String,
    pub refs_blob: Vec<u8>,
    pub s3_endpoint: String,
    pub pack_manifest: Vec<u8>,
}

impl GitWorkerRequest {
    pub fn has_stdin(&self) -> bool {
        self.flags & REQ_FLAG_HAS_STDIN != 0
    }

    pub fn advertise_refs(&self) -> bool {
        self.flags & REQ_FLAG_ADVERTISE_REFS != 0
    }

    pub fn stateless_rpc(&self) -> bool {
        self.flags & REQ_FLAG_STATELESS_RPC != 0
    }

    pub fn inline_packs(&self) -> bool {
        self.flags & REQ_FLAG_INLINE_PACKS != 0
    }

    pub fn single_shot(&self) -> bool {
        self.flags & REQ_FLAG_SINGLE_SHOT != 0
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let repo_bytes = self.repo_key.as_bytes();
        let s3_bytes = self.s3_endpoint.as_bytes();
        if repo_bytes.len() > u16::MAX as usize {
            return Err(invalid_data("git-worker: repo_key exceeds u16::MAX"));
        }
        if s3_bytes.len() > u16::MAX as usize {
            return Err(invalid_data("git-worker: s3_endpoint exceeds u16::MAX"));
        }
        if self.refs_blob.len() > u32::MAX as usize {
            return Err(invalid_data("git-worker: refs_blob exceeds u32::MAX"));
        }
        if self.pack_manifest.len() > u32::MAX as usize {
            return Err(invalid_data("git-worker: pack_manifest exceeds u32::MAX"));
        }

        let total = 1
            + 1
            + 2
            + repo_bytes.len()
            + 4
            + self.refs_blob.len()
            + 2
            + s3_bytes.len()
            + 4
            + self.pack_manifest.len();
        let mut out = Vec::with_capacity(total);
        out.push(self.op as u8);
        out.push(self.flags);
        out.extend_from_slice(&(repo_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(repo_bytes);
        out.extend_from_slice(&(self.refs_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.refs_blob);
        out.extend_from_slice(&(s3_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(s3_bytes);
        out.extend_from_slice(&(self.pack_manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.pack_manifest);
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(src);
        let op = GitOp::from_u8(cur.read_u8()?)?;
        let flags = cur.read_u8()?;
        let repo_key = cur.read_str_u16()?.to_string();
        let refs_blob = cur.read_bytes_u32()?.to_vec();
        let s3_endpoint = cur.read_str_u16()?.to_string();
        let pack_manifest = cur.read_bytes_u32()?.to_vec();
        if !cur.is_empty() {
            return Err(invalid_data(
                "git-worker: trailing bytes in GitWorkerRequest",
            ));
        }
        Ok(Self {
            op,
            flags,
            repo_key,
            refs_blob,
            s3_endpoint,
            pack_manifest,
        })
    }
}

/// Binary entry inside `GitWorkerRequest.pack_manifest`.
///
/// Format:
/// `[kind: u8][name_len: u16 LE][name: UTF-8][sha256: [u8; 32]][data_len: u32 LE][data]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackManifestEntry {
    pub kind: u8,
    pub name: String,
    pub sha256: [u8; 32],
    pub data: Vec<u8>,
}

/// Encode a slice of [`PackManifestEntry`] into `GitWorkerRequest.pack_manifest`.
pub fn encode_pack_manifest(entries: &[PackManifestEntry]) -> io::Result<Vec<u8>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    if entries.len() > u32::MAX as usize {
        return Err(invalid_data(
            "git-worker: pack_manifest entry count overflow",
        ));
    }
    let mut out = Vec::with_capacity(4 + entries.len() * 64);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        let name_bytes = entry.name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(invalid_data("git-worker: pack entry name exceeds u16::MAX"));
        }
        if entry.data.len() > u32::MAX as usize {
            return Err(invalid_data("git-worker: pack entry data exceeds u32::MAX"));
        }
        out.push(entry.kind);
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&entry.sha256);
        out.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.data);
    }
    Ok(out)
}

/// Decode `GitWorkerRequest.pack_manifest` into [`PackManifestEntry`] items.
pub fn decode_pack_manifest(src: &[u8]) -> io::Result<Vec<PackManifestEntry>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let mut cur = Cursor::new(src);
    let count = cur.read_u32()? as usize;
    // Each entry requires at least 1 + 2 + 32 + 4 = 39 bytes.
    if count > cur.remaining() / 39 {
        return Err(invalid_data("git-worker: truncated pack_manifest"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = cur.read_u8()?;
        let name = cur.read_str_u16()?.to_string();
        let sha256 = cur.read_array::<32>()?;
        let data = cur.read_bytes_u32()?.to_vec();
        entries.push(PackManifestEntry {
            kind,
            name,
            sha256,
            data,
        });
    }
    if !cur.is_empty() {
        return Err(invalid_data("git-worker: trailing bytes in pack_manifest"));
    }
    Ok(entries)
}

/// One ref transition observed in the sandbox (`old_sha new_sha refname`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatedRef {
    pub old_sha: String,
    pub new_sha: String,
    pub refname: String,
}

/// Digest and size metadata of a newly created `.pack`, `.idx`, or `.bitmap` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackArtifact {
    pub kind: u8,
    pub name: String,
    pub sha256: [u8; 32],
    pub size_bytes: u64,
}

/// Binary `0x83` payload carried inside `OpResponse.payload`.
///
/// Exact byte layout:
/// `[exit_code: i32 LE][stderr_len: u16 LE][stderr]`
/// `[updated_refs_count: u32 LE]([old_len: u16 LE][old][new_len: u16 LE][new][ref_len: u16 LE][ref])*`
/// `[pack_artifacts_count: u32 LE]([kind: u8][name_len: u16 LE][name][sha256: 32][size: u64 LE])*`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitWorkerResponse {
    pub exit_code: i32,
    pub stderr: Vec<u8>,
    pub updated_refs: Vec<UpdatedRef>,
    pub pack_artifacts: Vec<PackArtifact>,
}

impl GitWorkerResponse {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let stderr_slice = &self.stderr[..self.stderr.len().min(MAX_STDERR_BYTES)];
        let mut out = Vec::with_capacity(
            4 + 2
                + stderr_slice.len()
                + 4
                + self.updated_refs.len() * 96
                + 4
                + self.pack_artifacts.len() * 64,
        );
        out.extend_from_slice(&self.exit_code.to_le_bytes());
        out.extend_from_slice(&(stderr_slice.len() as u16).to_le_bytes());
        out.extend_from_slice(stderr_slice);

        out.extend_from_slice(&(self.updated_refs.len() as u32).to_le_bytes());
        for r in &self.updated_refs {
            write_str_u16(&mut out, &r.old_sha)?;
            write_str_u16(&mut out, &r.new_sha)?;
            write_str_u16(&mut out, &r.refname)?;
        }

        out.extend_from_slice(&(self.pack_artifacts.len() as u32).to_le_bytes());
        for a in &self.pack_artifacts {
            out.push(a.kind);
            write_str_u16(&mut out, &a.name)?;
            out.extend_from_slice(&a.sha256);
            out.extend_from_slice(&a.size_bytes.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(src);
        let exit_code = cur.read_i32()?;
        let stderr_bytes = cur.read_bytes_u16()?;
        if stderr_bytes.len() > MAX_STDERR_BYTES {
            return Err(invalid_data("git-worker: stderr exceeds 8 KiB bound"));
        }
        let stderr = stderr_bytes.to_vec();

        let ref_count = cur.read_u32()? as usize;
        if ref_count > cur.remaining() / 6 {
            return Err(invalid_data("git-worker: truncated updated_refs"));
        }
        let mut updated_refs = Vec::with_capacity(ref_count);
        for _ in 0..ref_count {
            let old_sha = cur.read_str_u16()?.to_string();
            let new_sha = cur.read_str_u16()?.to_string();
            let refname = cur.read_str_u16()?.to_string();
            updated_refs.push(UpdatedRef {
                old_sha,
                new_sha,
                refname,
            });
        }

        let art_count = cur.read_u32()? as usize;
        // Minimum artifact size: 1 + 2 + 32 + 8 = 43 bytes.
        if art_count > cur.remaining() / 43 {
            return Err(invalid_data("git-worker: truncated pack_artifacts"));
        }
        let mut pack_artifacts = Vec::with_capacity(art_count);
        for _ in 0..art_count {
            let kind = cur.read_u8()?;
            let name = cur.read_str_u16()?.to_string();
            let sha256 = cur.read_array::<32>()?;
            let size_bytes = cur.read_u64()?;
            pack_artifacts.push(PackArtifact {
                kind,
                name,
                sha256,
                size_bytes,
            });
        }
        if !cur.is_empty() {
            return Err(invalid_data(
                "git-worker: trailing bytes in GitWorkerResponse",
            ));
        }
        Ok(Self {
            exit_code,
            stderr,
            updated_refs,
            pack_artifacts,
        })
    }
}

fn write_str_u16(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let b = s.as_bytes();
    if b.len() > u16::MAX as usize {
        return Err(invalid_data("git-worker: string exceeds u16::MAX"));
    }
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("git-worker: cursor overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| invalid_data("git-worker: unexpected EOF in binary payload"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_bytes_u16(&mut self) -> io::Result<&'a [u8]> {
        let len = self.read_u16()? as usize;
        self.take(len)
    }

    fn read_bytes_u32(&mut self) -> io::Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    fn read_str_u16(&mut self) -> io::Result<&'a str> {
        let b = self.read_bytes_u16()?;
        std::str::from_utf8(b).map_err(|_| invalid_data("git-worker: invalid utf-8 string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_git_worker_request_bytes() {
        let req = GitWorkerRequest {
            op: GitOp::ReceivePack,
            flags: REQ_FLAG_STATELESS_RPC | REQ_FLAG_HAS_STDIN | REQ_FLAG_INLINE_PACKS,
            repo_key: "hanzo/vm".into(),
            refs_blob: b"0123456789abcdef0123456789abcdef01234567 refs/heads/main\n".to_vec(),
            s3_endpoint: "s3://packs".into(),
            pack_manifest: vec![0xDE, 0xAD],
        };
        let encoded = req.encode().unwrap();

        let mut expected = Vec::new();
        expected.push(2); // op_code = receive-pack
        expected.push(0x0E); // flags = 0x02 | 0x04 | 0x08
        expected.extend_from_slice(&8u16.to_le_bytes()); // repo_key_len
        expected.extend_from_slice(b"hanzo/vm");
        expected.extend_from_slice(&57u32.to_le_bytes()); // refs_blob_len
        expected.extend_from_slice(b"0123456789abcdef0123456789abcdef01234567 refs/heads/main\n");
        expected.extend_from_slice(&10u16.to_le_bytes()); // s3_endpoint_len
        expected.extend_from_slice(b"s3://packs");
        expected.extend_from_slice(&2u32.to_le_bytes()); // pack_manifest_len
        expected.extend_from_slice(&[0xDE, 0xAD]);

        assert_eq!(encoded, expected);
        assert_eq!(GitWorkerRequest::decode(&encoded).unwrap(), req);
    }

    #[test]
    fn golden_zap_v2_op_request_and_stream_frame_header() {
        let payload = GitWorkerRequest {
            op: GitOp::UploadPack,
            flags: REQ_FLAG_STATELESS_RPC,
            repo_key: "a/b".into(),
            refs_blob: Vec::new(),
            s3_endpoint: String::new(),
            pack_manifest: Vec::new(),
        }
        .encode()
        .unwrap();

        let msg = encode_op_request(
            EDGE_FLAG_STREAMING,
            GitOp::UploadPack.as_op_id(),
            "req-1",
            &[],
            &payload,
        );
        // Verify 16-byte ZAP v2 header byte-for-byte.
        assert_eq!(&msg[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([msg[4], msg[5]]), 2);
        assert_eq!(u16::from_le_bytes([msg[6], msg[7]]), 0x8200);
        assert_eq!(u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]), 16);
        assert_eq!(
            u32::from_le_bytes([msg[12], msg[13], msg[14], msg[15]]) as usize,
            msg.len()
        );

        let view = decode_op_request(&msg).unwrap();
        assert_eq!(view.edge_flags, EDGE_FLAG_STREAMING);
        assert_eq!(view.op_id, "git-upload-pack");
        assert_eq!(view.stream_id, "req-1");
        assert_eq!(view.payload, payload.as_slice());

        // StreamFrame (0x84) golden check.
        let sf = encode_stream_frame("req-1", 7, STREAM_FLAG_DATA, b"PACK");
        assert_eq!(&sf[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([sf[6], sf[7]]), 0x8400);
        let sf_view = decode_stream_frame(&sf).unwrap();
        assert_eq!(sf_view.seq, 7);
        assert_eq!(sf_view.flags, STREAM_FLAG_DATA);
        assert_eq!(sf_view.stream_id, "req-1");
        assert_eq!(sf_view.data, b"PACK");
    }

    #[test]
    fn golden_git_worker_response_and_pack_manifest_roundtrip() {
        let digest = [0xABu8; 32];
        let manifest = vec![PackManifestEntry {
            kind: PACK_KIND_PACK,
            name: "pack-abc.pack".into(),
            sha256: digest,
            data: b"PACK\x00\x00\x00\x02".to_vec(),
        }];
        let enc_manifest = encode_pack_manifest(&manifest).unwrap();
        assert_eq!(decode_pack_manifest(&enc_manifest).unwrap(), manifest);

        let resp = GitWorkerResponse {
            exit_code: 0,
            stderr: b"ok\n".to_vec(),
            updated_refs: vec![UpdatedRef {
                old_sha: "0000000000000000000000000000000000000000".into(),
                new_sha: "1111111111111111111111111111111111111111".into(),
                refname: "refs/heads/main".into(),
            }],
            pack_artifacts: vec![PackArtifact {
                kind: PACK_KIND_PACK,
                name: "pack-111.pack".into(),
                sha256: digest,
                size_bytes: 4096,
            }],
        };
        let encoded = resp.encode().unwrap();
        assert_eq!(GitWorkerResponse::decode(&encoded).unwrap(), resp);

        let zap_resp = encode_op_response(200, EDGE_FLAG_STREAMING, &[], &encoded);
        assert_eq!(&zap_resp[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([zap_resp[6], zap_resp[7]]), 0x8300);
        let decoded = decode_op_response(&zap_resp).unwrap();
        assert_eq!(decoded.status, 200);
        assert_eq!(decoded.edge_flags, EDGE_FLAG_STREAMING);
        assert_eq!(GitWorkerResponse::decode(decoded.payload).unwrap(), resp);
    }

    #[test]
    fn wire_frame_be32_framing_roundtrip() {
        let msg = encode_stream_frame("s0", 0, STREAM_FLAG_END, &[]);
        let mut wire = Vec::new();
        let mut wbuf = Vec::new();
        write_zap_frame(&mut wire, &mut wbuf, &msg).unwrap();
        assert_eq!(
            u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize,
            msg.len()
        );

        let mut reader = io::Cursor::new(wire);
        let mut rbuf = Vec::new();
        assert!(read_zap_frame(&mut reader, &mut rbuf).unwrap());
        assert_eq!(rbuf, msg);
        assert!(!read_zap_frame(&mut reader, &mut rbuf).unwrap());
    }

    #[test]
    fn rejects_invalid_op_and_truncated_payloads() {
        assert!(GitOp::from_u8(0).is_err());
        assert!(GitOp::from_u8(5).is_err());
        assert!(GitWorkerRequest::decode(&[1, 0, 5, 0, b'a']).is_err());
        assert!(GitWorkerResponse::decode(&[0, 0, 0]).is_err());
        assert!(decode_op_request(b"BAD!").is_err());
    }
}
