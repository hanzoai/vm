use std::collections::HashMap;
use std::io::{self, Read, Write};

// I/O streams
pub const STDIN: u8 = 0x01;
pub const STDOUT: u8 = 0x02;
pub const STDERR: u8 = 0x03;

// Control
pub const RESIZE: u8 = 0x04;
pub const EXIT: u8 = 0x05;
pub const ERROR: u8 = 0x06;
pub const KILL: u8 = 0x07;

// Exec handshake
pub const EXEC_REQ: u8 = 0x10;
/// `EXEC_REQ` flag: caller sends no `STDIN` frames (`stdin` is `/dev/null`) and
/// requests that the guest keep the vsock connection open after `EXIT`.
pub const EXEC_FLAG_NO_STDIN: u16 = 0x0001;
/// `EXIT` flag: guest kept the vsock connection open in its request loop.
pub const EXIT_FLAG_KEEPALIVE: u16 = 0x0001;

// Mount handshake
pub const MOUNT_REQ: u8 = 0x11;
pub const MOUNT_RESP: u8 = 0x12;

// File I/O
pub const READ_FILE_REQ: u8 = 0x13;
pub const READ_FILE_RESP: u8 = 0x14;
pub const WRITE_FILE_REQ: u8 = 0x15;
pub const WRITE_FILE_DATA: u8 = 0x16;
pub const WRITE_FILE_RESP: u8 = 0x17;

// Port forwarding
pub const FWD_REQ: u8 = 0x20;
pub const FWD_RESP: u8 = 0x21;

// File watching
pub const WATCH_REQ: u8 = 0x30;
pub const WATCH_EVENT: u8 = 0x31;

// Filesystem operations
pub const MKDIR_REQ: u8 = 0x40;
pub const FS_OK_RESP: u8 = 0x41;
pub const READ_DIR_REQ: u8 = 0x42;
pub const READ_DIR_RESP: u8 = 0x43;
pub const STAT_REQ: u8 = 0x44;
pub const STAT_RESP: u8 = 0x45;
pub const REMOVE_REQ: u8 = 0x46;
pub const RENAME_REQ: u8 = 0x48;
pub const COPY_REQ: u8 = 0x4A;
pub const CHMOD_REQ: u8 = 0x4C;

// Overlay operations
pub const DISCARD_REQ: u8 = 0x4E;
pub const DISCARD_RESP: u8 = 0x4F;

// Download
pub const DOWNLOAD_REQ: u8 = 0x50;
pub const DOWNLOAD_PROGRESS: u8 = 0x51;

// Attestation. The request payload is 64 raw bytes and nothing else — the
// figure a hardware report is taken over. It carries no structure because the
// guest gives it none: it hands the bytes to the platform and hands back what
// the platform said. The response is a binary-encoded `(platform, Option<report>)`.
pub const ATTEST_REQ: u8 = 0x60;
pub const ATTEST_RESP: u8 = 0x61;

// Authentication. The first frame on every connection to the guest carries the
// run token (32 raw bytes); the guest acknowledges it with an empty AUTH_RESP.
// See `auth`.
pub const AUTH_REQ: u8 = 0x70;
pub const AUTH_RESP: u8 = 0x71;
// Rotation. After a guest is brought back from a snapshot the host replaces
// the token the snapshot held with a fresh one: REKEY_REQ carries the new
// token (32 raw bytes), accepted only on the control port after
// authentication, and the guest answers with an empty REKEY_RESP.
pub const REKEY_REQ: u8 = 0x72;
pub const REKEY_RESP: u8 = 0x73;

/// Fixed 20-byte ZAP1 binary frame header matching `hanzo/node/daemon/src/ha/zap.rs`:
/// `[b"ZAP1"][ver:u8][msg_type:u8][flags:u16 LE][len:u32 LE][req_id:u32 LE][crc32:u32 LE]`
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP1";
pub const ZAP_VERSION: u8 = 1;
pub const ZAP_HEADER_SIZE: usize = 20;
pub const MAX_FRAME: usize = 1 << 20; // 1 MiB

/// Compute IEEE CRC32 over header bytes `4..16` followed by `payload`.
pub fn compute_frame_crc(hdr: &[u8], payload: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&hdr[4..16]);
    h.update(payload);
    h.finalize()
}

/// Encode a 20-byte CRC-protected ZAP1 header for `payload`.
pub fn encode_header(
    msg_type: u8,
    flags: u16,
    req_id: u32,
    payload: &[u8],
) -> [u8; ZAP_HEADER_SIZE] {
    let mut hdr = [0u8; ZAP_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&ZAP_MAGIC);
    hdr[4] = ZAP_VERSION;
    hdr[5] = msg_type;
    hdr[6..8].copy_from_slice(&flags.to_le_bytes());
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&req_id.to_le_bytes());
    let crc = compute_frame_crc(&hdr, payload);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

/// Parse and validate a 20-byte ZAP1 header without checking payload CRC yet.
pub fn parse_header(
    hdr: &[u8; ZAP_HEADER_SIZE],
    max_len: usize,
) -> io::Result<(u8, u16, usize, u32, u32)> {
    if hdr[0..4] != ZAP_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zap: invalid frame magic (expected ZAP1)",
        ));
    }
    if hdr[4] != ZAP_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: unsupported frame version: {}", hdr[4]),
        ));
    }
    let msg_type = hdr[5];
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let plen = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if plen > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame payload exceeds limit: {plen}"),
        ));
    }
    let req_id = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let want_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    Ok((msg_type, flags, plen, req_id, want_crc))
}

/// Assemble a complete ZAP1 binary frame into a single contiguous buffer.
pub fn encode_frame(msg_type: u8, flags: u16, req_id: u32, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame payload exceeds limit: {}", payload.len()),
        ));
    }
    let hdr = encode_header(msg_type, flags, req_id, payload);
    let mut buf = Vec::with_capacity(ZAP_HEADER_SIZE + payload.len());
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(payload);
    Ok(buf)
}

fn write_all_vectored(w: &mut impl Write, mut hdr: &[u8], mut payload: &[u8]) -> io::Result<()> {
    while !hdr.is_empty() || !payload.is_empty() {
        let n = if hdr.is_empty() {
            w.write(payload)
        } else if payload.is_empty() {
            w.write(hdr)
        } else {
            w.write_vectored(&[io::IoSlice::new(hdr), io::IoSlice::new(payload)])
        };
        match n {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zap: failed to write whole frame",
                ));
            }
            Ok(n) => {
                if n >= hdr.len() {
                    let rem = n - hdr.len();
                    hdr = &[];
                    payload = &payload[rem..];
                } else {
                    hdr = &hdr[n..];
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write a ZAP1 binary frame with an explicit `max_len` payload ceiling and zero heap allocations.
pub fn write_zap_frame_max(
    w: &mut impl Write,
    msg_type: u8,
    flags: u16,
    req_id: u32,
    payload: &[u8],
    max_len: usize,
) -> io::Result<()> {
    if payload.len() > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame payload exceeds limit: {}", payload.len()),
        ));
    }
    const SMALL_STACK_LIMIT: usize = 512;
    const LARGE_STACK_LIMIT: usize = 4096;
    let hdr = encode_header(msg_type, flags, req_id, payload);
    if payload.len() <= SMALL_STACK_LIMIT {
        let total = ZAP_HEADER_SIZE + payload.len();
        let mut stack = [0u8; ZAP_HEADER_SIZE + SMALL_STACK_LIMIT];
        stack[..ZAP_HEADER_SIZE].copy_from_slice(&hdr);
        stack[ZAP_HEADER_SIZE..total].copy_from_slice(payload);
        w.write_all(&stack[..total])?;
    } else if payload.len() <= LARGE_STACK_LIMIT {
        let total = ZAP_HEADER_SIZE + payload.len();
        let mut stack = [0u8; ZAP_HEADER_SIZE + LARGE_STACK_LIMIT];
        stack[..ZAP_HEADER_SIZE].copy_from_slice(&hdr);
        stack[ZAP_HEADER_SIZE..total].copy_from_slice(payload);
        w.write_all(&stack[..total])?;
    } else {
        write_all_vectored(w, &hdr, payload)?;
    }
    w.flush()
}

/// Write a ZAP1 binary frame with explicit flags and request ID with zero heap allocations.
pub fn write_zap_frame(
    w: &mut impl Write,
    msg_type: u8,
    flags: u16,
    req_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    write_zap_frame_max(w, msg_type, flags, req_id, payload, MAX_FRAME)
}

/// Read a single CRC-verified ZAP1 frame into a caller-owned reusable `payload` buffer.
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub fn read_zap_frame_into(
    r: &mut impl Read,
    max_len: usize,
    payload: &mut Vec<u8>,
) -> io::Result<Option<(u8, u16, u32)>> {
    let mut hdr = [0u8; ZAP_HEADER_SIZE];
    let mut read_so_far = 0;
    while read_so_far < ZAP_HEADER_SIZE {
        match r.read(&mut hdr[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zap: truncated frame header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let (msg_type, flags, plen, req_id, want_crc) = parse_header(&hdr, max_len)?;
    payload.resize(plen, 0);
    if plen > 0 {
        r.read_exact(payload)?;
    }
    let got_crc = compute_frame_crc(&hdr, payload);
    if got_crc != want_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame CRC32 mismatch: want {want_crc:08x} got {got_crc:08x}"),
        ));
    }
    Ok(Some((msg_type, flags, req_id)))
}

/// Decoded ZAP1 frame tuple: `(msg_type, flags, req_id, payload)`.
pub type ZapFrame = (u8, u16, u32, Vec<u8>);

/// Read a single CRC-verified ZAP1 frame. Returns `Ok(None)` on clean EOF at frame boundary.
pub fn read_zap_frame(r: &mut impl Read, max_len: usize) -> io::Result<Option<ZapFrame>> {
    let mut payload = Vec::new();
    match read_zap_frame_into(r, max_len, &mut payload)? {
        Some((msg_type, flags, req_id)) => Ok(Some((msg_type, flags, req_id, payload))),
        None => Ok(None),
    }
}

/// Write a ZAP1 binary frame with `flags = 0` and `req_id = 0` in one `write_all`.
pub fn write_frame(w: &mut impl Write, msg_type: u8, payload: &[u8]) -> io::Result<()> {
    write_zap_frame(w, msg_type, 0, 0, payload)
}

/// Read a single CRC-verified ZAP1 frame. Returns `None` on clean EOF, `Err` on
/// protocol violations, CRC mismatches, or I/O errors.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    Ok(read_zap_frame(r, MAX_FRAME)?.map(|(msg_type, _, _, payload)| (msg_type, payload)))
}

/// Encode `msg` with the deterministic binary codec and send it as a ZAP1 frame
/// with explicit `flags`, `req_id`, and `max_len` in a single contiguous buffer.
pub fn send_bin_max<T: BinCodec>(
    w: &mut impl Write,
    msg_type: u8,
    flags: u16,
    req_id: u32,
    msg: &T,
    max_len: usize,
) -> io::Result<()> {
    let mut writer = BinWriter::with_capacity(ZAP_HEADER_SIZE + 64);
    writer.buf.resize(ZAP_HEADER_SIZE, 0);
    msg.encode_bin(&mut writer);
    let plen = writer.buf.len() - ZAP_HEADER_SIZE;
    if plen > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame payload exceeds limit: {plen}"),
        ));
    }
    let hdr = encode_header(msg_type, flags, req_id, &writer.buf[ZAP_HEADER_SIZE..]);
    writer.buf[..ZAP_HEADER_SIZE].copy_from_slice(&hdr);
    w.write_all(&writer.buf)?;
    w.flush()
}

/// Encode `msg` with the deterministic binary codec and send it as a ZAP1 frame
/// with explicit `flags` and `req_id`.
pub fn send_bin_with_flags<T: BinCodec>(
    w: &mut impl Write,
    msg_type: u8,
    flags: u16,
    req_id: u32,
    msg: &T,
) -> io::Result<()> {
    send_bin_max(w, msg_type, flags, req_id, msg, MAX_FRAME)
}

/// Encode `msg` with the deterministic binary codec and send it as a ZAP1 frame
/// in a single contiguous buffer + single write syscall.
pub fn send_bin<T: BinCodec>(w: &mut impl Write, msg_type: u8, msg: &T) -> io::Result<()> {
    send_bin_with_flags(w, msg_type, 0, 0, msg)
}

/// Try to parse a complete, CRC-verified ZAP1 frame from the front of `buf`.
/// Returns `Some((msg_type, payload_start, total_len))` if a valid full frame is available.
pub fn try_parse(buf: &[u8]) -> Option<(u8, usize, usize)> {
    if buf.len() < ZAP_HEADER_SIZE {
        return None;
    }
    let hdr: &[u8; ZAP_HEADER_SIZE] = buf[..ZAP_HEADER_SIZE].try_into().ok()?;
    let (msg_type, _flags, plen, _req_id, want_crc) = parse_header(hdr, MAX_FRAME).ok()?;
    let total = ZAP_HEADER_SIZE.checked_add(plen)?;
    if buf.len() < total {
        return None;
    }
    let payload = &buf[ZAP_HEADER_SIZE..total];
    if compute_frame_crc(hdr, payload) != want_crc {
        return None;
    }
    Some((msg_type, ZAP_HEADER_SIZE, total))
}

/// Build a RESIZE payload: `[u16 BE rows][u16 BE cols]`.
pub fn resize_payload(rows: u16, cols: u16) -> [u8; 4] {
    let mut buf = [0u8; 4];
    buf[0..2].copy_from_slice(&rows.to_be_bytes());
    buf[2..4].copy_from_slice(&cols.to_be_bytes());
    buf
}

/// Parse a RESIZE payload into (rows, cols).
pub fn parse_resize(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() < 4 {
        return None;
    }
    let rows = u16::from_be_bytes([payload[0], payload[1]]);
    let cols = u16::from_be_bytes([payload[2], payload[3]]);
    Some((rows, cols))
}

/// Build an EXIT payload: `[i32 BE code]`.
pub fn exit_payload(code: i32) -> [u8; 4] {
    code.to_be_bytes()
}

/// Parse an EXIT payload into an i32 exit code.
pub fn parse_exit_code(payload: &[u8]) -> Option<i32> {
    if payload.len() < 4 {
        return None;
    }
    Some(i32::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3],
    ]))
}

// ── Deterministic binary payload codec (matching `ha/zap.rs` LE primitives) ──

pub struct BinWriter {
    pub buf: Vec<u8>,
}

impl BinWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn bool(&mut self, v: bool) {
        self.u8(if v { 1 } else { 0 });
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i64(&mut self, v: i64) {
        self.u64(v as u64);
    }

    pub fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
    }

    pub fn opt_bool(&mut self, v: Option<bool>) {
        match v {
            None => self.u8(0),
            Some(b) => {
                self.u8(1);
                self.bool(b);
            }
        }
    }

    pub fn opt_u16(&mut self, v: Option<u16>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u16(n);
            }
        }
    }

    pub fn opt_u32(&mut self, v: Option<u32>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u32(n);
            }
        }
    }

    pub fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u64(n);
            }
        }
    }

    pub fn opt_str(&mut self, s: Option<&str>) {
        match s {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                self.str(v);
            }
        }
    }

    pub fn opt_bytes(&mut self, b: Option<&[u8]>) {
        match b {
            None => self.u32(0xffff_ffff),
            Some(slice) => {
                self.u32(slice.len() as u32);
                self.buf.extend_from_slice(slice);
            }
        }
    }

    pub fn vec_str(&mut self, items: &[String]) {
        self.u32(items.len() as u32);
        for item in items {
            self.str(item);
        }
    }

    /// Encode a string map deterministically by sorting keys before writing.
    pub fn map_str(&mut self, map: &HashMap<String, String>) {
        let len = map.len();
        self.u32(len as u32);
        if len == 0 {
            return;
        }
        if len == 1 {
            if let Some((k, v)) = map.iter().next() {
                self.str(k);
                self.str(v);
            }
            return;
        }
        let mut entries: Vec<(&String, &String)> = map.iter().collect();
        entries.sort_by_key(|(k, _)| *k);
        for (k, v) in entries {
            self.str(k);
            self.str(v);
        }
    }
}

pub struct BinReader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> BinReader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, off: 0 }
    }

    fn short() -> io::Error {
        io::Error::new(io::ErrorKind::UnexpectedEof, "zap: truncated payload")
    }

    fn invalid(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    pub fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.off)
    }

    pub fn u8(&mut self) -> io::Result<u8> {
        if self.off + 1 > self.b.len() {
            return Err(Self::short());
        }
        let v = self.b[self.off];
        self.off += 1;
        Ok(v)
    }

    pub fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Self::invalid("zap: invalid bool byte")),
        }
    }

    pub fn u16(&mut self) -> io::Result<u16> {
        if self.off + 2 > self.b.len() {
            return Err(Self::short());
        }
        let v = u16::from_le_bytes([self.b[self.off], self.b[self.off + 1]]);
        self.off += 2;
        Ok(v)
    }

    pub fn u32(&mut self) -> io::Result<u32> {
        if self.off + 4 > self.b.len() {
            return Err(Self::short());
        }
        let v = u32::from_le_bytes([
            self.b[self.off],
            self.b[self.off + 1],
            self.b[self.off + 2],
            self.b[self.off + 3],
        ]);
        self.off += 4;
        Ok(v)
    }

    pub fn u64(&mut self) -> io::Result<u64> {
        if self.off + 8 > self.b.len() {
            return Err(Self::short());
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.b[self.off..self.off + 8]);
        self.off += 8;
        Ok(u64::from_le_bytes(arr))
    }

    pub fn i64(&mut self) -> io::Result<i64> {
        Ok(self.u64()? as i64)
    }

    pub fn str(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        if n > self.remaining() {
            return Err(Self::short());
        }
        let s = std::str::from_utf8(&self.b[self.off..self.off + n])
            .map_err(|_| Self::invalid("zap: invalid UTF-8 string"))?
            .to_owned();
        self.off += n;
        Ok(s)
    }

    pub fn opt_bool(&mut self) -> io::Result<Option<bool>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.bool()?)),
            _ => Err(Self::invalid("zap: invalid option tag")),
        }
    }

    pub fn opt_u16(&mut self) -> io::Result<Option<u16>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u16()?)),
            _ => Err(Self::invalid("zap: invalid option tag")),
        }
    }

    pub fn opt_u32(&mut self) -> io::Result<Option<u32>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32()?)),
            _ => Err(Self::invalid("zap: invalid option tag")),
        }
    }

    pub fn opt_u64(&mut self) -> io::Result<Option<u64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(Self::invalid("zap: invalid option tag")),
        }
    }

    pub fn opt_str(&mut self) -> io::Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            _ => Err(Self::invalid("zap: invalid option tag")),
        }
    }

    pub fn opt_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        let n = self.u32()?;
        if n == 0xffff_ffff {
            return Ok(None);
        }
        let n = n as usize;
        if n > self.remaining() {
            return Err(Self::short());
        }
        let out = self.b[self.off..self.off + n].to_vec();
        self.off += n;
        Ok(Some(out))
    }

    pub fn vec_str(&mut self) -> io::Result<Vec<String>> {
        let count = self.u32()? as usize;
        if count > self.remaining() / 4 {
            return Err(Self::short());
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.str()?);
        }
        Ok(out)
    }

    pub fn map_str(&mut self) -> io::Result<HashMap<String, String>> {
        let count = self.u32()? as usize;
        if count > self.remaining() / 8 {
            return Err(Self::short());
        }
        let mut out = HashMap::with_capacity(count);
        for _ in 0..count {
            let k = self.str()?;
            let v = self.str()?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn finish(self) -> io::Result<()> {
        if self.off != self.b.len() {
            return Err(Self::invalid("zap: trailing bytes in payload"));
        }
        Ok(())
    }
}

/// Deterministic binary wire codec for ZAP1 payloads.
pub trait BinCodec: Sized {
    fn encode_bin(&self, w: &mut BinWriter);
    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self>;

    fn to_bin_bytes(&self) -> Vec<u8> {
        let mut w = BinWriter::with_capacity(64);
        self.encode_bin(&mut w);
        w.buf
    }

    fn from_bin_bytes(bytes: &[u8]) -> io::Result<Self> {
        let mut r = BinReader::new(bytes);
        let value = Self::decode_bin(&mut r)?;
        r.finish()?;
        Ok(value)
    }
}

/// Encode `vm_measure::attest::Status` fields without JSON.
pub fn encode_attest_status(platform: &str, report: Option<&str>) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16 + platform.len() + report.map_or(0, str::len));
    w.str(platform);
    w.opt_str(report);
    w.buf
}

/// Decode `vm_measure::attest::Status` fields without JSON.
pub fn decode_attest_status(bytes: &[u8]) -> io::Result<(String, Option<String>)> {
    let mut r = BinReader::new(bytes);
    let platform = r.str()?;
    let report = r.opt_str()?;
    r.finish()?;
    Ok((platform, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn zap1_header_layout_and_crc_roundtrip() {
        let payload = b"binary-payload";
        let wire = encode_frame(EXEC_REQ, 0x0102, 0x0304_0506, payload).unwrap();
        assert_eq!(&wire[0..4], b"ZAP1");
        assert_eq!(wire[4], 1);
        assert_eq!(wire[5], EXEC_REQ);
        assert_eq!(u16::from_le_bytes([wire[6], wire[7]]), 0x0102);
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            payload.len() as u32
        );
        assert_eq!(
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]),
            0x0304_0506
        );
        let mut cur = Cursor::new(&wire);
        let (msg_type, flags, req_id, got) = read_zap_frame(&mut cur, MAX_FRAME).unwrap().unwrap();
        assert_eq!(msg_type, EXEC_REQ);
        assert_eq!(flags, 0x0102);
        assert_eq!(req_id, 0x0304_0506);
        assert_eq!(got, payload);
        assert_eq!(
            try_parse(&wire),
            Some((EXEC_REQ, ZAP_HEADER_SIZE, wire.len()))
        );
    }

    #[test]
    fn zap1_rejects_legacy_bad_magic_bad_ver_and_crc_mismatch() {
        // Legacy [u32 BE len][u8 type][payload]
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&5u32.to_be_bytes());
        legacy.push(EXEC_REQ);
        legacy.extend_from_slice(b"test");
        assert!(read_frame(&mut Cursor::new(&legacy)).is_err());

        let mut good = encode_frame(MOUNT_REQ, 0, 7, b"abc").unwrap();
        let mut bad_ver = good.clone();
        bad_ver[4] = 2;
        assert!(read_frame(&mut Cursor::new(&bad_ver)).is_err());

        // Bit-flip payload -> CRC mismatch
        good[ZAP_HEADER_SIZE] ^= 0x01;
        assert!(read_frame(&mut Cursor::new(&good)).is_err());
        assert_eq!(try_parse(&good), None);
    }

    #[test]
    fn attest_status_roundtrips_and_rejects_trailing_bytes() {
        let enc = encode_attest_status("sev-snp", Some("deadbeef"));
        assert_eq!(
            decode_attest_status(&enc).unwrap(),
            ("sev-snp".into(), Some("deadbeef".into()))
        );
        let mut extra = enc;
        extra.push(0);
        assert!(decode_attest_status(&extra).is_err());
    }

    #[test]
    fn bin_reader_rejects_invalid_bool_and_utf8() {
        let mut r = BinReader::new(&[2]);
        assert!(r.bool().is_err());
        let mut w = BinWriter::with_capacity(8);
        w.u32(2);
        w.u8(0xff);
        w.u8(0xfe);
        let mut r = BinReader::new(&w.buf);
        assert!(r.str().is_err());
    }

    #[test]
    fn write_zap_frame_large_vectored_and_reusable_read_roundtrip() {
        let large = vec![0x5Au8; 16 * 1024 + 13];
        let mut wire = Vec::new();
        write_zap_frame(&mut wire, STDOUT, 0x0012, 99, &large).unwrap();
        write_zap_frame(&mut wire, STDIN, 0x0001, 100, b"small").unwrap();

        let mut cur = Cursor::new(&wire);
        let mut reuse = Vec::new();
        let (mt1, fl1, id1) = read_zap_frame_into(&mut cur, MAX_FRAME, &mut reuse)
            .unwrap()
            .unwrap();
        assert_eq!((mt1, fl1, id1), (STDOUT, 0x0012, 99));
        assert_eq!(reuse, large);
        let cap_after_large = reuse.capacity();

        let (mt2, fl2, id2) = read_zap_frame_into(&mut cur, MAX_FRAME, &mut reuse)
            .unwrap()
            .unwrap();
        assert_eq!((mt2, fl2, id2), (STDIN, 0x0001, 100));
        assert_eq!(reuse, b"small");
        assert_eq!(reuse.capacity(), cap_after_large);
        assert!(read_zap_frame_into(&mut cur, MAX_FRAME, &mut reuse)
            .unwrap()
            .is_none());
    }
}
