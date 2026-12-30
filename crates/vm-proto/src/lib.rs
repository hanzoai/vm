use std::collections::HashMap;
use std::io;

use frame::{BinCodec, BinReader, BinWriter};

/// Canonical Zero-Copy Application Protocol (`ZAP\0` v2) views and builders.
pub mod zap;

/// Pure binary ZAP1 framing for vsock and runtime communication.
///
/// Frame format (20-byte header, matching `hanzo/node/daemon/src/ha/zap.rs`):
/// `[b"ZAP1"][ver:u8][msg_type:u8][flags:u16 LE][len:u32 LE][req_id:u32 LE][crc32:u32 LE][payload...]`
pub mod frame;

/// The per-run token that gates every connection to a guest.
pub mod auth;

/// The vsock address each guest holds, one allocator for every backend.
pub mod cid;

/// Who owns a shared file in the guest: one id translation for every backend.
pub mod owner;

/// A share served by a hanzoai/vfs Volume: `vfs+unix:<socket>`.
pub mod volume;

/// Workload-aware virtio-fs cache modes (`Direct` vs `Writeback`) and share specs.
pub mod vfs;

pub use vfs::{VirtioFsCacheMode, VirtioFsShareSpec, MAX_VIRTIO_FS_TAG_LEN};

/// OS-native GPU acceleration modes, host capabilities, and bridge protocol constants.
pub mod gpu;

pub use gpu::{
    validate_loopback_endpoint, GpuMode, GpuPlan, HostGpuCapability, DEFAULT_GPU_BRIDGE_HOST_PORT,
    DEFAULT_GPU_HOST_ENDPOINT, GUEST_ENV_GPU_BACKEND, GUEST_ENV_GPU_BRIDGE,
    GUEST_ENV_GPU_BRIDGE_HTTP, GUEST_ENV_HYPERVISOR, VSOCK_PORT_GPU_BRIDGE,
};

// --- Exec protocol ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRlimit {
    pub resource: String,
    pub soft: u64,
    pub hard: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub tty: Option<bool>,
    pub rows: Option<u16>,
    pub cols: Option<u16>,
    pub cwd: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub additional_gids: Vec<u32>,
    pub no_new_privileges: bool,
    pub rlimits: Vec<ExecRlimit>,
}

impl ExecRequest {
    /// True when any process-isolation field (uid/gid/groups/no_new_privileges/rlimits) is set.
    pub fn has_isolation(&self) -> bool {
        self.uid.is_some()
            || self.gid.is_some()
            || !self.additional_gids.is_empty()
            || self.no_new_privileges
            || !self.rlimits.is_empty()
    }
}

impl BinCodec for ExecRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.vec_str(&self.argv);
        w.map_str(&self.env);
        w.opt_bool(self.tty);
        w.opt_u16(self.rows);
        w.opt_u16(self.cols);
        w.opt_str(self.cwd.as_deref());
        if self.has_isolation() {
            w.opt_u32(self.uid);
            w.opt_u32(self.gid);
            w.u32(self.additional_gids.len() as u32);
            for &g in &self.additional_gids {
                w.u32(g);
            }
            w.bool(self.no_new_privileges);
            w.u32(self.rlimits.len() as u32);
            for rl in &self.rlimits {
                w.str(&rl.resource);
                w.u64(rl.soft);
                w.u64(rl.hard);
            }
        }
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        let argv = r.vec_str()?;
        let env = r.map_str()?;
        let tty = r.opt_bool()?;
        let rows = r.opt_u16()?;
        let cols = r.opt_u16()?;
        let cwd = r.opt_str()?;
        let (uid, gid, additional_gids, no_new_privileges, rlimits) = if r.remaining() > 0 {
            let uid = r.opt_u32()?;
            let gid = r.opt_u32()?;
            let gid_count = r.u32()? as usize;
            if gid_count > r.remaining() / 4 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zap: truncated ExecRequest additional_gids",
                ));
            }
            let mut additional_gids = Vec::with_capacity(gid_count);
            for _ in 0..gid_count {
                additional_gids.push(r.u32()?);
            }
            let no_new_privileges = r.bool()?;
            let rl_count = r.u32()? as usize;
            if rl_count > r.remaining() / 20 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zap: truncated ExecRequest rlimits",
                ));
            }
            let mut rlimits = Vec::with_capacity(rl_count);
            for _ in 0..rl_count {
                let resource = r.str()?;
                let soft = r.u64()?;
                let hard = r.u64()?;
                rlimits.push(ExecRlimit {
                    resource,
                    soft,
                    hard,
                });
            }
            (uid, gid, additional_gids, no_new_privileges, rlimits)
        } else {
            (None, None, Vec::new(), false, Vec::new())
        };
        Ok(Self {
            argv,
            env,
            tty,
            rows,
            cols,
            cwd,
            uid,
            gid,
            additional_gids,
            no_new_privileges,
            rlimits,
        })
    }
}

// --- Port forwarding protocol ---

/// A host:guest port mapping for port forwarding over vsock.
#[derive(Debug, Clone)]
pub struct PortMapping {
    pub host_port: u16,
    pub guest_port: u16,
}

/// Sent by the host over vsock to request forwarding to a guest port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    pub port: u16,
}

impl BinCodec for ForwardRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u16(self.port);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self { port: r.u16()? })
    }
}

/// Sent by the guest in response to a ForwardRequest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardResponse {
    pub status: String,
    pub message: Option<String>,
}

impl BinCodec for ForwardResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.status);
        w.opt_str(self.message.as_deref());
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            status: r.str()?,
            message: r.opt_str()?,
        })
    }
}

// --- Mount protocol ---

/// Sent by the host over vsock to instruct the guest to mount a virtiofs device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRequest {
    pub tag: String,
    pub guest_path: String,
    /// When true (default), guest mounts via overlay (writes go to tmpfs).
    /// When false, guest mounts VirtioFS directly (writes go to host).
    pub read_only: bool,
}

impl BinCodec for MountRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.tag);
        w.str(&self.guest_path);
        w.bool(self.read_only);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            tag: r.str()?,
            guest_path: r.str()?,
            read_only: r.bool()?,
        })
    }
}

/// Sent by the guest in response to a MountRequest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountResponse {
    pub tag: String,
    pub ok: bool,
    pub error: Option<String>,
}

impl BinCodec for MountResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.tag);
        w.bool(self.ok);
        w.opt_str(self.error.as_deref());
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            tag: r.str()?,
            ok: r.bool()?,
            error: r.opt_str()?,
        })
    }
}

// --- File I/O protocol ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFileRequest {
    pub path: String,
}

impl BinCodec for ReadFileRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self { path: r.str()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteFileRequest {
    pub path: String,
    pub len: u64,
}

impl BinCodec for WriteFileRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
        w.u64(self.len);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            path: r.str()?,
            len: r.u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteFileResponse {
    pub ok: bool,
    pub error: Option<String>,
}

impl BinCodec for WriteFileResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.bool(self.ok);
        w.opt_str(self.error.as_deref());
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            ok: r.bool()?,
            error: r.opt_str()?,
        })
    }
}

// --- Filesystem operations protocol ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsOkResponse {
    pub ok: bool,
    pub error: Option<String>,
}

impl BinCodec for FsOkResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.bool(self.ok);
        w.opt_str(self.error.as_deref());
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            ok: r.bool()?,
            error: r.opt_str()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRequest {
    pub url: String,
    pub path: String,
    /// If true, decompress .tar.gz and extract to `path` as a directory.
    pub extract: bool,
    /// When extracting, strip N leading path components from each entry,
    /// mirroring `tar --strip-components=N`. Defaults to 0 (keep paths as-is).
    /// Use `1` for releases wrapped in a single top-level directory
    /// (Node.js, Pi, etc.) so `node-v22/bin/node` becomes `bin/node`.
    pub strip_components: u32,
}

impl BinCodec for DownloadRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.url);
        w.str(&self.path);
        w.bool(self.extract);
        w.u32(self.strip_components);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            url: r.str()?,
            path: r.str()?,
            extract: r.bool()?,
            strip_components: r.u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
}

impl BinCodec for DownloadProgress {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u64(self.bytes_downloaded);
        w.opt_u64(self.total_bytes);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            bytes_downloaded: r.u64()?,
            total_bytes: r.opt_u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkdirRequest {
    pub path: String,
    pub recursive: bool,
}

impl BinCodec for MkdirRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
        w.bool(self.recursive);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            path: r.str()?,
            recursive: r.bool()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDirRequest {
    pub path: String,
}

impl BinCodec for ReadDirRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self { path: r.str()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub entry_type: String,
    pub size: u64,
}

impl BinCodec for DirEntry {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.name);
        w.str(&self.entry_type);
        w.u64(self.size);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            name: r.str()?,
            entry_type: r.str()?,
            size: r.u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadDirResponse {
    pub entries: Vec<DirEntry>,
}

impl BinCodec for ReadDirResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u32(self.entries.len() as u32);
        for entry in &self.entries {
            entry.encode_bin(w);
        }
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        let count = r.u32()? as usize;
        if count > r.remaining() / 16 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "zap: truncated ReadDirResponse",
            ));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(DirEntry::decode_bin(r)?);
        }
        Ok(Self { entries })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatRequest {
    pub path: String,
}

impl BinCodec for StatRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self { path: r.str()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatResponse {
    pub size: u64,
    pub mode: u32,
    pub mtime: u64,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

impl BinCodec for StatResponse {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.u64(self.size);
        w.u32(self.mode);
        w.u64(self.mtime);
        w.bool(self.is_dir);
        w.bool(self.is_file);
        w.bool(self.is_symlink);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            size: r.u64()?,
            mode: r.u32()?,
            mtime: r.u64()?,
            is_dir: r.bool()?,
            is_file: r.bool()?,
            is_symlink: r.bool()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveRequest {
    pub path: String,
    pub recursive: bool,
}

impl BinCodec for RemoveRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
        w.bool(self.recursive);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            path: r.str()?,
            recursive: r.bool()?,
        })
    }
}

/// Discard overlay changes for a file: removes it from the overlay upper dir,
/// revealing the original host version from the lower layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardRequest {
    /// Path relative to the overlay mount (e.g., "/workspace/src/main.rs")
    pub path: String,
}

impl BinCodec for DiscardRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self { path: r.str()? })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
}

impl BinCodec for RenameRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.old_path);
        w.str(&self.new_path);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            old_path: r.str()?,
            new_path: r.str()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRequest {
    pub src: String,
    pub dst: String,
    pub recursive: bool,
}

impl BinCodec for CopyRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.src);
        w.str(&self.dst);
        w.bool(self.recursive);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            src: r.str()?,
            dst: r.str()?,
            recursive: r.bool()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChmodRequest {
    pub path: String,
    pub mode: u32,
}

impl BinCodec for ChmodRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
        w.u32(self.mode);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            path: r.str()?,
            mode: r.u32()?,
        })
    }
}

// --- File watching protocol ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchRequest {
    pub path: String,
    pub recursive: bool,
}

impl BinCodec for WatchRequest {
    fn encode_bin(&self, w: &mut BinWriter) {
        w.str(&self.path);
        w.bool(self.recursive);
    }

    fn decode_bin(r: &mut BinReader<'_>) -> io::Result<Self> {
        Ok(Self {
            path: r.str()?,
            recursive: r.bool()?,
        })
    }
}

/// Binary watch event kinds.
pub mod watch_kind {
    pub const CREATE: u8 = 0x01;
    pub const MODIFY: u8 = 0x02;
    pub const DELETE: u8 = 0x03;
    pub const RENAME: u8 = 0x04;
}

/// A filesystem watch event. Binary format: `[u8 kind][path bytes...]`
#[derive(Debug, Clone)]
pub struct WatchEvent {
    pub kind: u8,
    pub path: String,
}

impl WatchEvent {
    /// Encode to binary payload for a WATCH_EVENT frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + self.path.len());
        buf.push(self.kind);
        buf.extend_from_slice(self.path.as_bytes());
        buf
    }

    /// Decode from binary payload of a WATCH_EVENT frame.
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.is_empty() {
            return None;
        }
        let kind = payload[0];
        let path = std::str::from_utf8(&payload[1..]).ok()?.to_string();
        Some(Self { kind, path })
    }
}

pub const VSOCK_PORT: u32 = 1024;
pub const VSOCK_PORT_FORWARD: u32 = 1025;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_request_binary_roundtrips() {
        let req = MountRequest {
            tag: "mount0".into(),
            guest_path: "/workspace".into(),
            read_only: false,
        };
        let bytes = req.to_bin_bytes();
        let req2 = MountRequest::from_bin_bytes(&bytes).unwrap();
        assert_eq!(req2, req);
    }

    #[test]
    fn exec_request_env_encoding_is_deterministic() {
        let mut env_a = HashMap::new();
        env_a.insert("Z".into(), "1".into());
        env_a.insert("A".into(), "2".into());
        env_a.insert("M".into(), "3".into());
        let mut env_b = HashMap::new();
        env_b.insert("A".into(), "2".into());
        env_b.insert("M".into(), "3".into());
        env_b.insert("Z".into(), "1".into());

        let req_a = ExecRequest {
            argv: vec!["/bin/sh".into(), "-c".into(), "id".into()],
            env: env_a,
            tty: Some(true),
            rows: Some(24),
            cols: Some(80),
            cwd: Some("/workspace".into()),
            uid: Some(1000),
            gid: Some(1000),
            additional_gids: vec![44, 100],
            no_new_privileges: true,
            rlimits: vec![ExecRlimit {
                resource: "RLIMIT_NOFILE".into(),
                soft: 4096,
                hard: 8192,
            }],
        };
        let req_b = ExecRequest {
            argv: vec!["/bin/sh".into(), "-c".into(), "id".into()],
            env: env_b,
            tty: Some(true),
            rows: Some(24),
            cols: Some(80),
            cwd: Some("/workspace".into()),
            uid: Some(1000),
            gid: Some(1000),
            additional_gids: vec![44, 100],
            no_new_privileges: true,
            rlimits: vec![ExecRlimit {
                resource: "RLIMIT_NOFILE".into(),
                soft: 4096,
                hard: 8192,
            }],
        };
        let ba = req_a.to_bin_bytes();
        let bb = req_b.to_bin_bytes();
        assert_eq!(ba, bb);
        assert_eq!(ExecRequest::from_bin_bytes(&ba).unwrap(), req_a);
    }

    #[test]
    fn all_fs_and_forward_types_roundtrip_binary() {
        let fwd = ForwardRequest { port: 8080 };
        assert_eq!(
            ForwardRequest::from_bin_bytes(&fwd.to_bin_bytes()).unwrap(),
            fwd
        );
        let fwd_r = ForwardResponse {
            status: "ok".into(),
            message: None,
        };
        assert_eq!(
            ForwardResponse::from_bin_bytes(&fwd_r.to_bin_bytes()).unwrap(),
            fwd_r
        );
        let rd = ReadDirResponse {
            entries: vec![DirEntry {
                name: "main.rs".into(),
                entry_type: "file".into(),
                size: 42,
            }],
        };
        assert_eq!(
            ReadDirResponse::from_bin_bytes(&rd.to_bin_bytes()).unwrap(),
            rd
        );
        let st = StatResponse {
            size: 123,
            mode: 0o644,
            mtime: 999,
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert_eq!(
            StatResponse::from_bin_bytes(&st.to_bin_bytes()).unwrap(),
            st
        );
        let dl = DownloadRequest {
            url: "https://example.com/a.tar.gz".into(),
            path: "/opt/a".into(),
            extract: true,
            strip_components: 1,
        };
        assert_eq!(
            DownloadRequest::from_bin_bytes(&dl.to_bin_bytes()).unwrap(),
            dl
        );
        let dp = DownloadProgress {
            bytes_downloaded: 1024,
            total_bytes: Some(2048),
        };
        assert_eq!(
            DownloadProgress::from_bin_bytes(&dp.to_bin_bytes()).unwrap(),
            dp
        );
    }
}
