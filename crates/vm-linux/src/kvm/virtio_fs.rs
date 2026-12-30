//! Minimal in-process virtio-fs device with a FUSE passthrough backend.
//!
//! Speaks the FUSE wire protocol directly over the virtio request queue and
//! translates each op into calls against a host directory. No external daemon
//! or crate (fuse-backend-rs) required — it's the same hand-rolled
//! style as the other devices in this module.
//!
//! Coverage is what the Linux virtio-fs client drives during ordinary file I/O.
//! Extended attributes and LSEEK return ENOSYS; the kernel falls back gracefully.
//!
//! A share whose host side is `vfs+unix:<socket>` is a hanzoai/vfs Volume: the
//! device hands each request to `vfs serve` on that socket instead (`volume`).
//!
//! `wire` holds the protocol, `inodes` which file a nodeid stands for, `ops` one
//! handler per operation.

mod inodes;
mod ops;
#[cfg(test)]
mod reclaim_tests;
#[cfg(test)]
mod tests;
mod volume;
mod wire;

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use kvm_ioctls::VmFd;
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vm_proto::owner::Owner;

use super::devices::{
    avail_idx, avail_ring_entry, write_used, IrqState, VirtioBackend, VirtioQueueState,
};
use inodes::{os, InodeTable, DEFAULT_MAX_HELD_FDS, DEFAULT_MAX_INODES};
use wire::*;

const DEFAULT_MAX_OPEN_FDS: usize = 4096;

/// Bounds for host file descriptors and cached inode state in `VirtioFsBackend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioFsLimits {
    /// Maximum number of live OS file descriptors in the open-handle LRU.
    pub max_open_fds: usize,
    /// Maximum number of `O_PATH` FDs pinned for unlinked inodes awaiting `FUSE_FORGET`.
    pub max_held_fds: usize,
    /// Soft inode-table ceiling triggering idle inode reclamation.
    pub max_inodes: usize,
}

impl Default for VirtioFsLimits {
    fn default() -> Self {
        VirtioFsLimits {
            max_open_fds: DEFAULT_MAX_OPEN_FDS,
            max_held_fds: DEFAULT_MAX_HELD_FDS,
            max_inodes: DEFAULT_MAX_INODES,
        }
    }
}

/// Live resource accounting for a `VirtioFsBackend` instance.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioFsStats {
    pub inodes: usize,
    pub held_fds: usize,
    pub open_fds: usize,
    pub passivated_fhs: usize,
    pub evicted_open_fds: u64,
    pub evicted_held_fds: u64,
}

// ===========================================================================
// Virtio descriptor chain helper (read chain addresses + lengths)
// ===========================================================================

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

#[derive(Clone, Copy)]
struct DescSpan {
    addr: u64,
    len: u32,
    writable: bool,
}

fn collect_desc_chain(
    mem: &GuestMemoryMmap,
    desc_addr: u64,
    head: u16,
    max_descs: u16,
) -> Vec<DescSpan> {
    let mut out = Vec::new();
    let mut idx = head;
    for _ in 0..max_descs {
        let off = idx as u64 * 16;
        let addr: u64 = mem.read_obj(GuestAddress(desc_addr + off)).unwrap_or(0);
        let len: u32 = mem.read_obj(GuestAddress(desc_addr + off + 8)).unwrap_or(0);
        let flags: u16 = mem
            .read_obj(GuestAddress(desc_addr + off + 12))
            .unwrap_or(0);
        let next: u16 = mem
            .read_obj(GuestAddress(desc_addr + off + 14))
            .unwrap_or(0);
        out.push(DescSpan {
            addr,
            len,
            writable: flags & VRING_DESC_F_WRITE != 0,
        });
        if flags & VRING_DESC_F_NEXT == 0 {
            break;
        }
        idx = next;
    }
    out
}

// ===========================================================================
// Request / response buffers that read/write through descriptor spans
// ===========================================================================

struct RequestReader<'a> {
    mem: &'a GuestMemoryMmap,
    spans: &'a [DescSpan],
    span_idx: usize,
    span_off: u32,
}

impl<'a> RequestReader<'a> {
    fn new(mem: &'a GuestMemoryMmap, spans: &'a [DescSpan]) -> Self {
        RequestReader {
            mem,
            spans,
            span_idx: 0,
            span_off: 0,
        }
    }

    fn read_bytes(&mut self, out: &mut [u8]) -> bool {
        let mut filled = 0;
        while filled < out.len() {
            let span = match self.spans.get(self.span_idx) {
                Some(s) if !s.writable => s,
                _ => return false,
            };
            let remaining = span.len.saturating_sub(self.span_off) as usize;
            if remaining == 0 {
                self.span_idx += 1;
                self.span_off = 0;
                continue;
            }
            let chunk = (out.len() - filled).min(remaining);
            let addr = GuestAddress(span.addr + self.span_off as u64);
            if self
                .mem
                .read_slice(&mut out[filled..filled + chunk], addr)
                .is_err()
            {
                return false;
            }
            filled += chunk;
            self.span_off += chunk as u32;
        }
        true
    }

    fn read_struct<T: Copy + Default>(&mut self) -> Option<T> {
        let mut val = T::default();
        let size = std::mem::size_of::<T>();
        let buf = unsafe {
            std::slice::from_raw_parts_mut(&mut val as *mut T as *mut u8, size)
        };
        if !self.read_bytes(buf) {
            return None;
        }
        Some(val)
    }

    /// Read a null-terminated cstring (consumes the trailing NUL too).
    fn read_cstr(&mut self) -> Option<CString> {
        let mut bytes = Vec::new();
        let mut ch = [0u8; 1];
        loop {
            if !self.read_bytes(&mut ch) {
                return None;
            }
            if ch[0] == 0 {
                return CString::new(bytes).ok();
            }
            bytes.push(ch[0]);
        }
    }

    fn read_vec(&mut self, n: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; n];
        if !self.read_bytes(&mut buf) {
            return None;
        }
        Some(buf)
    }
}

struct ResponseWriter<'a> {
    mem: &'a GuestMemoryMmap,
    spans: &'a [DescSpan],
    span_idx: usize,
    span_off: u32,
    total_written: u32,
}

impl<'a> ResponseWriter<'a> {
    fn new(mem: &'a GuestMemoryMmap, spans: &'a [DescSpan]) -> Self {
        // skip over any read-only spans at the start (request buffer)
        let mut span_idx = 0;
        while let Some(s) = spans.get(span_idx) {
            if s.writable {
                break;
            }
            span_idx += 1;
        }
        ResponseWriter {
            mem,
            spans,
            span_idx,
            span_off: 0,
            total_written: 0,
        }
    }

    fn capacity(&self) -> u32 {
        self.spans
            .iter()
            .filter(|s| s.writable)
            .map(|s| s.len)
            .sum()
    }

    fn write_bytes(&mut self, input: &[u8]) -> bool {
        let mut written = 0;
        while written < input.len() {
            let span = match self.spans.get(self.span_idx) {
                Some(s) if s.writable => s,
                _ => return false,
            };
            let remaining = span.len.saturating_sub(self.span_off) as usize;
            if remaining == 0 {
                self.span_idx += 1;
                self.span_off = 0;
                continue;
            }
            let chunk = (input.len() - written).min(remaining);
            let addr = GuestAddress(span.addr + self.span_off as u64);
            if self
                .mem
                .write_slice(&input[written..written + chunk], addr)
                .is_err()
            {
                return false;
            }
            written += chunk;
            self.span_off += chunk as u32;
            self.total_written += chunk as u32;
        }
        true
    }

    fn write_struct<T: Copy>(&mut self, val: &T) -> bool {
        let size = std::mem::size_of::<T>();
        let bytes = unsafe { std::slice::from_raw_parts(val as *const T as *const u8, size) };
        self.write_bytes(bytes)
    }

    /// Overwrite the header at offset 0 of the first writable span.
    fn rewrite_header(&mut self, hdr: &FuseOutHeader) {
        if let Some(span) = self.spans.iter().find(|s| s.writable) {
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    hdr as *const FuseOutHeader as *const u8,
                    std::mem::size_of::<FuseOutHeader>(),
                )
            };
            let _ = self.mem.write_slice(bytes, GuestAddress(span.addr));
        }
    }
}

// ===========================================================================
// Bounded open-FD LRU table (fh -> OpenHandle)
// ===========================================================================

struct OpenHandle {
    nodeid: u64,
    /// Host open flags (with `O_TRUNC` stripped so transparent reopen never truncates).
    flags: i32,
    is_dir: bool,
    /// `None` when passivated by LRU eviction; transparently reopened on next I/O.
    /// Wrapped in `Arc` so blocking syscalls (`fsync`, `pread`, `pwrite`, `fallocate`)
    /// can clone the handle and drop all share locks before entering the kernel.
    file: Option<Arc<std::fs::File>>,
    last_used: u64,
}

struct FhTable {
    handles: HashMap<u64, OpenHandle>,
    next: AtomicU64,
    max_open_fds: usize,
    active_fds: usize,
    clock: u64,
    evicted_open_fds: u64,
}

impl FhTable {
    fn new(max_open_fds: usize) -> Self {
        FhTable {
            handles: HashMap::new(),
            next: AtomicU64::new(1),
            max_open_fds: max_open_fds.max(1),
            active_fds: 0,
            clock: 0,
            evicted_open_fds: 0,
        }
    }

    fn tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    /// Ensure at least one FD slot is free below `max_open_fds` by passivating
    /// the least-recently-used named regular-file handle (never directory cursors
    /// or unlinked open files). Returns `EMFILE` if every slot is pinned.
    fn reserve_fd(&mut self, inodes: &InodeTable, keep_fh: Option<u64>) -> std::io::Result<()> {
        while self.active_fds >= self.max_open_fds {
            let victim = self
                .handles
                .iter()
                .filter(|(&fh, h)| {
                    Some(fh) != keep_fh
                        && !h.is_dir
                        && h.file.is_some()
                        && inodes.is_named(h.nodeid)
                })
                .min_by_key(|(_, h)| h.last_used)
                .map(|(&fh, _)| fh);
            let Some(victim_fh) = victim else {
                return Err(os(libc::EMFILE));
            };
            if let Some(h) = self.handles.get_mut(&victim_fh) {
                if h.file.take().is_some() {
                    self.active_fds = self.active_fds.saturating_sub(1);
                    self.evicted_open_fds += 1;
                }
            }
        }
        Ok(())
    }

    fn insert(&mut self, nodeid: u64, flags: i32, is_dir: bool, file: std::fs::File) -> u64 {
        let fh = self.next.fetch_add(1, Ordering::Relaxed);
        let now = self.tick();
        self.handles.insert(
            fh,
            OpenHandle {
                nodeid,
                flags: flags & !libc::O_TRUNC,
                is_dir,
                file: Some(Arc::new(file)),
                last_used: now,
            },
        );
        self.active_fds += 1;
        fh
    }

    /// Fast path: return a cloned `Arc<File>` if `fh` currently has a live OS FD,
    /// avoiding the `inodes` mutex altogether.
    pub(super) fn get_live(&mut self, fh: u64) -> Option<Arc<std::fs::File>> {
        let now = self.tick();
        let h = self.handles.get_mut(&fh)?;
        let file = h.file.as_ref().map(Arc::clone)?;
        h.last_used = now;
        Some(file)
    }

    /// Return a cloned `Arc<File>` for `fh`, transparently reopening a passivated
    /// regular file if it was evicted under FD pressure.
    fn get_or_reopen(
        &mut self,
        fh: u64,
        inodes: &mut InodeTable,
    ) -> std::io::Result<Arc<std::fs::File>> {
        let (needs_reopen, nodeid, flags) = match self.handles.get(&fh) {
            Some(h) => (h.file.is_none(), h.nodeid, h.flags),
            None => return Err(os(libc::EBADF)),
        };
        if needs_reopen {
            self.reserve_fd(inodes, Some(fh))?;
            let node = inodes.node(nodeid)?;
            let reopened = Arc::new(ops::open_regular(&node, flags as u32)?);
            if let Some(h) = self.handles.get_mut(&fh) {
                h.file = Some(reopened);
                self.active_fds += 1;
            }
        }
        let now = self.tick();
        let h = self.handles.get_mut(&fh).ok_or_else(|| os(libc::EBADF))?;
        h.last_used = now;
        h.file.as_ref().map(Arc::clone).ok_or_else(|| os(libc::EBADF))
    }

    fn remove(&mut self, fh: u64) {
        if let Some(h) = self.handles.remove(&fh) {
            if h.file.is_some() {
                self.active_fds = self.active_fds.saturating_sub(1);
            }
        }
    }

    fn clear(&mut self) {
        self.handles.clear();
        self.active_fds = 0;
    }

    #[allow(dead_code)]
    fn stats(&self) -> (usize, usize, u64) {
        let passivated = self.handles.len().saturating_sub(self.active_fds);
        (self.active_fds, passivated, self.evicted_open_fds)
    }
}

// ===========================================================================
// VirtioFsBackend — implements VirtioBackend
// ===========================================================================

const VIRTIO_ID_FS: u32 = 26;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub(super) const QUEUE_SIZE: u16 = 1024;

pub struct VirtioFsBackend {
    tag: String,
    files: Files,
}

/// What answers the guest's requests.
enum Files {
    /// A host directory, served here (`ops`, `inodes`).
    Dir(Dir),
    /// A hanzoai/vfs Volume, served by `vfs serve` on a Unix socket (`volume`).
    Volume(volume::Peer),
}

/// A host directory: which file each nodeid stands for, and the open files.
/// Lock ordering: ALWAYS acquire `inodes` before `fhs` when both are needed.
struct Dir {
    inodes: Arc<Mutex<InodeTable>>,
    fhs: Arc<Mutex<FhTable>>,
    read_only: bool,
    direct_io: bool,
    /// Guest ids to host ids and back.
    owner: Owner,
}

impl Dir {
    /// Active guest<->host UID/GID translation, or `None` when no mapping is configured.
    pub(super) fn id_translation(&self) -> Option<Owner> {
        (self.owner.uid.count > 0 || self.owner.gid.count > 0).then_some(self.owner)
    }

    /// Obtain a cloned `Arc<File>` for `fh` and release all share locks (`inodes` and `fhs`)
    /// immediately so blocking syscalls (`fsync`, `pread`, `pwrite`, `fallocate`) execute
    /// concurrently without holding the global share mutexes.
    pub(super) fn file_for_fh(&self, fh: u64) -> std::io::Result<Arc<std::fs::File>> {
        if let Some(file) = self.fhs.lock().unwrap().get_live(fh) {
            return Ok(file);
        }
        // Slow path: passivated FD (reopen) or invalid FH. Respect strict `inodes -> fhs` lock order.
        let mut inodes = self.inodes.lock().unwrap();
        let mut fhs = self.fhs.lock().unwrap();
        fhs.get_or_reopen(fh, &mut inodes)
    }
}

impl VirtioFsBackend {
    /// A share of `host_path`: a directory, or `vfs+unix:<socket>` for a Volume
    /// (`vm_proto::volume`), whose server must be listening.
    pub fn new(tag: &str, host_path: &str, read_only: bool, owner: Owner) -> std::io::Result<Self> {
        Self::with_limits(tag, host_path, read_only, owner, VirtioFsLimits::default())
    }

    pub fn with_limits(
        tag: &str,
        host_path: &str,
        read_only: bool,
        owner: Owner,
        limits: VirtioFsLimits,
    ) -> std::io::Result<Self> {
        let files = match vm_proto::volume::socket(host_path) {
            Some(socket) => Files::Volume(volume::Peer::connect(socket, read_only, owner)?),
            None => {
                let canon = std::fs::canonicalize(host_path)?;
                let inodes = InodeTable::with_limits(
                    &canon,
                    read_only,
                    limits.max_held_fds,
                    limits.max_inodes,
                )?;
                Files::Dir(Dir {
                    inodes: Arc::new(Mutex::new(inodes)),
                    fhs: Arc::new(Mutex::new(FhTable::new(limits.max_open_fds))),
                    read_only,
                    direct_io: false,
                    owner,
                })
            }
        };
        Ok(VirtioFsBackend {
            tag: tag.to_string(),
            files,
        })
    }

    /// When `true` (`MountCacheMode::Never`), replies set `FOPEN_DIRECT_IO` on
    /// `FUSE_OPEN`/`FUSE_CREATE` and `entry_valid = 0` / `attr_valid = 0` so the
    /// guest kernel does not duplicate host page-cache RSS.
    pub fn with_direct_io(mut self, direct_io: bool) -> Self {
        match &mut self.files {
            Files::Dir(dir) => dir.direct_io = direct_io,
            Files::Volume(peer) => peer.direct_io = direct_io,
        }
        self
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> VirtioFsStats {
        match &self.files {
            Files::Dir(dir) => {
                let inodes = dir.inodes.lock().unwrap();
                let fhs = dir.fhs.lock().unwrap();
                let (inode_count, held_fds, evicted_held_fds) = inodes.stats();
                let (open_fds, passivated_fhs, evicted_open_fds) = fhs.stats();
                VirtioFsStats {
                    inodes: inode_count,
                    held_fds,
                    open_fds,
                    passivated_fhs,
                    evicted_open_fds,
                    evicted_held_fds,
                }
            }
            Files::Volume(_) => VirtioFsStats {
                inodes: 0,
                held_fds: 0,
                open_fds: 0,
                passivated_fhs: 0,
                evicted_open_fds: 0,
                evicted_held_fds: 0,
            },
        }
    }

    /// Answer one request; the length of the answer written, 0 for none.
    fn handle_request(&self, mem: &GuestMemoryMmap, spans: &[DescSpan]) -> u32 {
        match &self.files {
            Files::Dir(dir) => dir.handle_request(mem, spans),
            Files::Volume(peer) => peer.handle_request(mem, spans),
        }
    }
}

impl VirtioBackend for VirtioFsBackend {
    fn device_id(&self) -> u32 {
        VIRTIO_ID_FS
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn queue_count(&self) -> usize {
        // hiprio + 1 request queue
        2
    }

    fn queue_max_size(&self) -> u16 {
        QUEUE_SIZE
    }

    fn config_read(&self, offset: u64) -> u32 {
        // virtio_fs_config: tag[36] + num_request_queues (u32) = 40 bytes
        if offset < 36 {
            let mut tag_bytes = [0u8; 36];
            let src = self.tag.as_bytes();
            let n = src.len().min(36);
            tag_bytes[..n].copy_from_slice(&src[..n]);
            let start = offset as usize;
            let mut out = [0u8; 4];
            let len = 4.min(36 - start);
            out[..len].copy_from_slice(&tag_bytes[start..start + len]);
            u32::from_le_bytes(out)
        } else if offset == 36 {
            1 // num_request_queues
        } else {
            0
        }
    }

    fn config_write(&mut self, _: u64, _: u32) {}

    fn activate(
        &mut self,
        _queues: &[VirtioQueueState],
        _mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
        _irq_state: Arc<IrqState>,
    ) {
    }

    /// One request per call: the guest hears of each as soon as it is done,
    /// not when the slowest of a batch is.
    fn process_queue(
        &mut self,
        _queue_idx: u16,
        queues: &mut [VirtioQueueState],
        mem: &GuestMemoryMmap,
        _vm_fd: &Arc<VmFd>,
        _irq: u32,
    ) -> bool {
        // Both queues (hiprio = 0, request = 1) are handled the same way.
        let Some(q) = queues
            .iter_mut()
            .find(|q| q.ready && q.size > 0 && q.last_avail_idx != avail_idx(mem, q.avail_addr))
        else {
            return false;
        };
        let head = avail_ring_entry(mem, q.avail_addr, q.size, q.last_avail_idx);
        let spans = collect_desc_chain(mem, q.desc_addr, head, q.size);
        let written = self.handle_request(mem, &spans);
        write_used(
            mem,
            q.used_addr,
            q.size,
            q.last_avail_idx,
            head as u32,
            written,
        );
        q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        true
    }

    fn reset(&mut self) {
        match &self.files {
            Files::Dir(dir) => {
                let mut inodes = dir.inodes.lock().unwrap();
                dir.fhs.lock().unwrap().clear();
                if let Err(e) = inodes.reset() {
                    eprintln!("virtio-fs {}: reset: {e}", self.tag);
                }
            }
            Files::Volume(peer) => peer.reset(),
        }
    }
}

// ===========================================================================
// Request dispatch + per-op handlers
// ===========================================================================

impl Dir {
    fn handle_request(&self, mem: &GuestMemoryMmap, spans: &[DescSpan]) -> u32 {
        let mut reader = RequestReader::new(mem, spans);
        let mut writer = ResponseWriter::new(mem, spans);

        let hdr: FuseInHeader = match reader.read_struct() {
            Some(h) => h,
            None => return 0,
        };

        // FUSE_FORGET and FUSE_BATCH_FORGET are one-way notifications: Linux's
        // virtiofs driver queues them with zero writable descriptors (no reply
        // buffer). Dispatch them before reserving FuseOutHeader or every guest
        // forget is silently dropped and InodeTable / deleted O_PATH FDs leak.
        match hdr.opcode {
            FUSE_FORGET => {
                self.op_forget(hdr.nodeid, &mut reader);
                return 0;
            }
            FUSE_BATCH_FORGET => {
                self.op_batch_forget(&mut reader);
                return 0;
            }
            _ => {}
        }

        // Reserve space for the response header; it's rewritten at the end.
        let placeholder = FuseOutHeader::default();
        if !writer.write_struct(&placeholder) {
            return 0;
        }

        let done = match hdr.opcode {
            FUSE_INIT => self.op_init(&mut reader, &mut writer),
            FUSE_DESTROY | FUSE_ACCESS | FUSE_FLUSH => Ok(0),
            FUSE_LOOKUP => self.op_lookup(hdr.nodeid, &mut reader, &mut writer),
            FUSE_GETATTR => self.op_getattr(hdr.nodeid, &mut reader, &mut writer),
            FUSE_SETATTR => self.op_setattr(hdr.nodeid, &mut reader, &mut writer),
            FUSE_READLINK => self.op_readlink(hdr.nodeid, &mut writer),
            FUSE_SYMLINK => self.op_symlink(hdr.nodeid, &mut reader, &mut writer),
            FUSE_LINK => self.op_link(hdr.nodeid, &mut reader, &mut writer),
            FUSE_MKNOD => self.op_mknod(hdr.nodeid, &mut reader, &mut writer),
            FUSE_MKDIR => self.op_mkdir(hdr.nodeid, &mut reader, &mut writer),
            FUSE_UNLINK => self.op_unlink(hdr.nodeid, &mut reader, 0),
            FUSE_RMDIR => self.op_unlink(hdr.nodeid, &mut reader, libc::AT_REMOVEDIR),
            FUSE_RENAME => self.op_rename(hdr.nodeid, &mut reader, false),
            FUSE_RENAME2 => self.op_rename(hdr.nodeid, &mut reader, true),
            FUSE_OPENDIR => self.op_opendir(hdr.nodeid, &mut writer),
            FUSE_READDIR => self.op_readdir(hdr.nodeid, &mut reader, &mut writer, false),
            FUSE_READDIRPLUS => self.op_readdir(hdr.nodeid, &mut reader, &mut writer, true),
            FUSE_RELEASE | FUSE_RELEASEDIR => self.op_release(&mut reader),
            FUSE_OPEN => self.op_open(hdr.nodeid, &mut reader, &mut writer),
            FUSE_CREATE => self.op_create(hdr.nodeid, &mut reader, &mut writer),
            FUSE_READ => self.op_read(&mut reader, &mut writer),
            FUSE_WRITE => self.op_write(&mut reader, &mut writer),
            FUSE_FSYNC | FUSE_FSYNCDIR => self.op_fsync(&mut reader),
            FUSE_SYNCFS => self.op_syncfs(hdr.nodeid, &mut reader),
            FUSE_FALLOCATE => self.op_fallocate(&mut reader),
            FUSE_STATFS => self.op_statfs(hdr.nodeid, &mut writer),
            _ => Err(os(libc::ENOSYS)),
        };
        let (error, body_len) = match done {
            Ok(len) => (0, len),
            Err(e) => (-e.raw_os_error().unwrap_or(libc::EIO), 0),
        };

        let total_len = std::mem::size_of::<FuseOutHeader>() as u32 + body_len;
        let final_hdr = FuseOutHeader {
            len: total_len,
            error,
            unique: hdr.unique,
        };
        writer.rewrite_header(&final_hdr);
        total_len
    }
}
