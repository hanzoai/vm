//! A share served by a hanzoai/vfs Volume. The device does not answer the guest's
//! requests itself: it hands each one, as it came off the queue, to `vfs serve` on a
//! Unix socket and copies the answer back. The device holds no key and no store
//! credentials; the `vfs` process does, and it is what speaks FUSE to the Volume
//! (hanzoai/vfs `pkg/mount/serve.go`).
//!
//! Framing: a stream socket carrying one FUSE message per frame, exactly as the kernel
//! ABI lays it out (`include/uapi/linux/fuse.h`) in the host's byte order. The first
//! u32 of either header is the length of the whole message. FORGET, BATCH_FORGET and
//! INTERRUPT are not answered. One request is in flight at a time, as the device
//! answers one at a time.
//!
//! What the device adds is what it adds for a directory: the owner translation
//! (`vm_proto::owner`) — guest to host for the caller and a setattr's owner, host to
//! guest in every attribute reply — and, for a read-only share, EROFS for any change
//! before it reaches the server. A server that goes away fails the requests it was
//! asked (EIO); the next request connects again, and a reset of the device drops the
//! connection, so a rebooted guest's INIT starts a new session.

use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;

use vm_memory::GuestMemoryMmap;
use vm_proto::owner::Owner;

use super::wire::*;
use super::{DescSpan, RequestReader, ResponseWriter, VirtioFsCacheMode};

/// The largest frame either side sends: a WRITE or a READ of `vfs serve`'s 1 MiB
/// max_write, and its header, with room.
const MAX_FRAME: usize = 2 << 20;
const MAX_PAGES: u16 = 256;
const MAX_WRITE_CAP: u32 = (MAX_PAGES as u32) * 4096;

const IN: usize = size_of::<FuseInHeader>();
const OUT: usize = size_of::<FuseOutHeader>();

pub(super) struct Peer {
    path: PathBuf,
    read_only: bool,
    pub(super) cache_mode: VirtioFsCacheMode,
    owner: Owner,
    conn: Mutex<Option<UnixStream>>,
}

impl Peer {
    /// Connect to the server at `path` now, so a VM whose server is not there fails
    /// to start rather than at the guest's first request.
    pub(super) fn connect(path: &str, read_only: bool, owner: Owner) -> io::Result<Self> {
        let conn = UnixStream::connect(path)
            .map_err(|e| io::Error::new(e.kind(), format!("vfs serve at {path}: {e}")))?;
        Ok(Peer {
            path: path.into(),
            read_only,
            cache_mode: VirtioFsCacheMode::default(),
            owner,
            conn: Mutex::new(Some(conn)),
        })
    }

    /// The next request starts a new connection.
    pub(super) fn reset(&self) {
        *self.conn.lock().unwrap() = None;
    }

    pub(super) fn handle_request(&self, mem: &GuestMemoryMmap, spans: &[DescSpan]) -> u32 {
        let mut reader = RequestReader::new(mem, spans);
        let mut msg = vec![0u8; IN];
        if !reader.read_bytes(&mut msg) {
            return 0;
        }
        let len = u32_at(&msg, 0) as usize;
        if !(IN..=MAX_FRAME).contains(&len) {
            return 0;
        }
        msg.resize(len, 0);
        if !reader.read_bytes(&mut msg[IN..]) {
            return 0;
        }
        let Some(reply) = self.answer(msg) else {
            return 0;
        };
        let mut writer = ResponseWriter::new(mem, spans);
        if reply.len() > writer.capacity() as usize {
            let unique = u64::from_ne_bytes(reply[8..16].try_into().unwrap());
            let err = refusal(unique, libc::EIO);
            return if writer.write_bytes(&err) { OUT as u32 } else { 0 };
        }
        if writer.write_bytes(&reply) {
            reply.len() as u32
        } else {
            0
        }
    }

    /// The answer to one whole request, or none for a request that has none.
    fn answer(&self, mut msg: Vec<u8>) -> Option<Vec<u8>> {
        let opcode = u32_at(&msg, offset_of!(FuseInHeader, opcode));
        let unique = u64::from_ne_bytes(msg[8..16].try_into().unwrap());
        let silent = matches!(opcode, FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT);
        if self.read_only && changes(opcode, &msg[IN..]) {
            return (!silent).then(|| refusal(unique, libc::EROFS));
        }
        self.to_host(opcode, &mut msg);
        match self.exchange(&msg, silent) {
            Ok(None) => None,
            Ok(Some(mut reply)) => {
                self.to_guest(opcode, &mut reply);
                Some(reply)
            }
            Err(e) => {
                eprintln!("virtio-fs: vfs serve at {}: {e}", self.path.display());
                (!silent).then(|| refusal(unique, libc::EIO))
            }
        }
    }

    /// Send a request and read its answer, connecting first if there is no connection.
    /// A connection that failed is dropped.
    fn exchange(&self, msg: &[u8], silent: bool) -> io::Result<Option<Vec<u8>>> {
        let mut conn = self.conn.lock().unwrap();
        if conn.is_none() {
            *conn = Some(UnixStream::connect(&self.path)?);
        }
        let stream = conn.as_mut().unwrap();
        let done = (|| {
            stream.write_all(msg)?;
            if silent {
                return Ok(None);
            }
            let mut reply = vec![0u8; OUT];
            stream.read_exact(&mut reply)?;
            let len = u32_at(&reply, 0) as usize;
            if !(OUT..=MAX_FRAME).contains(&len) || reply[8..16] != msg[8..16] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("an answer of {len} bytes to another request"),
                ));
            }
            reply.resize(len, 0);
            stream.read_exact(&mut reply[OUT..])?;
            Ok(Some(reply))
        })();
        if done.is_err() {
            *conn = None;
        }
        done
    }

    /// The guest's ids in a request, as the host's: the caller's, and a setattr's owner.
    fn to_host(&self, opcode: u32, msg: &mut [u8]) {
        let o = self.owner;
        map(msg, offset_of!(FuseInHeader, uid), |id| o.uid.to_host(id));
        map(msg, offset_of!(FuseInHeader, gid), |id| o.gid.to_host(id));
        if opcode == FUSE_SETATTR && msg.len() >= IN + size_of::<FuseSetattrIn>() {
            let valid = u32_at(msg, IN + offset_of!(FuseSetattrIn, valid));
            if valid & FATTR_UID != 0 {
                map(msg, IN + offset_of!(FuseSetattrIn, uid), |id| o.uid.to_host(id));
            }
            if valid & FATTR_GID != 0 {
                map(msg, IN + offset_of!(FuseSetattrIn, gid), |id| o.gid.to_host(id));
            }
        }
    }

    /// The host's ids in a successful reply, as the guest's: every attribute it carries.
    /// Also clamps INIT's max_pages/max_write to what the virtqueue and MAX_FRAME hold.
    fn to_guest(&self, opcode: u32, reply: &mut [u8]) {
        if i32::from_ne_bytes(reply[4..8].try_into().unwrap()) != 0 {
            return;
        }
        let entry = OUT + offset_of!(FuseEntryOut, attr);
        let direct = self.cache_mode == VirtioFsCacheMode::Direct;
        match opcode {
            FUSE_INIT if reply.len() >= OUT + size_of::<FuseInitOut>() => {
                map(reply, OUT + offset_of!(FuseInitOut, max_write), |n| {
                    n.min(MAX_WRITE_CAP)
                });
                let at = OUT + offset_of!(FuseInitOut, max_pages);
                let pages = u16::from_ne_bytes(reply[at..at + 2].try_into().unwrap());
                reply[at..at + 2].copy_from_slice(&pages.min(MAX_PAGES).to_ne_bytes());
                if direct {
                    map(reply, OUT + offset_of!(FuseInitOut, flags), |f| {
                        f & !(FUSE_WRITEBACK_CACHE | FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO)
                    });
                }
            }
            FUSE_OPEN => {
                map(reply, OUT + offset_of!(FuseOpenOut, open_flags), |f| {
                    if direct {
                        (f & !FOPEN_KEEP_CACHE) | FOPEN_DIRECT_IO
                    } else {
                        (f & !FOPEN_DIRECT_IO) | FOPEN_KEEP_CACHE
                    }
                });
            }
            FUSE_LOOKUP | FUSE_MKDIR | FUSE_MKNOD | FUSE_SYMLINK | FUSE_LINK | FUSE_CREATE => {
                if direct {
                    set_u64(reply, OUT + offset_of!(FuseEntryOut, entry_valid), 0);
                    set_u64(reply, OUT + offset_of!(FuseEntryOut, attr_valid), 0);
                }
                if opcode == FUSE_CREATE {
                    map(
                        reply,
                        OUT + size_of::<FuseEntryOut>() + offset_of!(FuseOpenOut, open_flags),
                        |f| {
                            if direct {
                                (f & !FOPEN_KEEP_CACHE) | FOPEN_DIRECT_IO
                            } else {
                                (f & !FOPEN_DIRECT_IO) | FOPEN_KEEP_CACHE
                            }
                        },
                    );
                }
                self.attr_to_guest(reply, entry)
            }
            FUSE_GETATTR | FUSE_SETATTR => {
                if direct {
                    set_u64(reply, OUT + offset_of!(FuseAttrOut, attr_valid), 0);
                }
                self.attr_to_guest(reply, OUT + offset_of!(FuseAttrOut, attr))
            }
            FUSE_READDIRPLUS => {
                // fuse_direntplus: an entry, then a dirent and its name padded to 8.
                let mut at = OUT;
                let head = size_of::<FuseEntryOut>() + size_of::<FuseDirent>();
                while at + head <= reply.len() {
                    let nodeid = u64::from_ne_bytes(reply[at..at + 8].try_into().unwrap());
                    if nodeid != 0 {
                        if direct {
                            set_u64(reply, at + offset_of!(FuseEntryOut, entry_valid), 0);
                            set_u64(reply, at + offset_of!(FuseEntryOut, attr_valid), 0);
                        }
                        self.attr_to_guest(reply, at + offset_of!(FuseEntryOut, attr));
                    }
                    let name = u32_at(reply, at + size_of::<FuseEntryOut>() + 16) as usize;
                    let Some(step) = head
                        .checked_add(name)
                        .and_then(|n| n.checked_add(7))
                        .map(|n| n & !7)
                    else {
                        break;
                    };
                    at = match at.checked_add(step) {
                        Some(next) if next > at => next,
                        _ => break,
                    };
                }
            }
            _ => {}
        }
    }

    fn attr_to_guest(&self, b: &mut [u8], attr: usize) {
        let o = self.owner;
        map(b, attr + offset_of!(FuseAttr, uid), |id| o.uid.to_guest(id));
        map(b, attr + offset_of!(FuseAttr, gid), |id| o.gid.to_guest(id));
    }
}

/// Whether a request changes the share: what a read-only share refuses.
fn changes(opcode: u32, body: &[u8]) -> bool {
    match opcode {
        FUSE_SETATTR | FUSE_SYMLINK | FUSE_MKNOD | FUSE_MKDIR | FUSE_UNLINK | FUSE_RMDIR
        | FUSE_RENAME | FUSE_RENAME2 | FUSE_LINK | FUSE_CREATE | FUSE_WRITE | FUSE_FALLOCATE
        | FUSE_SETXATTR | FUSE_REMOVEXATTR | FUSE_COPY_FILE_RANGE | FUSE_TMPFILE => true,
        FUSE_OPEN => {
            let flags = body.get(..4).map_or(0, |b| u32_at(b, 0) as i32);
            flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_APPEND | libc::O_TRUNC) != 0
        }
        _ => false,
    }
}

/// An answer that is only an error.
fn refusal(unique: u64, errno: i32) -> Vec<u8> {
    let mut b = Vec::with_capacity(OUT);
    b.extend_from_slice(&(OUT as u32).to_ne_bytes());
    b.extend_from_slice(&(-errno).to_ne_bytes());
    b.extend_from_slice(&unique.to_ne_bytes());
    b
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

/// Replace the u32 at `at`, where the message has one.
fn map(b: &mut [u8], at: usize, f: impl Fn(u32) -> u32) {
    if let Some(field) = b.get_mut(at..at + 4) {
        let id = f(u32::from_ne_bytes((&*field).try_into().unwrap()));
        field.copy_from_slice(&id.to_ne_bytes());
    }
}

/// Set the u64 at `at`, where the message has one.
fn set_u64(b: &mut [u8], at: usize, val: u64) {
    if let Some(field) = b.get_mut(at..at + 8) {
        field.copy_from_slice(&val.to_ne_bytes());
    }
}
