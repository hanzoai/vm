//! One handler per FUSE operation. Each returns the length of the reply's body.

use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{Error, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use vm_proto::owner::Owner;

use super::inodes::{at, check, handle_path, os, own, reopen, InodeTable};
use super::wire::*;
use super::{Dir, RequestReader, ResponseWriter, VirtioFsCacheMode};

/// Entry and attribute cache TTL (seconds) for [`VirtioFsCacheMode::Writeback`] mounts.
const WRITEBACK_CACHE_TTL_SECS: u64 = 60;

/// Permission bitmask preserving sticky + rwx bits while stripping `S_ISUID | S_ISGID` (`0o6000`).
const SAFE_MODE_MASK: u32 = 0o1777;

/// Open flags that belong to the guest's own open call. Replies go through a buffer that
/// is not aligned, so `O_DIRECT` cannot be passed on.
const GUEST_ONLY: i32 =
    libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_DIRECT;

fn take<T: Copy + Default>(reader: &mut RequestReader) -> Result<T> {
    reader.read_struct().ok_or_else(|| os(libc::EIO))
}

/// A name for an entry of a directory: one component, and not `.` or `..`.
fn take_name(reader: &mut RequestReader) -> Result<CString> {
    let name = reader.read_cstr().ok_or_else(|| os(libc::EIO))?;
    match name.to_bytes() {
        b"" | b"." | b".." => Err(os(libc::EINVAL)),
        bytes if bytes.contains(&b'/') => Err(os(libc::EINVAL)),
        _ => Ok(name),
    }
}

fn give<T: Copy>(writer: &mut ResponseWriter, value: &T) -> Result<u32> {
    if !writer.write_struct(value) {
        return Err(os(libc::EIO));
    }
    Ok(std::mem::size_of::<T>() as u32)
}

fn give_bytes(writer: &mut ResponseWriter, bytes: &[u8]) -> Result<u32> {
    if !writer.write_bytes(bytes) {
        return Err(os(libc::EIO));
    }
    Ok(bytes.len() as u32)
}

fn attr(meta: &Metadata, owner: Owner) -> FuseAttr {
    FuseAttr {
        ino: meta.ino(),
        size: meta.size(),
        blocks: meta.blocks(),
        atime: meta.atime() as u64,
        mtime: meta.mtime() as u64,
        ctime: meta.ctime() as u64,
        atimensec: meta.atime_nsec() as u32,
        mtimensec: meta.mtime_nsec() as u32,
        ctimensec: meta.ctime_nsec() as u32,
        mode: meta.mode(),
        nlink: meta.nlink() as u32,
        uid: owner.uid.to_guest(meta.uid()),
        gid: owner.gid.to_guest(meta.gid()),
        rdev: meta.rdev() as u32,
        blksize: meta.blksize() as u32,
        padding: 0,
    }
}

fn entry(
    nodeid: u64,
    meta: &Metadata,
    owner: Owner,
    cache_mode: VirtioFsCacheMode,
) -> FuseEntryOut {
    let valid = match cache_mode {
        VirtioFsCacheMode::Direct => 0,
        VirtioFsCacheMode::Writeback => WRITEBACK_CACHE_TTL_SECS,
    };
    FuseEntryOut {
        nodeid,
        generation: 0,
        entry_valid: valid,
        attr_valid: valid,
        entry_valid_nsec: 0,
        attr_valid_nsec: 0,
        attr: attr(meta, owner),
    }
}

fn attr_out(meta: &Metadata, owner: Owner, cache_mode: VirtioFsCacheMode) -> FuseAttrOut {
    let valid = match cache_mode {
        VirtioFsCacheMode::Direct => 0,
        VirtioFsCacheMode::Writeback => WRITEBACK_CACHE_TTL_SECS,
    };
    FuseAttrOut {
        attr_valid: valid,
        attr_valid_nsec: 0,
        dummy: 0,
        attr: attr(meta, owner),
    }
}

fn open_out(fh: u64, cache_mode: VirtioFsCacheMode) -> FuseOpenOut {
    let open_flags = match cache_mode {
        VirtioFsCacheMode::Direct => FOPEN_DIRECT_IO | FOPEN_PARALLEL_DIRECT_WRITES,
        VirtioFsCacheMode::Writeback => FOPEN_KEEP_CACHE,
    };
    FuseOpenOut {
        fh,
        open_flags,
        padding: 0,
    }
}

/// Look `name` up in the open directory `dir` (nodeid `parent`) and reply with its entry.
fn give_entry(
    inodes: &mut InodeTable,
    parent: u64,
    dir: &File,
    name: &CStr,
    writer: &mut ResponseWriter,
    owner: Owner,
    cache_mode: VirtioFsCacheMode,
) -> Result<u32> {
    let meta = at(dir, name)?.metadata()?;
    let id = inodes.intern(parent, name, &meta)?;
    inodes.reclaim_if_over_cap();
    give(writer, &entry(id, &meta, owner, cache_mode)).inspect_err(|_| inodes.forget(id, 1))
}

/// Open the regular file behind an `O_PATH` handle. The guest opens pipes, sockets and
/// devices by itself; opening one here could block the whole VM.
pub(super) fn open_regular(node: &File, flags: u32) -> Result<File> {
    let kind = node.metadata()?.file_type();
    if !kind.is_file() {
        return Err(os(if kind.is_symlink() {
            libc::ELOOP
        } else {
            libc::EINVAL
        }));
    }
    reopen(node, flags as i32 & !GUEST_ONLY)
}

fn time(valid: u32, now: u32, set: u32, sec: u64, nsec: u32) -> libc::timespec {
    let (tv_sec, tv_nsec) = if valid & now != 0 {
        (0, libc::UTIME_NOW)
    } else if valid & set != 0 {
        (sec as i64, nsec as i64)
    } else {
        (0, libc::UTIME_OMIT)
    };
    libc::timespec { tv_sec, tv_nsec }
}

impl Dir {
    pub(super) fn op_init(
        &self,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let init: FuseInitIn = take(reader)?;
        let req_flags2: Option<u32> = if init.flags & FUSE_INIT_EXT != 0 {
            reader.read_struct()
        } else {
            None
        };
        // Workload-aware FUSE capability negotiation:
        // - Direct: zero guest double page-cache (FOPEN_DIRECT_IO + FUSE_DIRECT_IO_ALLOW_MMAP
        //   for Linux 6.6+ MAP_SHARED mmap on stateful DB mounts).
        // - Writeback: guest writeback page-cache + READDIRPLUS acceleration for git/CI/sandbox
        //   directory walks, stat storms, and build writes.
        let mut allowed = match self.cache_mode {
            VirtioFsCacheMode::Direct => {
                FUSE_PARALLEL_DIROPS
                    | FUSE_ASYNC_READ
                    | FUSE_MAX_PAGES
                    | FUSE_BIG_WRITES
                    | FUSE_DONT_MASK
                    | FUSE_ASYNC_DIO
            }
            VirtioFsCacheMode::Writeback => {
                FUSE_WRITEBACK_CACHE
                    | FUSE_PARALLEL_DIROPS
                    | FUSE_ASYNC_READ
                    | FUSE_MAX_PAGES
                    | FUSE_BIG_WRITES
                    | FUSE_DO_READDIRPLUS
                    | FUSE_READDIRPLUS_AUTO
                    | FUSE_DONT_MASK
                    | FUSE_ASYNC_DIO
            }
        };
        let flags2 = match req_flags2 {
            Some(f2) => {
                allowed |= FUSE_INIT_EXT;
                f2 & FUSE_DIRECT_IO_ALLOW_MMAP_F2
            }
            None => 0,
        };
        give(
            writer,
            &FuseInitOut {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_KERNEL_MINOR_VERSION.min(init.minor),
                max_readahead: init.max_readahead,
                flags: init.flags & allowed,
                max_background: 16,
                congestion_threshold: 12,
                max_write: MAX_WRITE,
                time_gran: 1,
                max_pages: (MAX_WRITE / 4096) as u16,
                padding: 0,
                flags2,
                unused: [0; 7],
            },
        )
    }

    pub(super) fn op_forget(&self, nodeid: u64, reader: &mut RequestReader) {
        if let Some(f) = reader.read_struct::<FuseForgetIn>() {
            self.inodes.lock().unwrap().forget(nodeid, f.nlookup);
        }
    }

    pub(super) fn op_batch_forget(&self, reader: &mut RequestReader) {
        let Some(hdr) = reader.read_struct::<FuseBatchForgetIn>() else {
            return;
        };
        let mut inodes = self.inodes.lock().unwrap();
        for _ in 0..hdr.count {
            let Some(one) = reader.read_struct::<FuseForgetOne>() else {
                return;
            };
            inodes.forget(one.nodeid, one.nlookup);
        }
    }

    pub(super) fn op_lookup(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let name = take_name(reader)?;
        let mut inodes = self.inodes.lock().unwrap();
        let dir = inodes.node(parent)?;
        give_entry(
            &mut inodes,
            parent,
            &dir,
            &name,
            writer,
            self.owner,
            self.cache_mode,
        )
    }

    pub(super) fn op_getattr(
        &self,
        nodeid: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseGetattrIn = take(reader)?;
        if req.getattr_flags & FUSE_GETATTR_FH != 0 {
            if let Ok(file) = self.file_for_fh(req.fh) {
                return give(
                    writer,
                    &attr_out(&file.metadata()?, self.owner, self.cache_mode),
                );
            }
        }
        let node = self.inodes.lock().unwrap().node(nodeid)?;
        give(
            writer,
            &attr_out(&node.metadata()?, self.owner, self.cache_mode),
        )
    }

    pub(super) fn op_setattr(
        &self,
        nodeid: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseSetattrIn = take(reader)?;
        let has = |bits: u32| req.valid & bits != 0;
        let mut inodes = self.inodes.lock().unwrap();
        inodes.writable()?;
        let node = inodes.node(nodeid)?;
        let path = handle_path(&node);

        // Setting what is already set succeeds, also for a file whose owner the
        // host would not let us act for. The owner comes first: changing it
        // clears the set-user-ID bit. The guest names its ids, the host is asked for its own.
        let now = node.metadata()?;
        let uid = if has(FATTR_UID) {
            self.owner.uid.to_host(req.uid)
        } else {
            now.uid()
        };
        let gid = if has(FATTR_GID) {
            self.owner.gid.to_host(req.gid)
        } else {
            now.gid()
        };
        if (uid, gid) != (now.uid(), now.gid()) {
            let Some(mapped) = self.id_translation() else {
                return Err(os(libc::EPERM));
            };
            let uid_ok = !has(FATTR_UID) || uid == now.uid() || mapped.uid.contains_guest(req.uid);
            let gid_ok = !has(FATTR_GID) || gid == now.gid() || mapped.gid.contains_guest(req.gid);
            if !uid_ok || !gid_ok {
                return Err(os(libc::EPERM));
            }
            check(unsafe {
                libc::fchownat(
                    node.as_raw_fd(),
                    c"".as_ptr(),
                    uid,
                    gid,
                    libc::AT_EMPTY_PATH,
                )
            })?;
        }
        if has(FATTR_MODE) {
            let mode = req.mode & SAFE_MODE_MASK;
            if mode != node.metadata()?.mode() & 0o7777 {
                check(unsafe { libc::chmod(path.as_ptr(), mode) })?;
            }
        }
        if has(FATTR_SIZE) {
            let size = req.size as libc::off_t;
            let mut fhs = self.fhs.lock().unwrap();
            let rc = if has(FATTR_FH) {
                match fhs.get_or_reopen(req.fh, &mut inodes) {
                    Ok(file) => unsafe { libc::ftruncate(file.as_raw_fd(), size) },
                    Err(_) => unsafe { libc::truncate(path.as_ptr(), size) },
                }
            } else {
                unsafe { libc::truncate(path.as_ptr(), size) }
            };
            check(rc)?;
        }
        if has(FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) {
            let times = [
                time(
                    req.valid,
                    FATTR_ATIME_NOW,
                    FATTR_ATIME,
                    req.atime,
                    req.atimensec,
                ),
                time(
                    req.valid,
                    FATTR_MTIME_NOW,
                    FATTR_MTIME,
                    req.mtime,
                    req.mtimensec,
                ),
            ];
            check(unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) })?;
        }
        give(
            writer,
            &attr_out(&node.metadata()?, self.owner, self.cache_mode),
        )
    }

    pub(super) fn op_readlink(&self, nodeid: u64, writer: &mut ResponseWriter) -> Result<u32> {
        let node = self.inodes.lock().unwrap().node(nodeid)?;
        // readlink(2) of anything but a link is EINVAL; readlinkat(fd, "") says ENOENT.
        if !node.metadata()?.file_type().is_symlink() {
            return Err(os(libc::EINVAL));
        }
        let mut target = [0u8; libc::PATH_MAX as usize];
        let n = unsafe {
            libc::readlinkat(
                node.as_raw_fd(),
                c"".as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        give_bytes(writer, &target[..n as usize])
    }

    pub(super) fn op_symlink(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let name = take_name(reader)?;
        let target = reader.read_cstr().ok_or_else(|| os(libc::EIO))?;
        self.make(parent, &name, writer, |dir| unsafe {
            libc::symlinkat(target.as_ptr(), dir, name.as_ptr())
        })
    }

    pub(super) fn op_link(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseLinkIn = take(reader)?;
        let name = take_name(reader)?;
        let node = self.inodes.lock().unwrap().node(req.oldnodeid)?;
        let from = handle_path(&node);
        self.make(parent, &name, writer, |dir| unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                from.as_ptr(),
                dir,
                name.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        })
    }

    /// Pipes, sockets and plain files. A device node would give the guest the host's device.
    pub(super) fn op_mknod(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseMknodIn = take(reader)?;
        let name = take_name(reader)?;
        let ftype = req.mode as libc::mode_t & libc::S_IFMT;
        match ftype {
            0 | libc::S_IFREG | libc::S_IFIFO | libc::S_IFSOCK => {}
            _ => return Err(os(libc::EPERM)),
        }
        let perms = ((req.mode & !req.umask) & SAFE_MODE_MASK) as libc::mode_t;
        let mode = ftype | perms;
        self.make(parent, &name, writer, |dir| unsafe {
            libc::mknodat(dir, name.as_ptr(), mode, 0)
        })
    }

    pub(super) fn op_mkdir(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseMkdirIn = take(reader)?;
        let name = take_name(reader)?;
        let mode = ((req.mode & !req.umask) & SAFE_MODE_MASK) as libc::mode_t;
        self.make(parent, &name, writer, |dir| unsafe {
            libc::mkdirat(dir, name.as_ptr(), mode)
        })
    }

    /// Run `call` on the parent directory's descriptor to create `name`, then reply with
    /// the new entry.
    fn make(
        &self,
        parent: u64,
        name: &CStr,
        writer: &mut ResponseWriter,
        call: impl FnOnce(libc::c_int) -> libc::c_int,
    ) -> Result<u32> {
        let mut inodes = self.inodes.lock().unwrap();
        inodes.writable()?;
        let dir = inodes.node(parent)?;
        check(call(dir.as_raw_fd()))?;
        give_entry(
            &mut inodes,
            parent,
            &dir,
            name,
            writer,
            self.owner,
            self.cache_mode,
        )
    }

    pub(super) fn op_unlink(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        flags: i32,
    ) -> Result<u32> {
        let name = take_name(reader)?;
        self.inodes.lock().unwrap().unlink(parent, &name, flags)?;
        Ok(0)
    }

    pub(super) fn op_rename(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        with_flags: bool,
    ) -> Result<u32> {
        let req = if with_flags {
            take::<FuseRename2In>(reader)?
        } else {
            FuseRename2In {
                newdir: take::<FuseRenameIn>(reader)?.newdir,
                ..Default::default()
            }
        };
        let old = take_name(reader)?;
        let new = take_name(reader)?;
        self.inodes
            .lock()
            .unwrap()
            .rename((parent, &old), (req.newdir, &new), req.flags)?;
        Ok(0)
    }

    pub(super) fn op_opendir(&self, nodeid: u64, writer: &mut ResponseWriter) -> Result<u32> {
        let mut inodes = self.inodes.lock().unwrap();
        let mut fhs = self.fhs.lock().unwrap();
        fhs.reserve_fd(&inodes, None)?;
        let node = inodes.node(nodeid)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let dir = reopen(&node, flags)?;
        let fh = fhs.insert(nodeid, flags, true, dir);
        give(
            writer,
            &FuseOpenOut {
                fh,
                open_flags: 0,
                padding: 0,
            },
        )
    }

    /// One buffer of entries. An offset is the host filesystem's own position after an
    /// entry, so a listing costs one pass and stays correct while files come and go.
    pub(super) fn op_readdir(
        &self,
        nodeid: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
        plus: bool,
    ) -> Result<u32> {
        // linux_dirent64: ino u64, off i64, reclen u16, type u8, then the name.
        const NAME: usize = 19;

        let req: FuseReadIn = take(reader)?;
        let mut inodes = self.inodes.lock().unwrap();
        let dir = {
            let mut fhs = self.fhs.lock().unwrap();
            fhs.get_or_reopen(req.fh, &mut inodes)?
        };
        if unsafe { libc::lseek(dir.as_raw_fd(), req.offset as libc::off_t, libc::SEEK_SET) } < 0 {
            return Err(Error::last_os_error());
        }
        let room = req.size.min(MAX_WRITE) as usize;
        // An entry takes about four times as much in a READDIRPLUS reply as from the host.
        let ask = if plus { room / 4 } else { room }.max(1024);
        let mut buf = vec![0u64; ask / 8];
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                buf.as_mut_ptr(),
                buf.len() * 8,
            )
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };

        let mut written = 0;
        let mut pos = 0;
        while pos < bytes.len() {
            let rec = &bytes[pos..];
            let word = |i: usize| u64::from_ne_bytes(rec[i..i + 8].try_into().unwrap());
            let (ino, off) = (word(0), word(8));
            let len = u16::from_ne_bytes([rec[16], rec[17]]) as usize;
            let name = CStr::from_bytes_until_nul(&rec[NAME..len]).map_err(|_| os(libc::EIO))?;
            pos += len;

            let namelen = name.to_bytes().len();
            let head = if plus {
                std::mem::size_of::<FuseEntryOut>()
            } else {
                0
            };
            let size = head + std::mem::size_of::<FuseDirent>() + namelen.next_multiple_of(8);
            if written + size > room {
                break;
            }
            let mut interned = None;
            let emit = (|| -> Result<()> {
                if plus {
                    // Nodeid 0 means "listed, look it up yourself": for `.` and `..`, and for a
                    // file that has just gone.
                    let found = match name.to_bytes() {
                        b"." | b".." => None,
                        _ => at(&dir, name).and_then(|f| f.metadata()).ok(),
                    };
                    let out = if let Some(meta) = found {
                        let id = inodes.intern(nodeid, name, &meta)?;
                        interned = Some(id);
                        entry(id, &meta, self.owner, self.cache_mode)
                    } else {
                        FuseEntryOut::default()
                    };
                    give(writer, &out)?;
                }
                give(
                    writer,
                    &FuseDirent {
                        ino,
                        off,
                        namelen: namelen as u32,
                        kind: rec[18] as u32,
                    },
                )?;
                give_bytes(writer, name.to_bytes())?;
                give_bytes(writer, &[0; 8][..namelen.next_multiple_of(8) - namelen])?;
                Ok(())
            })();
            if let Err(e) = emit {
                if let Some(id) = interned {
                    inodes.forget(id, 1);
                }
                return Err(e);
            }
            written += size;
        }
        if plus {
            inodes.reclaim_if_over_cap();
        }
        Ok(written as u32)
    }

    pub(super) fn op_open(
        &self,
        nodeid: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseOpenIn = take(reader)?;
        let changes = libc::O_WRONLY | libc::O_RDWR | libc::O_APPEND | libc::O_TRUNC;
        let mut inodes = self.inodes.lock().unwrap();
        if req.flags as i32 & changes != 0 {
            inodes.writable()?;
        }
        let mut fhs = self.fhs.lock().unwrap();
        fhs.reserve_fd(&inodes, None)?;
        let node = inodes.node(nodeid)?;
        let file = open_regular(&node, req.flags)?;
        let fh = fhs.insert(nodeid, req.flags as i32 & !GUEST_ONLY, false, file);
        give(writer, &open_out(fh, self.cache_mode))
    }

    pub(super) fn op_create(
        &self,
        parent: u64,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseCreateIn = take(reader)?;
        let name = take_name(reader)?;
        let mut inodes = self.inodes.lock().unwrap();
        inodes.writable()?;
        let mut fhs = self.fhs.lock().unwrap();
        fhs.reserve_fd(&inodes, None)?;
        let dir = inodes.node(parent)?;
        let made = own(unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                (req.flags as i32 & !GUEST_ONLY) | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                ((req.mode & !req.umask) & SAFE_MODE_MASK) as libc::mode_t,
            )
        });
        let file = match made {
            Err(e)
                if e.raw_os_error() == Some(libc::EEXIST)
                    && req.flags as i32 & libc::O_EXCL == 0 =>
            {
                open_regular(&at(&dir, &name)?, req.flags)?
            }
            made => made?,
        };
        let meta = file.metadata()?;
        let id = inodes.intern(parent, &name, &meta)?;
        inodes.reclaim_if_over_cap();
        let fh = fhs.insert(id, req.flags as i32 & !GUEST_ONLY, false, file);
        Ok(
            give(writer, &entry(id, &meta, self.owner, self.cache_mode))?
                + give(writer, &open_out(fh, self.cache_mode))?,
        )
    }

    pub(super) fn op_read(
        &self,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseReadIn = take(reader)?;
        let file = self.file_for_fh(req.fh)?;
        let len = req.size.min(writer.capacity()) as usize;
        if len <= 4096 {
            let mut stack_buf = [0u8; 4096];
            let n = unsafe {
                libc::pread(
                    file.as_raw_fd(),
                    stack_buf.as_mut_ptr().cast(),
                    len,
                    req.offset as libc::off_t,
                )
            };
            if n < 0 {
                return Err(Error::last_os_error());
            }
            return give_bytes(writer, &stack_buf[..n as usize]);
        }
        let mut buf = vec![0u8; len];
        let n = unsafe {
            libc::pread(
                file.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                req.offset as libc::off_t,
            )
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        give_bytes(writer, &buf[..n as usize])
    }

    pub(super) fn op_write(
        &self,
        reader: &mut RequestReader,
        writer: &mut ResponseWriter,
    ) -> Result<u32> {
        let req: FuseWriteIn = take(reader)?;
        if self.read_only {
            return Err(os(libc::EROFS));
        }
        let len = req.size as usize;
        let file = self.file_for_fh(req.fh)?;
        let n = if len <= 4096 {
            let mut stack_buf = [0u8; 4096];
            if !reader.read_bytes(&mut stack_buf[..len]) {
                return Err(os(libc::EIO));
            }
            unsafe {
                libc::pwrite(
                    file.as_raw_fd(),
                    stack_buf.as_ptr().cast(),
                    len,
                    req.offset as libc::off_t,
                )
            }
        } else {
            let data = reader.read_vec(len).ok_or_else(|| os(libc::EIO))?;
            unsafe {
                libc::pwrite(
                    file.as_raw_fd(),
                    data.as_ptr().cast(),
                    data.len(),
                    req.offset as libc::off_t,
                )
            }
        };
        if n < 0 {
            return Err(Error::last_os_error());
        }
        give(
            writer,
            &FuseWriteOut {
                size: n as u32,
                padding: 0,
            },
        )
    }

    pub(super) fn op_release(&self, reader: &mut RequestReader) -> Result<u32> {
        let req: FuseReleaseIn = take(reader)?;
        self.fhs.lock().unwrap().remove(req.fh);
        Ok(0)
    }

    pub(super) fn op_fsync(&self, reader: &mut RequestReader) -> Result<u32> {
        let req: FuseFsyncIn = take(reader)?;
        // Obtain a cloned Arc<File> and release all share locks BEFORE the blocking
        // fsync/fdatasync syscall so slow storage flushes never stall other files.
        let file = self.file_for_fh(req.fh)?;
        if req.fsync_flags & FUSE_FSYNC_FDATASYNC != 0 {
            file.sync_data()?;
        } else {
            file.sync_all()?;
        }
        Ok(0)
    }

    pub(super) fn op_syncfs(&self, nodeid: u64, reader: &mut RequestReader) -> Result<u32> {
        // Linux sends FuseSyncfsIn (8 bytes padding); consume if present.
        let _ = reader.read_struct::<FuseSyncfsIn>();
        // Clone the O_PATH root handle under the lock, then reopen a real (non-O_PATH)
        // directory FD and invoke `syncfs(2)` completely lock-free.
        let root = self.inodes.lock().unwrap().syncfs_root(nodeid)?;
        let dir = reopen(&root, libc::O_RDONLY | libc::O_DIRECTORY)?;
        check(unsafe { libc::syncfs(dir.as_raw_fd()) })?;
        Ok(0)
    }

    pub(super) fn op_fallocate(&self, reader: &mut RequestReader) -> Result<u32> {
        let req: FuseFallocateIn = take(reader)?;
        if self.read_only {
            return Err(os(libc::EROFS));
        }
        let file = self.file_for_fh(req.fh)?;
        check(unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                req.mode as libc::c_int,
                req.offset as libc::off_t,
                req.length as libc::off_t,
            )
        })?;
        Ok(0)
    }

    pub(super) fn op_statfs(&self, nodeid: u64, writer: &mut ResponseWriter) -> Result<u32> {
        let node = self.inodes.lock().unwrap().node(nodeid)?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        check(unsafe { libc::fstatvfs(node.as_raw_fd(), &mut stat) })?;
        give(
            writer,
            &FuseStatfsOut {
                blocks: stat.f_blocks as u64,
                bfree: stat.f_bfree as u64,
                bavail: stat.f_bavail as u64,
                files: stat.f_files as u64,
                ffree: stat.f_ffree as u64,
                bsize: stat.f_bsize as u32,
                namelen: stat.f_namemax as u32,
                frsize: stat.f_frsize as u32,
                padding: 0,
                spare: [0; 6],
            },
        )
    }
}
