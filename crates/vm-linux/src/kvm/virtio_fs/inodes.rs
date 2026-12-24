//! Which host file a FUSE nodeid stands for.
//!
//! A nodeid stands for a file, not for a path: the guest goes on using it after
//! the file is renamed, linked, replaced or deleted. The table therefore records
//! the file's identity and the names it is known by, and every access opens one of
//! those names and compares what it finds with that identity. A nodeid can go stale
//! when the host changes the tree behind the guest's back; it can never lead to a
//! different file.
//!
//! No descriptor is kept for a file that has a name, so a directory with a million
//! files costs memory and not a million open files.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub(super) const ROOT: u64 = 1;

/// More components than any path the kernel accepts; only a tree that contains
/// itself (a bind mount of a parent) gets this deep.
const MAX_DEPTH: usize = 2048;

pub(super) fn os(code: i32) -> Error {
    Error::from_raw_os_error(code)
}

pub(super) fn check(rc: libc::c_int) -> Result<()> {
    if rc < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

pub(super) fn own(fd: libc::c_int) -> Result<File> {
    check(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// `name` in `dir` as an `O_PATH` handle on the entry itself: a link is not followed.
pub(super) fn at(dir: &File, name: &CStr) -> Result<File> {
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    own(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) })
}

/// The path that names an open handle, for the calls that do not take an `O_PATH` one.
pub(super) fn handle_path(file: &File) -> CString {
    CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).expect("no NUL in a number")
}

/// The file behind an `O_PATH` handle, opened for use.
pub(super) fn reopen(file: &File, flags: i32) -> Result<File> {
    own(unsafe { libc::open(handle_path(file).as_ptr(), flags | libc::O_CLOEXEC) })
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

/// `path` below `root` as an `O_PATH` handle. No component may be a link and none may
/// lead out of `root`, whatever the guest has put in place of a directory it used to
/// have.
fn beneath(root: &File, path: &CStr) -> Result<File> {
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    own(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    } as libc::c_int)
}

/// What makes a file itself. The birth time tells a file from a later one that was
/// given the same inode number; it is 0 where the filesystem does not record it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    dev: u64,
    ino: u64,
    born: u128,
}

impl Key {
    fn of(meta: &Metadata) -> Self {
        let born = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        Key {
            dev: meta.dev(),
            ino: meta.ino(),
            born,
        }
    }
}

struct Inode {
    key: Key,
    /// References the guest holds: one per entry reply, given back by FORGET.
    refs: u64,
    /// Names recorded in this directory; it must outlive them.
    kids: u64,
    /// (directory, name) pairs the file is linked at, the latest seen last.
    names: Vec<(u64, CString)>,
    /// Keeps a file that has lost its last name while the guest still uses it.
    held: Option<File>,
}

pub(super) struct InodeTable {
    root: File,
    read_only: bool,
    by_id: HashMap<u64, Inode>,
    by_key: HashMap<Key, u64>,
    next_id: u64,
}

impl InodeTable {
    pub(super) fn new(root: &Path, read_only: bool) -> Result<Self> {
        let path = CString::new(root.as_os_str().as_bytes())?;
        let root = own(unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) })?;
        // Refuse to start on a kernel without openat2 (before 5.6) instead of failing
        // every request.
        beneath(&root, c".")?;
        let mut table = InodeTable {
            root,
            read_only,
            by_id: HashMap::new(),
            by_key: HashMap::new(),
            next_id: ROOT + 1,
        };
        table.reset()?;
        Ok(table)
    }

    /// Forget everything but the root, as after a guest reboot. Numbers are not reused.
    pub(super) fn reset(&mut self) -> Result<()> {
        let key = Key::of(&self.root.metadata()?);
        self.by_id.clear();
        self.by_key.clear();
        self.by_id.insert(
            ROOT,
            Inode {
                key,
                refs: 1,
                kids: 0,
                names: Vec::new(),
                held: None,
            },
        );
        self.by_key.insert(key, ROOT);
        Ok(())
    }

    /// Fails with EROFS on a read-only share.
    pub(super) fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(os(libc::EROFS));
        }
        Ok(())
    }

    /// An `O_PATH` handle on the file `id` stands for, or ESTALE when none of its names
    /// leads to it any more; the guest then looks the name up again.
    pub(super) fn node(&self, id: u64) -> Result<File> {
        if id == ROOT {
            return self.root.try_clone();
        }
        let inode = self.by_id.get(&id).ok_or_else(|| os(libc::ENOENT))?;
        if let Some(held) = &inode.held {
            return held.try_clone();
        }
        for (dir, name) in inode.names.iter().rev() {
            let Some(path) = self.path(*dir, name) else {
                continue;
            };
            match beneath(&self.root, &path) {
                Ok(file) if Key::of(&file.metadata()?) == inode.key => return Ok(file),
                Ok(_) => {}
                Err(e) => match e.raw_os_error() {
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => {}
                    _ => return Err(e),
                },
            }
        }
        Err(os(libc::ESTALE))
    }

    /// The path of `name` in directory `dir`, from the root of the share.
    fn path(&self, mut dir: u64, name: &CStr) -> Option<CString> {
        let mut parts = vec![name];
        while dir != ROOT {
            if parts.len() > MAX_DEPTH {
                return None;
            }
            let (up, name) = self.by_id.get(&dir)?.names.last()?;
            parts.push(name);
            dir = *up;
        }
        parts.reverse();
        let parts: Vec<&[u8]> = parts.into_iter().map(CStr::to_bytes).collect();
        CString::new(parts.join(&b'/')).ok()
    }

    /// The nodeid of the file with this `meta`, found as `name` in `dir`, with one more
    /// reference held by the guest.
    pub(super) fn intern(&mut self, dir: u64, name: &CStr, meta: &Metadata) -> u64 {
        let key = Key::of(meta);
        let id = *self.by_key.entry(key).or_insert_with(|| {
            let id = self.next_id;
            self.next_id += 1;
            self.by_id.insert(
                id,
                Inode {
                    key,
                    refs: 0,
                    kids: 0,
                    names: Vec::new(),
                    held: None,
                },
            );
            id
        });
        if let Some(inode) = self.by_id.get_mut(&id) {
            inode.refs = inode.refs.saturating_add(1);
        }
        self.name(id, dir, name);
        id
    }

    pub(super) fn forget(&mut self, id: u64, n: u64) {
        if id == ROOT {
            return;
        }
        if let Some(inode) = self.by_id.get_mut(&id) {
            inode.refs = inode.refs.saturating_sub(n);
            self.reap(id);
        }
    }

    /// Record that `id` is linked as `name` in `dir`.
    fn name(&mut self, id: u64, dir: u64, name: &CStr) {
        if id == ROOT {
            return;
        }
        let Some(inode) = self.by_id.get_mut(&id) else {
            return;
        };
        inode.held = None;
        let known = inode
            .names
            .iter()
            .position(|(d, n)| *d == dir && n.as_c_str() == name);
        if let Some(i) = known {
            let latest = inode.names.remove(i);
            inode.names.push(latest);
            return;
        }
        inode.names.push((dir, name.to_owned()));
        if let Some(parent) = self.by_id.get_mut(&dir) {
            parent.kids += 1;
        }
    }

    /// Record that `id` is no longer linked as `name` in `dir`.
    fn unname(&mut self, id: u64, dir: u64, name: &CStr) {
        let Some(inode) = self.by_id.get_mut(&id) else {
            return;
        };
        let known = inode
            .names
            .iter()
            .position(|(d, n)| *d == dir && n.as_c_str() == name);
        if let Some(i) = known {
            inode.names.remove(i);
            self.orphaned(dir);
        }
    }

    /// One name fewer in directory `dir`.
    fn orphaned(&mut self, dir: u64) {
        if let Some(parent) = self.by_id.get_mut(&dir) {
            parent.kids = parent.kids.saturating_sub(1);
            self.reap(dir);
        }
    }

    /// Drop `id` once neither the guest nor a name in it needs it.
    fn reap(&mut self, id: u64) {
        let idle = |i: &Inode| i.refs == 0 && i.kids == 0;
        if id == ROOT || !self.by_id.get(&id).is_some_and(idle) {
            return;
        }
        if let Some(inode) = self.by_id.remove(&id) {
            self.by_key.remove(&inode.key);
            for (dir, _) in inode.names {
                self.orphaned(dir);
            }
        }
    }

    /// The file at `name` in `dir`, if the guest knows it.
    fn known(&self, dir: &File, name: &CStr) -> Option<(u64, File)> {
        let file = at(dir, name).ok()?;
        let id = *self.by_key.get(&Key::of(&file.metadata().ok()?))?;
        Some((id, file))
    }

    /// `id` lost the name `name` in `dir` on the host. A file without any name left stays
    /// open for as long as the guest refers to it.
    fn lost(&mut self, (id, file): (u64, File), dir: u64, name: &CStr) {
        self.unname(id, dir, name);
        if let Some(inode) = self.by_id.get_mut(&id) {
            if inode.names.is_empty() {
                inode.held = Some(file);
            }
        }
    }

    /// `unlinkat(2)`; `flags` is 0 or `AT_REMOVEDIR`.
    pub(super) fn unlink(&mut self, dir: u64, name: &CStr, flags: i32) -> Result<()> {
        self.writable()?;
        let parent = self.node(dir)?;
        let known = self.known(&parent, name);
        check(unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) })?;
        if let Some(file) = known {
            self.lost(file, dir, name);
        }
        Ok(())
    }

    /// `renameat2(2)` from (directory, name) to (directory, name).
    pub(super) fn rename(
        &mut self,
        from: (u64, &CStr),
        to: (u64, &CStr),
        flags: u32,
    ) -> Result<()> {
        self.writable()?;
        let (from_dir, to_dir) = (self.node(from.0)?, self.node(to.0)?);
        let moved = self.known(&from_dir, from.1);
        let target = self.known(&to_dir, to.1);
        check(unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                from_dir.as_raw_fd(),
                from.1.as_ptr(),
                to_dir.as_raw_fd(),
                to.1.as_ptr(),
                flags,
            )
        } as libc::c_int)?;

        let id = |f: &Option<(u64, File)>| f.as_ref().map(|(id, _)| *id);
        if id(&moved).is_some() && id(&moved) == id(&target) {
            // Two links to one file: the call leaves both in place.
            return Ok(());
        }
        if let Some((id, _)) = &moved {
            self.unname(*id, from.0, from.1);
        }
        if let Some(file) = target {
            if flags & libc::RENAME_EXCHANGE != 0 {
                self.unname(file.0, to.0, to.1);
                self.name(file.0, from.0, from.1);
            } else {
                self.lost(file, to.0, to.1);
            }
        }
        if let Some((id, _)) = moved {
            self.name(id, to.0, to.1);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        assert_eq!(self.by_id.len(), self.by_key.len());
        self.by_id.len()
    }

    #[cfg(test)]
    pub(super) fn held_fds(&self) -> usize {
        self.by_id.values().filter(|i| i.held.is_some()).count()
    }
}
