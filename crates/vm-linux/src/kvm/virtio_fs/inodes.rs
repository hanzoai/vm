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

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub(super) const ROOT: u64 = 1;
pub(super) const DEFAULT_MAX_HELD_FDS: usize = 2048;
pub(super) const DEFAULT_MAX_INODES: usize = 65_536;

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

/// A candidate identity. Birth time can be coarse, or zero on filesystems
/// that do not record it. A new alias must also have a live witness.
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
    /// Monotonic access tick for LRU eviction of `held` FDs under pressure.
    held_last_used: u64,
}

pub(super) struct InodeTable {
    root: File,
    read_only: bool,
    by_id: HashMap<u64, Inode>,
    by_key: HashMap<Key, u64>,
    next_id: u64,
    max_held_fds: usize,
    max_inodes: usize,
    reclaim_at: usize,
    // Order only pinned descriptors, independent of the guest's live inode count.
    held_lru: BTreeSet<(u64, u64)>,
    held_clock: u64,
    evicted_held_fds: u64,
}

impl InodeTable {
    pub(super) fn with_limits(
        root: &Path,
        read_only: bool,
        max_held_fds: usize,
        max_inodes: usize,
    ) -> Result<Self> {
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
            max_held_fds: max_held_fds.max(1),
            max_inodes: max_inodes.max(2),
            reclaim_at: max_inodes.max(2),
            held_lru: BTreeSet::new(),
            held_clock: 0,
            evicted_held_fds: 0,
        };
        table.reset()?;
        Ok(table)
    }

    /// Forget everything but the root, as after a guest reboot. Numbers are not reused.
    pub(super) fn reset(&mut self) -> Result<()> {
        let key = Key::of(&self.root.metadata()?);
        self.by_id.clear();
        self.by_key.clear();
        self.reclaim_at = self.max_inodes;
        self.held_lru.clear();
        self.held_clock = 0;
        self.by_id.insert(
            ROOT,
            Inode {
                key,
                refs: 1,
                kids: 0,
                names: Vec::new(),
                held: None,
                held_last_used: 0,
            },
        );
        self.by_key.insert(key, ROOT);
        Ok(())
    }

    /// Whether `id` currently has at least one live directory name on the host,
    /// meaning an evicted regular-file FD can be transparently reopened by path.
    pub(super) fn is_named(&self, id: u64) -> bool {
        if id == ROOT {
            return true;
        }
        self.by_id.get(&id).is_some_and(|i| !i.names.is_empty())
    }

    #[allow(dead_code)]
    pub(super) fn stats(&self) -> (usize, usize, u64) {
        (self.by_id.len(), self.held_lru.len(), self.evicted_held_fds)
    }

    /// Fails with EROFS on a read-only share.
    pub(super) fn writable(&self) -> Result<()> {
        if self.read_only {
            return Err(os(libc::EROFS));
        }
        Ok(())
    }

    /// Validate `nodeid` and clone the share's `O_PATH` root FD so the caller can
    /// reopen a real directory FD and invoke `syncfs(2)` outside the inode lock.
    pub(super) fn syncfs_root(&self, nodeid: u64) -> Result<File> {
        if nodeid != 0 && nodeid != ROOT && !self.by_id.contains_key(&nodeid) {
            return Err(os(libc::ENOENT));
        }
        self.root.try_clone()
    }

    /// An `O_PATH` handle on the file `id` stands for, or ESTALE when none of its names
    /// leads to it any more; the guest then looks the name up again.
    pub(super) fn node(&mut self, id: u64) -> Result<File> {
        if id == ROOT {
            return self.root.try_clone();
        }
        if self.by_id.get(&id).is_some_and(|i| i.held.is_some()) {
            self.held_clock = self.held_clock.wrapping_add(1);
            let tick = self.held_clock;
            let inode = self.by_id.get_mut(&id).unwrap();
            self.held_lru.remove(&(inode.held_last_used, id));
            self.held_lru.insert((tick, id));
            inode.held_last_used = tick;
            return inode.held.as_ref().unwrap().try_clone();
        }
        let inode = self.by_id.get(&id).ok_or_else(|| os(libc::ENOENT))?;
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
        // Once all paths are gone this nodeid must never come back to life,
        // even if the host later reuses the key at one of those paths.
        let inode = self.by_id.get_mut(&id).unwrap();
        if !inode.names.is_empty() {
            self.by_key.remove(&inode.key);
            for (dir, _) in std::mem::take(&mut inode.names) {
                self.orphaned(dir);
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

    /// A live descriptor pins its inode. For a new name without a pin, check
    /// that a prior link still resolves before joining the two identities.
    /// An I/O failure (e.g. EMFILE) is not evidence of replacement.
    fn validate_alias(&mut self, key: Key, dir: u64, name: &CStr) -> Result<()> {
        let Some(&id) = self.by_key.get(&key) else {
            return Ok(());
        };
        let inode = &self.by_id[&id];
        if id == ROOT
            || inode.held.is_some()
            || inode
                .names
                .iter()
                .any(|(d, n)| *d == dir && n.as_c_str() == name)
        {
            return Ok(());
        }
        match self.node(id) {
            Ok(_) => Ok(()),
            // Only node's explicit retirement permits reuse. An underlying
            // filesystem can also report ESTALE without proving a lost name.
            Err(_) if !self.by_key.contains_key(&key) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The nodeid of the file with this `meta`, found as `name` in `dir`, with one more
    /// reference held by the guest.
    pub(super) fn intern(&mut self, dir: u64, name: &CStr, meta: &Metadata) -> Result<u64> {
        let key = Key::of(meta);
        self.validate_alias(key, dir, name)?;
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
                    held_last_used: 0,
                },
            );
            id
        });
        if let Some(inode) = self.by_id.get_mut(&id) {
            inode.refs = inode.refs.saturating_add(1);
        }
        self.name(id, dir, name);
        Ok(id)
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
        if inode.held.take().is_some() {
            self.held_lru.remove(&(inode.held_last_used, id));
        }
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
            if inode.held.is_some() {
                self.held_lru.remove(&(inode.held_last_used, id));
            }
            // A stale guest reference can outlive several uses of its key.
            if self.by_key.get(&inode.key) == Some(&id) {
                self.by_key.remove(&inode.key);
            }
            if self.by_id.len() <= self.max_inodes / 2 {
                self.reclaim_at = self.max_inodes;
            }
            for (dir, _) in inode.names {
                self.orphaned(dir);
            }
            self.maybe_shrink_tables();
        }
    }

    /// Shrink oversized hash tables back toward active working size and return
    /// freed glibc heap pages to the host OS after large FUSE_FORGET bursts.
    fn maybe_shrink_tables(&mut self) {
        const MIN_SHRINK_CAP: usize = 4096;
        let id_cap = self.by_id.capacity();
        let key_cap = self.by_key.capacity();
        let id_target = self.by_id.len().saturating_mul(4).max(MIN_SHRINK_CAP);
        let key_target = self.by_key.len().saturating_mul(4).max(MIN_SHRINK_CAP);
        let mut shrank = false;
        if id_cap > id_target {
            self.by_id.shrink_to(self.by_id.len().saturating_mul(2).max(1024));
            shrank = true;
        }
        if key_cap > key_target {
            self.by_key.shrink_to(self.by_key.len().saturating_mul(2).max(1024));
            shrank = true;
        }
        if shrank {
            #[cfg(target_env = "gnu")]
            unsafe {
                libc::malloc_trim(0);
            }
        }
    }

    /// A guest extracting a large layer can hold more than the soft limit.
    /// Scan at geometric growth boundaries, never on each lookup of a live
    /// file. FORGET and removal of the last child still reap immediately.
    pub(super) fn reclaim_if_over_cap(&mut self) {
        if self.by_id.len() <= self.reclaim_at {
            return;
        }
        let idle: Vec<u64> = self
            .by_id
            .iter()
            .filter(|(&id, i)| id != ROOT && i.refs == 0 && i.kids == 0)
            .map(|(&id, _)| id)
            .collect();
        for id in idle {
            self.reap(id);
        }
        self.reclaim_at = self.max_inodes.max(self.by_id.len().saturating_mul(2));
        self.maybe_shrink_tables();
    }

    /// The file at `name` in `dir`, if the guest knows it.
    fn known(&mut self, parent: u64, dir: &File, name: &CStr) -> Result<Option<(u64, File)>> {
        let file = match at(dir, name) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let key = Key::of(&file.metadata()?);
        self.validate_alias(key, parent, name)?;
        Ok(self.by_key.get(&key).map(|&id| (id, file)))
    }

    /// `id` lost the name `name` in `dir` on the host. A file without any name left stays
    /// open for as long as the guest refers to it, bounded by `max_held_fds`.
    fn lost(&mut self, (id, file): (u64, File), dir: u64, name: &CStr) {
        self.unname(id, dir, name);
        let Some(inode) = self.by_id.get_mut(&id) else {
            return;
        };
        if !inode.names.is_empty() {
            return;
        }
        if inode.held.replace(file).is_some() {
            self.held_lru.remove(&(inode.held_last_used, id));
        }
        self.held_clock = self.held_clock.wrapping_add(1);
        inode.held_last_used = self.held_clock;

        // Evict before indexing the new descriptor so it cannot evict itself.
        if self.held_lru.len() >= self.max_held_fds {
            if let Some((_, victim)) = self.held_lru.pop_first() {
                if let Some(old) = self.by_id.get_mut(&victim) {
                    self.by_key.remove(&old.key);
                    old.held = None;
                    self.evicted_held_fds += 1;
                }
            }
        }
        self.held_lru.insert((self.held_clock, id));
    }

    /// `unlinkat(2)`; `flags` is 0 or `AT_REMOVEDIR`.
    pub(super) fn unlink(&mut self, dir: u64, name: &CStr, flags: i32) -> Result<()> {
        self.writable()?;
        let parent = self.node(dir)?;
        let known = self.known(dir, &parent, name)?;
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
        let moved = self.known(from.0, &from_dir, from.1)?;
        let target = self.known(to.0, &to_dir, to.1)?;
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
        // Stale references stay in by_id through FORGET, never in by_key.
        for (&id, inode) in &self.by_id {
            let live = id == ROOT || inode.held.is_some() || !inode.names.is_empty();
            assert_eq!(self.by_key.get(&inode.key) == Some(&id), live);
        }
        for (key, id) in &self.by_key {
            assert!(self.by_id[id].key == *key);
        }
        self.by_id.len()
    }

    #[cfg(test)]
    pub(super) fn held_fds(&self) -> usize {
        assert_eq!(
            self.held_lru.len(),
            self.by_id.values().filter(|i| i.held.is_some()).count()
        );
        self.held_lru.len()
    }
}

#[test]
fn live_inodes_do_not_trigger_a_scan_on_every_lookup() {
    let mut table = InodeTable::with_limits(Path::new("."), false, 4, 2).unwrap();
    let file = std::fs::metadata("Cargo.toml").unwrap();
    let dir = std::fs::metadata("src").unwrap();
    let a = table.intern(ROOT, c"Cargo.toml", &file).unwrap();
    let b = table.intern(ROOT, c"src", &dir).unwrap();
    table.reclaim_if_over_cap();
    assert_eq!(table.reclaim_at, 6);
    for _ in 0..128 {
        assert_eq!(table.intern(ROOT, c"Cargo.toml", &file).unwrap(), a);
        table.reclaim_if_over_cap();
        table.forget(a, 1);
    }
    assert_eq!(table.len(), 3);
    assert!(table.node(a).is_ok());
    assert!(table.node(b).is_ok());
    table.forget(a, 1);
    table.forget(b, 1);
    assert_eq!(table.len(), 1);
    assert_eq!(table.reclaim_at, 2);
}

// Model a host that recycled the entire (dev, ino, birth time) tuple. Supply
// the successor's metadata for the lost name so this does not depend on the
// allocator or the filesystem's timestamp resolution.
#[test]
fn recycled_key_cannot_attach_a_new_name_to_a_missing_file() {
    let mut table = InodeTable::with_limits(Path::new("."), false, 1, 4).unwrap();
    let file = std::fs::metadata("Cargo.toml").unwrap();
    let old = table.intern(ROOT, c"absent-old-name", &file).unwrap();
    let new = table.intern(ROOT, c"Cargo.toml", &file).unwrap();
    assert_ne!(old, new);
    assert_eq!(
        table.node(old).unwrap_err().raw_os_error(),
        Some(libc::ESTALE)
    );
    table.forget(old, 1);
    assert_eq!(table.intern(ROOT, c"Cargo.toml", &file).unwrap(), new);
    table.forget(new, 2);
    assert_eq!(table.len(), 1);
}

#[test]
fn evicted_pin_no_longer_claims_a_recycled_key() {
    let mut table = InodeTable::with_limits(Path::new("."), false, 1, 4).unwrap();
    let file = at(&table.root, c"Cargo.toml").unwrap();
    let meta = file.metadata().unwrap();
    let old = table.intern(ROOT, c"former", &meta).unwrap();
    table.lost((old, file), ROOT, c"former");
    assert!(table.node(old).is_ok());
    let second = at(&table.root, c"src").unwrap();
    let next = table
        .intern(ROOT, c"other", &second.metadata().unwrap())
        .unwrap();
    table.lost((next, second), ROOT, c"other");
    assert_eq!(table.held_fds(), 1);
    assert!(!table.by_key.contains_key(&Key::of(&meta)));
    let new = table.intern(ROOT, c"Cargo.toml", &meta).unwrap();
    assert_ne!(old, new);
    assert_eq!(
        table.node(old).unwrap_err().raw_os_error(),
        Some(libc::ESTALE)
    );
    table.forget(old, 1);
    assert_eq!(table.intern(ROOT, c"Cargo.toml", &meta).unwrap(), new);
    table.forget(new, 2);
    table.forget(next, 1);
    assert_eq!((table.len(), table.held_fds()), (1, 0));
}
