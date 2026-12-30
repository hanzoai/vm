//! The FUSE messages a guest sends, against a real directory.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vm_proto::owner::{Owner, Range};

use super::inodes::ROOT;
use super::wire::*;
use super::{DescSpan, Dir, Files, VirtioFsBackend};

const ASK: u64 = 0x1000;
const REPLY: u64 = 0x8_0000;

struct Guest {
    mem: GuestMemoryMmap,
    fs: VirtioFsBackend,
    dir: PathBuf,
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn bytes<T: Copy>(v: &T) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
        .to_vec()
}

fn parse<T: Copy + Default>(b: &[u8]) -> T {
    assert!(b.len() >= std::mem::size_of::<T>());
    unsafe { std::ptr::read_unaligned(b.as_ptr().cast()) }
}

fn cstr(name: &str) -> Vec<u8> {
    [name.as_bytes(), b"\0"].concat()
}

type Reply<T> = Result<T, i32>;

impl Guest {
    fn new() -> Self {
        Self::with(false)
    }

    fn with(read_only: bool) -> Self {
        Self::make(read_only, Owner::default())
    }

    fn owned(owner: Owner) -> Self {
        Self::make(false, owner)
    }

    fn make(read_only: bool, owner: Owner) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("virtio-fs-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Guest {
            mem: GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap(),
            fs: VirtioFsBackend::new("t", dir.to_str().unwrap(), read_only, owner).unwrap(),
            dir,
        }
    }

    fn call(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Reply<Vec<u8>> {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 7,
            nodeid,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        self.mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [
            DescSpan {
                addr: ASK,
                len: ask.len() as u32,
                writable: false,
            },
            DescSpan {
                addr: REPLY,
                len: 0x4_0000,
                writable: true,
            },
        ];
        let len = self.fs.handle_request(&self.mem, &spans) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        self.mem.read_slice(&mut out, GuestAddress(REPLY)).unwrap();
        let head: FuseOutHeader = parse(&out);
        assert_eq!((head.len as usize, head.unique), (len, 7));
        match head.error {
            0 => Ok(out.split_off(std::mem::size_of::<FuseOutHeader>())),
            e => Err(-e),
        }
    }

    fn entry(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Reply<FuseEntryOut> {
        self.call(opcode, nodeid, body).map(|b| parse(&b))
    }

    fn lookup(&self, dir: u64, name: &str) -> Reply<u64> {
        self.entry(FUSE_LOOKUP, dir, &cstr(name)).map(|e| e.nodeid)
    }

    fn mkdir(&self, dir: u64, name: &str) -> Reply<u64> {
        let req = FuseMkdirIn {
            mode: 0o755,
            umask: 0,
        };
        self.entry(FUSE_MKDIR, dir, &[bytes(&req), cstr(name)].concat())
            .map(|e| e.nodeid)
    }

    /// Create `name` holding `text`, close it and return its nodeid.
    fn create(&self, dir: u64, name: &str, text: &str) -> Reply<u64> {
        let (id, fh) = self.create_open(dir, name, libc::O_RDWR)?;
        self.write(fh, text)?;
        self.release(fh);
        Ok(id)
    }

    fn create_open(&self, dir: u64, name: &str, flags: i32) -> Reply<(u64, u64)> {
        let req = FuseCreateIn {
            flags: flags as u32,
            mode: 0o644,
            ..Default::default()
        };
        let out = self.call(FUSE_CREATE, dir, &[bytes(&req), cstr(name)].concat())?;
        let open: FuseOpenOut = parse(&out[std::mem::size_of::<FuseEntryOut>()..]);
        Ok((parse::<FuseEntryOut>(&out).nodeid, open.fh))
    }

    fn open(&self, id: u64, flags: i32) -> Reply<u64> {
        let req = FuseOpenIn {
            flags: flags as u32,
            unused: 0,
        };
        self.call(FUSE_OPEN, id, &bytes(&req))
            .map(|b| parse::<FuseOpenOut>(&b).fh)
    }

    fn release(&self, fh: u64) {
        let req = FuseReleaseIn {
            fh,
            ..Default::default()
        };
        self.call(FUSE_RELEASE, 0, &bytes(&req)).unwrap();
    }

    fn write(&self, fh: u64, text: &str) -> Reply<()> {
        let req = FuseWriteIn {
            fh,
            size: text.len() as u32,
            ..Default::default()
        };
        self.call(FUSE_WRITE, 0, &[bytes(&req), text.into()].concat())
            .map(drop)
    }

    fn read_fh(&self, fh: u64) -> String {
        let req = FuseReadIn {
            fh,
            size: 4096,
            ..Default::default()
        };
        String::from_utf8(self.call(FUSE_READ, 0, &bytes(&req)).unwrap()).unwrap()
    }

    fn read(&self, id: u64) -> Reply<String> {
        let fh = self.open(id, libc::O_RDONLY)?;
        let text = self.read_fh(fh);
        self.release(fh);
        Ok(text)
    }

    /// Replace the contents, as `>` does.
    fn overwrite(&self, id: u64, text: &str) -> Reply<()> {
        let fh = self.open(id, libc::O_WRONLY | libc::O_TRUNC)?;
        self.write(fh, text)?;
        self.release(fh);
        Ok(())
    }

    fn getattr(&self, id: u64) -> Reply<FuseAttr> {
        self.call(FUSE_GETATTR, id, &bytes(&FuseGetattrIn::default()))
            .map(|b| parse::<FuseAttrOut>(&b).attr)
    }

    fn rename(&self, from: (u64, &str), to: (u64, &str), flags: u32) -> Reply<()> {
        let req = FuseRename2In {
            newdir: to.0,
            flags,
            padding: 0,
        };
        let body = [bytes(&req), cstr(from.1), cstr(to.1)].concat();
        self.call(FUSE_RENAME2, from.0, &body).map(drop)
    }

    fn link(&self, id: u64, dir: u64, name: &str) -> Reply<u64> {
        let body = [bytes(&FuseLinkIn { oldnodeid: id }), cstr(name)].concat();
        self.entry(FUSE_LINK, dir, &body).map(|e| e.nodeid)
    }

    fn unlink(&self, dir: u64, name: &str) -> Reply<()> {
        self.call(FUSE_UNLINK, dir, &cstr(name)).map(drop)
    }

    fn forget(&self, id: u64, nlookup: u64) {
        self.call(FUSE_FORGET, id, &bytes(&FuseForgetIn { nlookup }))
            .unwrap();
    }

    fn host(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap()
    }

    /// Send a one-way FUSE request with zero writable descriptors, matching
    /// Linux's `virtiofs` hiprio queue layout for `FUSE_FORGET`/`FUSE_BATCH_FORGET`.
    fn notify(&self, opcode: u32, nodeid: u64, body: &[u8]) {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 7,
            nodeid,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        self.mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [DescSpan {
            addr: ASK,
            len: ask.len() as u32,
            writable: false,
        }];
        let len = self.fs.handle_request(&self.mem, &spans);
        assert_eq!(len, 0);
    }

    fn dir(&self) -> &Dir {
        match &self.fs.files {
            Files::Dir(dir) => dir,
            Files::Volume(_) => unreachable!("a directory share"),
        }
    }

    fn known(&self) -> usize {
        self.dir().inodes.lock().unwrap().len()
    }

    fn held_fds(&self) -> usize {
        self.dir().inodes.lock().unwrap().held_fds()
    }
}

#[test]
fn a_renamed_file_is_still_itself() {
    let g = Guest::new();
    let first = g.create(ROOT, "t", "first").unwrap();
    g.rename((ROOT, "t"), (ROOT, "f"), 0).unwrap();
    let second = g.create(ROOT, "t", "second").unwrap();
    assert_ne!(first, second);
    assert_eq!(g.read(first).unwrap(), "first");
    assert_eq!(g.read(second).unwrap(), "second");

    // How a database recycles a log segment: rename it, then write it under its new name.
    g.rename((ROOT, "f"), (ROOT, "wal2"), 0).unwrap();
    g.overwrite(first, "wrote-to-wal2").unwrap();
    assert_eq!(g.host("wal2"), "wrote-to-wal2");
    assert_eq!(g.host("t"), "second");
}

#[test]
fn files_in_a_renamed_directory_stay_reachable() {
    let g = Guest::new();
    let part = g.mkdir(ROOT, "tmp_part").unwrap();
    let deep = g.mkdir(part, "deep").unwrap();
    let data = g.create(deep, "data.bin", "rows").unwrap();
    g.rename((ROOT, "tmp_part"), (ROOT, "part"), 0).unwrap();
    let other = g.mkdir(ROOT, "tmp_part").unwrap();
    let other = g.mkdir(other, "deep").unwrap();
    g.create(other, "data.bin", "other rows").unwrap();
    assert_eq!(g.read(data).unwrap(), "rows");
    g.create(deep, "more", "x").unwrap();
    assert_eq!(g.host("part/deep/more"), "x");
}

#[test]
fn a_replaced_file_lives_until_the_guest_lets_go() {
    let g = Guest::new();
    let (old, fh) = g.create_open(ROOT, "state", libc::O_RDWR).unwrap();
    g.write(fh, "old").unwrap();
    let new = g.create(ROOT, "state.tmp", "new").unwrap();
    g.rename((ROOT, "state.tmp"), (ROOT, "state"), 0).unwrap();
    assert_eq!(g.read_fh(fh), "old");
    assert_eq!(g.read(old).unwrap(), "old");
    assert_eq!(g.read(new).unwrap(), "new");
    assert_eq!(g.lookup(ROOT, "state").unwrap(), new);
}

#[test]
fn a_deleted_open_file_keeps_working() {
    let g = Guest::new();
    let (id, fh) = g.create_open(ROOT, "scratch", libc::O_RDWR).unwrap();
    g.write(fh, "0123456789").unwrap();
    g.unlink(ROOT, "scratch").unwrap();
    assert_eq!(g.lookup(ROOT, "scratch"), Err(libc::ENOENT));
    let attr = g.getattr(id).unwrap();
    assert_eq!((attr.size, attr.nlink), (10, 0));

    for valid in [FATTR_SIZE | FATTR_FH, FATTR_SIZE] {
        let req = FuseSetattrIn {
            valid,
            fh,
            size: if valid & FATTR_FH != 0 { 6 } else { 4 },
            ..Default::default()
        };
        g.call(FUSE_SETATTR, id, &bytes(&req)).unwrap();
        assert_eq!(g.getattr(id).unwrap().size, req.size);
    }
    assert_eq!(g.read_fh(fh), "0123");
    g.release(fh);
    g.forget(id, 1);
    assert_eq!(g.known(), 1);
}

#[test]
fn a_reused_inode_number_is_a_new_file() {
    let g = Guest::new();
    let mut reused = 0;
    for i in 0..64 {
        let (a, b) = (format!("a{i}"), format!("b{i}"));
        std::fs::write(g.dir.join(&a), "old").unwrap();
        let ino = std::fs::metadata(g.dir.join(&a)).unwrap().ino();
        let old = g.lookup(ROOT, &a).unwrap();
        // The host does this, so the guest never hears that `a` has gone.
        std::fs::remove_file(g.dir.join(&a)).unwrap();
        std::fs::write(g.dir.join(&b), "new").unwrap();
        reused += (std::fs::metadata(g.dir.join(&b)).unwrap().ino() == ino) as u32;
        let new = g.lookup(ROOT, &b).unwrap();
        assert_eq!(g.read(new).unwrap(), "new");
        assert_ne!(old, new);
        assert_eq!(g.read(old), Err(libc::ESTALE));
    }
    println!("inode number reused {reused} times of 64");
}

#[test]
fn a_live_link_preserves_identity_but_a_stale_node_stays_retired() {
    let g = Guest::new();
    let path = |name: &str| g.dir.join(name);
    std::fs::write(path("a"), "shared").unwrap();
    let id = g.lookup(ROOT, "a").unwrap();
    std::fs::hard_link(path("a"), path("b")).unwrap();
    assert_eq!(g.lookup(ROOT, "b").unwrap(), id);
    std::fs::remove_file(path("b")).unwrap();
    std::fs::hard_link(path("a"), path("c")).unwrap();
    // The latest observed name vanished, but a still witnesses the link.
    assert_eq!(g.lookup(ROOT, "c").unwrap(), id);

    // Preserve the exact tuple under a name the guest has never seen.
    std::fs::hard_link(path("a"), path("hidden")).unwrap();
    std::fs::remove_file(path("a")).unwrap();
    std::fs::remove_file(path("c")).unwrap();
    assert_eq!(g.read(id), Err(libc::ESTALE));
    std::fs::hard_link(path("hidden"), path("a")).unwrap();
    let fresh = g.lookup(ROOT, "a").unwrap();
    assert_ne!(fresh, id);
    assert_eq!(g.read(id), Err(libc::ESTALE));
    g.forget(id, 3);
    assert_eq!(g.lookup(ROOT, "a").unwrap(), fresh);
    assert_eq!(g.read(fresh).unwrap(), "shared");
}

#[test]
fn links_of_both_kinds_work() {
    let g = Guest::new();
    let dir = g.mkdir(ROOT, "vol-1").unwrap();
    g.create(dir, "1.dat", "blob").unwrap();
    let body = [cstr("vol"), cstr("vol-1")].concat();
    let sym = g.entry(FUSE_SYMLINK, ROOT, &body).unwrap();
    assert_eq!(sym.attr.mode & libc::S_IFMT, libc::S_IFLNK);
    assert_eq!(g.call(FUSE_READLINK, sym.nodeid, &[]).unwrap(), b"vol-1");
    assert_eq!(std::fs::read(g.dir.join("vol/1.dat")).unwrap(), b"blob");

    let file = g.create(ROOT, "a", "shared").unwrap();
    assert_eq!(g.link(file, dir, "b").unwrap(), file);
    assert_eq!(g.getattr(file).unwrap().nlink, 2);
    // Renaming one link onto the other leaves both.
    g.rename((ROOT, "a"), (dir, "b"), 0).unwrap();
    assert_eq!(g.lookup(ROOT, "a").unwrap(), file);
    // Either name may go; the file stays reachable by the other.
    g.unlink(dir, "b").unwrap();
    assert_eq!(g.read(file).unwrap(), "shared");
    g.link(file, dir, "c").unwrap();
    g.unlink(ROOT, "a").unwrap();
    assert_eq!(g.read(file).unwrap(), "shared");
}

#[test]
fn a_link_cannot_lead_out_of_the_share() {
    let g = Guest::new();
    let outside = Guest::new();
    std::fs::write(outside.dir.join("secret"), "secret").unwrap();
    let body = [
        cstr("out"),
        cstr(outside.dir.join("secret").to_str().unwrap()),
    ]
    .concat();
    let sym = g.entry(FUSE_SYMLINK, ROOT, &body).unwrap().nodeid;
    assert_eq!(g.open(sym, libc::O_RDONLY), Err(libc::ELOOP));
    assert_eq!(
        g.create_open(ROOT, "out", libc::O_RDWR).map(drop),
        Err(libc::ELOOP)
    );

    // A directory the guest knows is swapped for a link to one outside.
    let dir = g.mkdir(ROOT, "d").unwrap();
    let file = g.create(dir, "secret", "mine").unwrap();
    std::fs::rename(g.dir.join("d"), g.dir.join("gone")).unwrap();
    symlink(&outside.dir, g.dir.join("d")).unwrap();
    assert_eq!(g.read(file), Err(libc::ESTALE));
    assert_eq!(g.lookup(dir, "secret"), Err(libc::ESTALE));
    assert_eq!(g.create(dir, "new", "x"), Err(libc::ESTALE));
    assert!(!outside.dir.join("new").exists());

    for name in ["..", ".", "a/b", ""] {
        assert_eq!(g.lookup(ROOT, name), Err(libc::EINVAL), "{name:?}");
    }
}

#[test]
fn rename_flags_are_kept() {
    let g = Guest::new();
    let a = g.create(ROOT, "a", "A").unwrap();
    let b = g.create(ROOT, "b", "B").unwrap();
    let keep = libc::RENAME_NOREPLACE;
    assert_eq!(g.rename((ROOT, "a"), (ROOT, "b"), keep), Err(libc::EEXIST));
    assert_eq!((g.host("a"), g.host("b")), ("A".into(), "B".into()));
    let swap = libc::RENAME_EXCHANGE;
    g.rename((ROOT, "a"), (ROOT, "b"), swap).unwrap();
    assert_eq!((g.host("a"), g.host("b")), ("B".into(), "A".into()));
    g.overwrite(a, "A2").unwrap();
    g.overwrite(b, "B2").unwrap();
    assert_eq!((g.host("a"), g.host("b")), ("B2".into(), "A2".into()));
}

/// Every name in one listing with `size` bytes per request; `each` runs after a request.
fn list(g: &Guest, dir: u64, plus: bool, size: u32, mut each: impl FnMut(usize)) -> Vec<String> {
    let fh = parse::<FuseOpenOut>(&g.call(FUSE_OPENDIR, dir, &[0; 8]).unwrap()).fh;
    let (op, head) = if plus {
        (FUSE_READDIRPLUS, std::mem::size_of::<FuseEntryOut>())
    } else {
        (FUSE_READDIR, 0)
    };
    let (mut names, mut offset, mut round) = (Vec::new(), 0, 0);
    loop {
        let req = FuseReadIn {
            fh,
            offset,
            size,
            ..Default::default()
        };
        let out = g.call(op, dir, &bytes(&req)).unwrap();
        assert!(out.len() <= size as usize);
        if out.is_empty() {
            break;
        }
        let mut pos = 0;
        while pos < out.len() {
            let d: FuseDirent = parse(&out[pos + head..]);
            let at = pos + head + std::mem::size_of::<FuseDirent>();
            let name = std::str::from_utf8(&out[at..at + d.namelen as usize]).unwrap();
            if plus {
                let e: FuseEntryOut = parse(&out[pos..]);
                let dots = name == "." || name == "..";
                assert_eq!(e.nodeid == 0, dots, "{name}");
                assert!(dots || e.attr.ino == d.ino, "{name}");
            }
            names.push(name.to_string());
            offset = d.off;
            pos = at + (d.namelen as usize).next_multiple_of(8);
        }
        each(round);
        round += 1;
    }
    g.call(
        FUSE_RELEASEDIR,
        dir,
        &bytes(&FuseReleaseIn {
            fh,
            ..Default::default()
        }),
    )
    .unwrap();
    names
}

#[test]
fn a_listing_is_complete_while_files_are_deleted() {
    for plus in [false, true] {
        let g = Guest::new();
        for i in 0..5000 {
            std::fs::write(g.dir.join(format!("f{i}")), "").unwrap();
        }
        // Even files go one by one during the listing; every odd one must be listed once.
        let seen = list(&g, ROOT, plus, 4096, |round| {
            for i in (round * 20..(round * 20 + 20).min(2500)).map(|i| i * 2) {
                let _ = std::fs::remove_file(g.dir.join(format!("f{i}")));
            }
        });
        let unique: BTreeSet<_> = seen.iter().collect();
        assert_eq!(unique.len(), seen.len(), "a name was listed twice");
        for i in (1..5000).step_by(2) {
            assert!(unique.contains(&format!("f{i}")), "f{i} is missing");
        }
        assert!(unique.contains(&".".to_string()) && unique.contains(&"..".to_string()));
    }
}

#[test]
fn forgotten_files_leave_nothing_behind() {
    let g = Guest::new();
    let d = g.mkdir(ROOT, "d").unwrap();
    let e = g.mkdir(d, "e").unwrap();
    let f = g.create(e, "f", "x").unwrap();
    assert_eq!(g.lookup(e, "f").unwrap(), f);
    assert_eq!(g.known(), 4);
    // The directories go first; `f` must still resolve through them.
    g.forget(d, 1);
    g.forget(e, 1);
    assert_eq!(g.read(f).unwrap(), "x");
    g.forget(f, 1);
    assert_eq!(g.known(), 4);
    let one = FuseForgetOne {
        nodeid: f,
        nlookup: 1,
    };
    let batch = FuseBatchForgetIn { count: 1, dummy: 0 };
    g.call(FUSE_BATCH_FORGET, 0, &[bytes(&batch), bytes(&one)].concat())
        .unwrap();
    assert_eq!(g.known(), 1);
}

#[test]
fn owner_and_mode_set_together_both_hold() {
    let g = Guest::new();
    let id = g.create(ROOT, "tool", "x").unwrap();
    let was = g.getattr(id).unwrap();
    let req = FuseSetattrIn {
        valid: FATTR_MODE | FATTR_UID | FATTR_GID,
        mode: 0o1755,
        uid: was.uid,
        gid: was.gid,
        ..Default::default()
    };
    for _ in 0..2 {
        g.call(FUSE_SETATTR, id, &bytes(&req)).unwrap();
        assert_eq!(g.getattr(id).unwrap().mode & 0o7777, 0o1755);
    }
}

#[test]
fn suid_and_sgid_bits_are_stripped_in_setattr_create_and_mknod() {
    let g = Guest::new();

    // 1. op_setattr strips S_ISUID (0o4000) and S_ISGID (0o2000) while preserving 0o1777.
    let id = g.create(ROOT, "bin", "elf").unwrap();
    for (requested, expected) in [
        (0o4755u32, 0o0755u32),
        (0o2755, 0o0755),
        (0o6755, 0o0755),
        (0o7755, 0o1755),
    ] {
        let req = FuseSetattrIn {
            valid: FATTR_MODE,
            mode: requested,
            ..Default::default()
        };
        g.call(FUSE_SETATTR, id, &bytes(&req)).unwrap();
        let host_mode = std::fs::metadata(g.dir.join("bin")).unwrap().mode() & 0o7777;
        assert_eq!(
            host_mode, expected,
            "requested {requested:#o}, expected {expected:#o}, got {host_mode:#o}"
        );
    }

    // 2. op_create strips S_ISUID | S_ISGID.
    let create_req = FuseCreateIn {
        flags: libc::O_RDWR as u32,
        mode: 0o6755,
        umask: 0,
        ..Default::default()
    };
    let out = g
        .call(FUSE_CREATE, ROOT, &[bytes(&create_req), cstr("created_suid")].concat())
        .unwrap();
    let open: FuseOpenOut = parse(&out[std::mem::size_of::<FuseEntryOut>()..]);
    g.release(open.fh);
    let created_mode = std::fs::metadata(g.dir.join("created_suid")).unwrap().mode() & 0o7777;
    assert_eq!(created_mode & 0o6000, 0, "op_create retained SUID/SGID: {created_mode:#o}");

    // 3. op_mknod strips S_ISUID | S_ISGID for regular files and FIFOs.
    for (name, raw_mode) in [
        ("mknod_reg", libc::S_IFREG | 0o6755),
        ("mknod_fifo", libc::S_IFIFO | 0o6644),
    ] {
        let req = FuseMknodIn {
            mode: raw_mode,
            umask: 0,
            ..Default::default()
        };
        g.entry(FUSE_MKNOD, ROOT, &[bytes(&req), cstr(name)].concat())
            .unwrap();
        let mode = std::fs::metadata(g.dir.join(name)).unwrap().mode() & 0o7777;
        assert_eq!(mode & 0o6000, 0, "op_mknod({name}) retained SUID/SGID: {mode:#o}");
    }
}

#[test]
fn unmapped_fchownat_in_setattr_returns_eperm() {
    let g = Guest::new(); // Owner::default() -> id_translation() == None
    assert!(g.dir().id_translation().is_none());
    let id = g.create(ROOT, "owned", "data").unwrap();
    let was = g.getattr(id).unwrap();

    // Attempting to change uid or gid without active id_translation MUST return EPERM.
    assert_eq!(
        setattr_owner(&g, id, FATTR_UID, was.uid.wrapping_add(1), was.gid),
        Err(libc::EPERM)
    );
    assert_eq!(
        setattr_owner(&g, id, FATTR_GID, was.uid, was.gid.wrapping_add(1)),
        Err(libc::EPERM)
    );
    assert_eq!(
        setattr_owner(
            &g,
            id,
            FATTR_UID | FATTR_GID,
            was.uid.wrapping_add(1),
            was.gid.wrapping_add(1),
        ),
        Err(libc::EPERM)
    );
    // Idempotent no-op chown to existing owner still succeeds.
    setattr_owner(&g, id, FATTR_UID | FATTR_GID, was.uid, was.gid).unwrap();
}

#[test]
fn a_program_can_be_started() {
    // Linux adds this flag of its own when it opens a file to execute it, and
    // openat2 refuses flags it does not know.
    const FMODE_EXEC: i32 = 0x20;
    let g = Guest::new();
    let id = g.create(ROOT, "tool", "#!/bin/true").unwrap();
    let fh = g.open(id, libc::O_RDONLY | FMODE_EXEC).unwrap();
    assert_eq!(g.read_fh(fh), "#!/bin/true");
    g.release(fh);
}

#[test]
fn special_files() {
    let g = Guest::new();
    let make = |name: &str, mode: u32| {
        let req = FuseMknodIn {
            mode,
            ..Default::default()
        };
        g.entry(FUSE_MKNOD, ROOT, &[bytes(&req), cstr(name)].concat())
    };
    let pipe = make("pipe", libc::S_IFIFO | 0o600).unwrap();
    let kind = std::fs::metadata(g.dir.join("pipe")).unwrap().file_type();
    assert!(kind.is_fifo());
    // Must fail at once; opening the pipe on the host would hang the VM.
    assert_eq!(g.open(pipe.nodeid, libc::O_RDONLY), Err(libc::EINVAL));
    assert!(make("sock", libc::S_IFSOCK | 0o600).is_ok());
    let disk = make("disk", libc::S_IFBLK | 0o600);
    assert_eq!(disk.map(|e| e.nodeid), Err(libc::EPERM));
}

#[test]
fn a_read_only_share_changes_nothing() {
    let g = Guest::with(true);
    std::fs::write(g.dir.join("f"), "text").unwrap();
    let f = g.lookup(ROOT, "f").unwrap();
    assert_eq!(g.read(f).unwrap(), "text");
    let no = Err(libc::EROFS);
    assert_eq!(g.open(f, libc::O_RDWR).map(drop), no);
    assert_eq!(g.create(ROOT, "x", "").map(drop), no);
    assert_eq!(g.mkdir(ROOT, "x").map(drop), no);
    assert_eq!(g.link(f, ROOT, "x").map(drop), no);
    assert_eq!(g.rename((ROOT, "f"), (ROOT, "x"), 0), no);
    assert_eq!(g.unlink(ROOT, "f"), no);
    let body = [cstr("x"), cstr("f")].concat();
    assert_eq!(g.call(FUSE_SYMLINK, ROOT, &body).map(drop), no);
    let set = bytes(&FuseSetattrIn::default());
    assert_eq!(g.call(FUSE_SETATTR, f, &set).map(drop), no);
    let left = std::fs::read_dir(&g.dir).unwrap().count();
    assert_eq!((left, g.host("f")), (1, "text".into()));
}

fn next(seed: &mut u64) -> usize {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*seed >> 33) as usize
}

/// Every file's text is its own, so a nodeid that leads anywhere else is caught at once.
#[test]
fn random_changes_never_mix_files_up() {
    let g = Guest::new();
    let mut seed = 20261223;
    let mut dirs = vec![ROOT];
    for i in 0..6 {
        let up = dirs[next(&mut seed) % dirs.len()];
        dirs.push(g.mkdir(up, &format!("d{i}")).unwrap());
    }
    let mut text: BTreeMap<u64, String> = BTreeMap::new();
    let mut at: BTreeMap<(u64, String), u64> = BTreeMap::new();
    let mut held: BTreeMap<u64, u64> = BTreeMap::new();
    for step in 0..30_000 {
        let place = |seed: &mut u64| {
            let dir = dirs[next(seed) % dirs.len()];
            (dir, format!("n{}", next(seed) % 12))
        };
        let (from, to) = (place(&mut seed), place(&mut seed));
        let (have, there) = (at.get(&from).copied(), at.get(&to).copied());
        match (next(&mut seed) % 7, have) {
            (0 | 1, None) => {
                let s = format!("text {step}");
                let id = g.create(from.0, &from.1, &s).unwrap();
                assert!(text.insert(id, s).is_none(), "a nodeid was given out twice");
                at.insert(from, id);
                *held.entry(id).or_default() += 1;
            }
            (2, Some(id)) => {
                g.unlink(from.0, &from.1).unwrap();
                at.remove(&from);
                assert_eq!(g.read(id).unwrap(), text[&id]);
            }
            (3 | 4, Some(id)) => {
                g.rename((from.0, &from.1), (to.0, &to.1), 0).unwrap();
                if there != Some(id) {
                    at.remove(&from);
                    at.insert(to, id);
                }
            }
            (5, Some(id)) => match g.link(id, to.0, &to.1) {
                Ok(same) => {
                    assert_eq!(same, id);
                    assert!(there.is_none());
                    at.insert(to, id);
                    *held.entry(id).or_default() += 1;
                }
                Err(e) => assert!(e == libc::EEXIST && there.is_some()),
            },
            (6, Some(id)) => {
                let s = format!("again {step}");
                g.overwrite(id, &s).unwrap();
                text.insert(id, s);
            }
            _ => {}
        }
        if step % 50 == 0 {
            for ((dir, name), id) in &at {
                assert_eq!(g.lookup(*dir, name).unwrap(), *id, "step {step}");
                *held.get_mut(id).unwrap() += 1;
            }
            for (id, s) in &text {
                assert_eq!(&g.read(*id).unwrap(), s, "step {step}");
            }
            // The guest drops what has no name left.
            let live: BTreeSet<u64> = at.values().copied().collect();
            for id in text.keys().copied().collect::<Vec<_>>() {
                if !live.contains(&id) {
                    text.remove(&id);
                    g.forget(id, held.remove(&id).unwrap());
                }
            }
            assert_eq!(g.known(), 1 + 6 + live.len());
        }
    }
}

#[test]
fn a_directory_of_many_files_needs_few_descriptors() {
    let g = Guest::new();
    let count = |p: &Path| std::fs::read_dir(p).unwrap().count();
    for i in 0..3000 {
        std::fs::write(
            g.dir.join(OsStr::from_bytes(format!("r{i}").as_bytes())),
            "",
        )
        .unwrap();
    }
    let names = list(&g, ROOT, true, 65536, |_| {});
    assert_eq!((names.len(), g.known()), (3002, 3001));
    // Other tests run in this process, so allow for theirs.
    assert!(count(Path::new("/proc/self/fd")) < 500);
}

#[test]
fn a_name_that_is_a_path_is_refused() {
    let g = Guest::new();
    let file = g.create(ROOT, "orig", "payload").unwrap();
    let body = [cstr("a/b"), cstr("orig")].concat();
    assert_eq!(g.call(FUSE_SYMLINK, ROOT, &body).map(drop), Err(libc::EINVAL));
    assert_eq!(g.link(file, ROOT, "../escape"), Err(libc::EINVAL));
    assert_eq!(g.call(FUSE_READLINK, ROOT, &[]).map(drop), Err(libc::EINVAL));
}

#[test]
fn space_is_reserved_ahead_of_writes() {
    let g = Guest::new();
    let (_, fh) = g.create_open(ROOT, "wal.bin", libc::O_RDWR).unwrap();
    let req = |fh| FuseFallocateIn {
        fh,
        offset: 0,
        length: 4096,
        mode: 0,
        padding: 0,
    };
    g.call(FUSE_FALLOCATE, ROOT, &bytes(&req(fh))).unwrap();
    assert_eq!(std::fs::metadata(g.dir.join("wal.bin")).unwrap().len(), 4096);
    assert_eq!(
        g.call(FUSE_FALLOCATE, ROOT, &bytes(&req(999_999))).map(drop),
        Err(libc::EBADF)
    );
    g.release(fh);

    let ro = Guest::with(true);
    assert_eq!(
        ro.call(FUSE_FALLOCATE, ROOT, &bytes(&req(fh))).map(drop),
        Err(libc::EROFS)
    );
}

#[test]
fn a_link_is_changed_and_never_what_it_names() {
    let g = Guest::new();
    let body = [cstr("dangling"), cstr("nowhere")].concat();
    let sym = g.entry(FUSE_SYMLINK, ROOT, &body).unwrap().nodeid;
    let chmod = FuseSetattrIn {
        valid: FATTR_MODE,
        mode: 0o700,
        ..Default::default()
    };
    assert_eq!(
        g.call(FUSE_SETATTR, sym, &bytes(&chmod)).map(drop),
        Err(libc::EOPNOTSUPP)
    );
    let touch = FuseSetattrIn {
        valid: FATTR_ATIME_NOW | FATTR_MTIME_NOW,
        ..Default::default()
    };
    g.call(FUSE_SETATTR, sym, &bytes(&touch)).unwrap();
    assert!(!g.dir.join("nowhere").exists());
}

#[test]
fn a_renamed_file_truncates_under_its_new_name() {
    // A KV store's AOF rewrite and an LSM's memtable recycle: rename, then truncate
    // by inode (no handle) and by handle; both must hit the renamed file.
    let g = Guest::new();
    let (id, fh) = g.create_open(ROOT, "00004.mem.tmp", libc::O_RDWR).unwrap();
    g.write(fh, "0123456789").unwrap();
    g.rename((ROOT, "00004.mem.tmp"), (ROOT, "00004.mem"), 0).unwrap();
    for (valid, size) in [(FATTR_SIZE, 6u64), (FATTR_SIZE | FATTR_FH, 3)] {
        let req = FuseSetattrIn {
            valid,
            fh,
            size,
            ..Default::default()
        };
        g.call(FUSE_SETATTR, id, &bytes(&req)).unwrap();
        assert_eq!(g.host("00004.mem").len() as u64, size);
    }
    assert_eq!(g.lookup(ROOT, "00004.mem.tmp"), Err(libc::ENOENT));
    assert_eq!(g.read_fh(fh), "012");
    g.release(fh);
}

#[test]
fn a_renamed_file_and_its_directory_fsync() {
    // Postgres and Badger: write, rename into place, fsync the file, then the directory.
    let g = Guest::new();
    let dir = g.mkdir(ROOT, "pg_wal").unwrap();
    let (id, fh) = g.create_open(dir, "xlogtemp.1", libc::O_RDWR).unwrap();
    g.write(fh, "segment").unwrap();
    g.rename((dir, "xlogtemp.1"), (dir, "000000010000000000000001"), 0)
        .unwrap();
    for datasync in [0, FUSE_FSYNC_FDATASYNC] {
        let req = FuseFsyncIn {
            fh,
            fsync_flags: datasync,
            padding: 0,
        };
        g.call(FUSE_FSYNC, id, &bytes(&req)).unwrap();
    }
    let dfh = g
        .call(FUSE_OPENDIR, dir, &bytes(&FuseOpenIn { flags: 0, unused: 0 }))
        .map(|b| parse::<FuseOpenOut>(&b).fh)
        .unwrap();
    let req = FuseFsyncIn {
        fh: dfh,
        fsync_flags: 0,
        padding: 0,
    };
    g.call(FUSE_FSYNCDIR, dir, &bytes(&req)).unwrap();
    assert_eq!(g.host("pg_wal/000000010000000000000001"), "segment");
    g.release(fh);
}

#[test]
fn forget_and_batch_forget_reap_inodes_and_deleted_fds_without_reply_span() {
    let g = Guest::new();

    // Unlink keeps a held O_PATH FD until the guest sends FUSE_FORGET with
    // zero writable descriptors (the real Linux virtiofs wire format).
    let single = g.create(ROOT, "ephemeral-one", "payload").unwrap();
    g.unlink(ROOT, "ephemeral-one").unwrap();
    assert_eq!(g.known(), 2);
    assert_eq!(g.held_fds(), 1);

    g.notify(FUSE_FORGET, single, &bytes(&FuseForgetIn { nlookup: 1 }));
    assert_eq!(g.known(), 1);
    assert_eq!(g.held_fds(), 0);

    // Same for FUSE_BATCH_FORGET across multiple unlinked files.
    let a = g.create(ROOT, "batch-a", "a").unwrap();
    let b = g.create(ROOT, "batch-b", "b").unwrap();
    g.unlink(ROOT, "batch-a").unwrap();
    g.unlink(ROOT, "batch-b").unwrap();
    assert_eq!(g.known(), 3);
    assert_eq!(g.held_fds(), 2);

    let batch = FuseBatchForgetIn { count: 2, dummy: 0 };
    let ones = [
        FuseForgetOne {
            nodeid: a,
            nlookup: 1,
        },
        FuseForgetOne {
            nodeid: b,
            nlookup: 1,
        },
    ];
    let body = [bytes(&batch), bytes(&ones[0]), bytes(&ones[1])].concat();
    g.notify(FUSE_BATCH_FORGET, 0, &body);
    assert_eq!(g.known(), 1);
    assert_eq!(g.held_fds(), 0);
}

/// The user running the test, as the host user running the VM.
fn me() -> (u32, u32) {
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// A share whose host user is seen in the guest as `guest`:`guest`.
fn owned_by(guest: u32) -> Guest {
    let (uid, gid) = me();
    let one = |host| Range {
        guest,
        host,
        count: 1,
    };
    Guest::owned(Owner {
        uid: one(uid),
        gid: one(gid),
    })
}

fn setattr_owner(g: &Guest, id: u64, valid: u32, uid: u32, gid: u32) -> Reply<()> {
    let req = FuseSetattrIn {
        valid,
        uid,
        gid,
        ..Default::default()
    };
    g.call(FUSE_SETATTR, id, &bytes(&req)).map(drop)
}

/// The owners READDIRPLUS reports for the entries of `dir`, `.` and `..` aside.
fn owners_listed(g: &Guest, dir: u64) -> Vec<(u32, u32)> {
    let fh = parse::<FuseOpenOut>(&g.call(FUSE_OPENDIR, dir, &[0; 8]).unwrap()).fh;
    let req = FuseReadIn {
        fh,
        size: 4096,
        ..Default::default()
    };
    let out = g.call(FUSE_READDIRPLUS, dir, &bytes(&req)).unwrap();
    let (mut owners, mut pos) = (Vec::new(), 0);
    while pos < out.len() {
        let e: FuseEntryOut = parse(&out[pos..]);
        let at = pos + std::mem::size_of::<FuseEntryOut>();
        let d: FuseDirent = parse(&out[at..]);
        if e.nodeid != 0 {
            owners.push((e.attr.uid, e.attr.gid));
        }
        pos = at + std::mem::size_of::<FuseDirent>() + (d.namelen as usize).next_multiple_of(8);
    }
    g.release(fh);
    owners
}

#[test]
fn the_guest_sees_the_files_of_whoever_runs_the_vm_as_its_own() {
    let g = owned_by(4242);
    let d = g.mkdir(ROOT, "d").unwrap();
    let f = g.create(d, "f", "x").unwrap();
    std::fs::write(g.dir.join("d/h"), "host").unwrap();
    let h = g.lookup(d, "h").unwrap();
    for id in [ROOT, d, f, h] {
        let a = g.getattr(id).unwrap();
        assert_eq!((a.uid, a.gid), (4242, 4242));
    }
    let e = g.entry(FUSE_LOOKUP, d, &cstr("f")).unwrap();
    assert_eq!((e.attr.uid, e.attr.gid), (4242, 4242));
    let l = g.entry(
        FUSE_LINK,
        d,
        &[bytes(&FuseLinkIn { oldnodeid: f }), cstr("l")].concat(),
    );
    assert_eq!(l.map(|e| (e.attr.uid, e.attr.gid)), Ok((4242, 4242)));
    assert_eq!(owners_listed(&g, d), [(4242, 4242); 3]);
}

#[test]
fn a_chown_to_the_guest_owner_is_the_host_user() {
    let (uid, gid) = me();
    let g = owned_by(4242);
    let id = g.create(ROOT, "pgdata", "x").unwrap();
    // Passed on as it is, 4242 would be refused to a user and given to root.
    setattr_owner(&g, id, FATTR_UID | FATTR_GID, 4242, 4242).unwrap();
    setattr_owner(&g, id, FATTR_GID, 0, 4242).unwrap();
    let host = std::fs::metadata(g.dir.join("pgdata")).unwrap();
    assert_eq!((host.uid(), host.gid()), (uid, gid));
    let a = g.getattr(id).unwrap();
    assert_eq!((a.uid, a.gid), (4242, 4242));
}

#[test]
fn ids_outside_the_map_are_themselves() {
    let (uid, gid) = me();
    let away = |host: u32| Range {
        guest: 4242,
        host: host.wrapping_add(1),
        count: 1,
    };
    let g = Guest::owned(Owner {
        uid: away(uid),
        gid: away(gid),
    });
    let id = g.create(ROOT, "f", "x").unwrap();
    let a = g.getattr(id).unwrap();
    assert_eq!((a.uid, a.gid), (uid, gid));
    setattr_owner(&g, id, FATTR_UID | FATTR_GID, uid, gid).unwrap();
    if uid != 0 {
        // Guest 4243 is outside the range, so it reaches the host as 4243.
        assert_eq!(setattr_owner(&g, id, FATTR_UID, 4243, 0), Err(libc::EPERM));
    }
}

#[test]
fn a_range_maps_each_id_by_its_offset() {
    let (uid, gid) = me();
    // The host user sits inside a range of three, two above its start when it can.
    let range = |host: u32| Range {
        guest: 7000,
        host: host.saturating_sub(2),
        count: 3,
    };
    let g = Guest::owned(Owner {
        uid: range(uid),
        gid: range(gid),
    });
    let want = (7000 + uid - range(uid).host, 7000 + gid - range(gid).host);
    let id = g.create(ROOT, "f", "x").unwrap();
    let a = g.getattr(id).unwrap();
    assert_eq!((a.uid, a.gid), want);
    setattr_owner(&g, id, FATTR_UID | FATTR_GID, want.0, want.1).unwrap();
    let host = std::fs::metadata(g.dir.join("f")).unwrap();
    assert_eq!((host.uid(), host.gid()), (uid, gid));
}

#[test]
fn volume_peer_translates_owners_clamps_init_and_forgets() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let dir = std::env::temp_dir().join(format!("virtio-fs-vol-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("v.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let read_req = |s: &mut std::os::unix::net::UnixStream| -> Option<(FuseInHeader, Vec<u8>)> {
            let mut hdr_buf = [0u8; std::mem::size_of::<FuseInHeader>()];
            if s.read_exact(&mut hdr_buf).is_err() {
                return None;
            }
            let hdr: FuseInHeader = parse(&hdr_buf);
            let mut body = vec![0u8; hdr.len as usize - hdr_buf.len()];
            s.read_exact(&mut body).unwrap();
            Some((hdr, body))
        };
        let send_reply =
            |s: &mut std::os::unix::net::UnixStream, unique: u64, error: i32, body: &[u8]| {
                let out = FuseOutHeader {
                    len: (std::mem::size_of::<FuseOutHeader>() + body.len()) as u32,
                    error,
                    unique,
                };
                s.write_all(&bytes(&out)).unwrap();
                s.write_all(body).unwrap();
            };

        while let Some((hdr, body)) = read_req(&mut s) {
            match hdr.opcode {
                FUSE_FORGET | FUSE_BATCH_FORGET => continue,
                FUSE_INIT => {
                    let init = FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_VERSION,
                        max_write: 2 << 20,
                        max_pages: 512,
                        ..Default::default()
                    };
                    send_reply(&mut s, hdr.unique, 0, &bytes(&init));
                }
                FUSE_CREATE => {
                    assert_eq!((hdr.uid, hdr.gid), (996, 980));
                    let mut entry = FuseEntryOut {
                        nodeid: 42,
                        ..Default::default()
                    };
                    entry.attr.ino = 42;
                    entry.attr.uid = hdr.uid;
                    entry.attr.gid = hdr.gid;
                    let open = FuseOpenOut {
                        fh: 9,
                        ..Default::default()
                    };
                    send_reply(&mut s, hdr.unique, 0, &[bytes(&entry), bytes(&open)].concat());
                }
                FUSE_SETATTR => {
                    assert_eq!((hdr.uid, hdr.gid), (996, 980));
                    let req: FuseSetattrIn = parse(&body);
                    assert_eq!((req.uid, req.gid), (996, 980));
                    let mut attr = FuseAttrOut::default();
                    attr.attr.uid = req.uid;
                    attr.attr.gid = req.gid;
                    send_reply(&mut s, hdr.unique, 0, &bytes(&attr));
                }
                FUSE_GETATTR => {
                    let mut attr = FuseAttrOut::default();
                    // node 1 -> host owner (996:980), node 2 -> root (0:0)
                    if hdr.nodeid == 1 {
                        attr.attr.uid = 996;
                        attr.attr.gid = 980;
                    }
                    send_reply(&mut s, hdr.unique, 0, &bytes(&attr));
                }
                FUSE_READDIRPLUS => {
                    let mut out = Vec::new();
                    // "." with nodeid 0
                    out.extend_from_slice(&bytes(&FuseEntryOut::default()));
                    out.extend_from_slice(&bytes(&FuseDirent {
                        ino: 1,
                        off: 1,
                        namelen: 1,
                        kind: 4,
                    }));
                    out.extend_from_slice(b".\0\0\0\0\0\0\0");
                    // "f" with nodeid 42, uid 996, gid 980
                    let mut e = FuseEntryOut {
                        nodeid: 42,
                        ..Default::default()
                    };
                    e.attr.uid = 996;
                    e.attr.gid = 980;
                    out.extend_from_slice(&bytes(&e));
                    out.extend_from_slice(&bytes(&FuseDirent {
                        ino: 42,
                        off: 2,
                        namelen: 1,
                        kind: 8,
                    }));
                    out.extend_from_slice(b"f\0\0\0\0\0\0\0");
                    send_reply(&mut s, hdr.unique, 0, &out);
                }
                other => panic!("unexpected opcode {other}"),
            }
        }
    });

    let owner = Owner::of(996, 980).unwrap();
    let spec = format!("{}{}", vm_proto::volume::SCHEME, sock.display());
    let fs = VirtioFsBackend::new("v", &spec, false, owner).unwrap();
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();

    let call_as = |opcode: u32, nodeid: u64, uid: u32, gid: u32, body: &[u8]| -> Reply<Vec<u8>> {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 11,
            nodeid,
            uid,
            gid,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [
            DescSpan {
                addr: ASK,
                len: ask.len() as u32,
                writable: false,
            },
            DescSpan {
                addr: REPLY,
                len: 0x4_0000,
                writable: true,
            },
        ];
        let len = fs.handle_request(&mem, &spans) as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        mem.read_slice(&mut out, GuestAddress(REPLY)).unwrap();
        let hdr: FuseOutHeader = parse(&out);
        match hdr.error {
            0 => Ok(out.split_off(std::mem::size_of::<FuseOutHeader>())),
            e => Err(-e),
        }
    };

    // INIT clamps max_write to 1 MiB and max_pages to 256.
    let init_req = FuseInitIn {
        major: 7,
        minor: 31,
        max_readahead: 128 << 10,
        flags: 0xffffffff,
    };
    let init_out: FuseInitOut = parse(&call_as(FUSE_INIT, 0, 0, 0, &bytes(&init_req)).unwrap());
    assert_eq!(init_out.max_write, 1 << 20);
    assert_eq!(init_out.max_pages, 256);

    // CREATE translates caller 1000:1000 -> 996:980 and reply 996:980 -> 1000:1000.
    let create_req = FuseCreateIn {
        flags: libc::O_RDWR as u32,
        mode: 0o644,
        ..Default::default()
    };
    let out = call_as(
        FUSE_CREATE,
        1,
        1000,
        1000,
        &[bytes(&create_req), cstr("f")].concat(),
    )
    .unwrap();
    let entry: FuseEntryOut = parse(&out);
    assert_eq!((entry.nodeid, entry.attr.uid, entry.attr.gid), (42, 1000, 1000));

    // SETATTR translates uid/gid both ways.
    let set = FuseSetattrIn {
        valid: FATTR_UID | FATTR_GID,
        uid: 1000,
        gid: 1000,
        ..Default::default()
    };
    let attr: FuseAttrOut = parse(&call_as(FUSE_SETATTR, 42, 1000, 1000, &bytes(&set)).unwrap());
    assert_eq!((attr.attr.uid, attr.attr.gid), (1000, 1000));

    // FORGET with zero writable spans is one-way and does not desync the next call.
    let forget_hdr = FuseInHeader {
        len: (std::mem::size_of::<FuseInHeader>() + std::mem::size_of::<FuseForgetIn>()) as u32,
        opcode: FUSE_FORGET,
        unique: 12,
        nodeid: 42,
        ..Default::default()
    };
    let forget_msg = [bytes(&forget_hdr), bytes(&FuseForgetIn { nlookup: 1 })].concat();
    mem.write_slice(&forget_msg, GuestAddress(ASK)).unwrap();
    assert_eq!(
        fs.handle_request(
            &mem,
            &[DescSpan {
                addr: ASK,
                len: forget_msg.len() as u32,
                writable: false,
            }]
        ),
        0
    );

    // GETATTR translates 996:980 -> 1000:1000, leaves 0:0 as 0:0.
    let a1: FuseAttrOut = parse(
        &call_as(FUSE_GETATTR, 1, 0, 0, &bytes(&FuseGetattrIn::default())).unwrap(),
    );
    assert_eq!((a1.attr.uid, a1.attr.gid), (1000, 1000));
    let a2: FuseAttrOut = parse(
        &call_as(FUSE_GETATTR, 2, 0, 0, &bytes(&FuseGetattrIn::default())).unwrap(),
    );
    assert_eq!((a2.attr.uid, a2.attr.gid), (0, 0));

    // READDIRPLUS translates non-zero nodeid entry.
    let rd = call_as(FUSE_READDIRPLUS, 1, 0, 0, &bytes(&FuseReadIn::default())).unwrap();
    let stride = std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseDirent>() + 8;
    let e0: FuseEntryOut = parse(&rd[0..]);
    let e1: FuseEntryOut = parse(&rd[stride..]);
    assert_eq!((e0.nodeid, e0.attr.uid, e0.attr.gid), (0, 0, 0));
    assert_eq!((e1.nodeid, e1.attr.uid, e1.attr.gid), (42, 1000, 1000));

    drop(fs);
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn volume_peer_read_only_refuses_changes_and_reconnects_after_reset() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use super::super::devices::VirtioBackend;

    let dir = std::env::temp_dir().join(format!("virtio-fs-vol-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("v.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let server = std::thread::spawn(move || {
        // Expect two connections: before and after reset().
        for _ in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            let mut hdr_buf = [0u8; std::mem::size_of::<FuseInHeader>()];
            while s.read_exact(&mut hdr_buf).is_ok() {
                let hdr: FuseInHeader = parse(&hdr_buf);
                let mut body = vec![0u8; hdr.len as usize - hdr_buf.len()];
                s.read_exact(&mut body).unwrap();
                assert!(
                    matches!(hdr.opcode, FUSE_GETATTR | FUSE_OPEN),
                    "mutating opcode {} reached read-only server",
                    hdr.opcode
                );
                let reply_body = if hdr.opcode == FUSE_OPEN {
                    bytes(&FuseOpenOut {
                        fh: 5,
                        ..Default::default()
                    })
                } else {
                    bytes(&FuseAttrOut::default())
                };
                let out = FuseOutHeader {
                    len: (std::mem::size_of::<FuseOutHeader>() + reply_body.len()) as u32,
                    error: 0,
                    unique: hdr.unique,
                };
                s.write_all(&bytes(&out)).unwrap();
                s.write_all(&reply_body).unwrap();
            }
        }
    });

    let spec = format!("{}{}", vm_proto::volume::SCHEME, sock.display());
    let mut fs = VirtioFsBackend::new("v", &spec, true, Owner::default()).unwrap();
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();

    let call = |fs: &VirtioFsBackend, opcode: u32, body: &[u8]| -> Reply<Vec<u8>> {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 3,
            nodeid: 1,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [
            DescSpan {
                addr: ASK,
                len: ask.len() as u32,
                writable: false,
            },
            DescSpan {
                addr: REPLY,
                len: 0x1_0000,
                writable: true,
            },
        ];
        let len = fs.handle_request(&mem, &spans) as usize;
        let mut out = vec![0u8; len];
        mem.read_slice(&mut out, GuestAddress(REPLY)).unwrap();
        let hdr: FuseOutHeader = parse(&out);
        match hdr.error {
            0 => Ok(out.split_off(std::mem::size_of::<FuseOutHeader>())),
            e => Err(-e),
        }
    };

    assert_eq!(call(&fs, FUSE_MKDIR, &[bytes(&FuseMkdirIn::default()), cstr("d")].concat()), Err(libc::EROFS));
    assert_eq!(call(&fs, FUSE_UNLINK, &cstr("f")), Err(libc::EROFS));
    assert_eq!(call(&fs, FUSE_SETATTR, &bytes(&FuseSetattrIn::default())), Err(libc::EROFS));
    assert_eq!(
        call(&fs, FUSE_OPEN, &bytes(&FuseOpenIn { flags: libc::O_WRONLY as u32, unused: 0 })),
        Err(libc::EROFS)
    );
    assert!(call(&fs, FUSE_OPEN, &bytes(&FuseOpenIn { flags: libc::O_RDONLY as u32, unused: 0 })).is_ok());

    // reset() drops the connection; next read-only op reconnects cleanly.
    fs.reset();
    assert!(call(&fs, FUSE_GETATTR, &bytes(&FuseGetattrIn::default())).is_ok());

    drop(fs);
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bench_concurrent_fsync_and_getattr_contention() {
    use std::sync::Arc;
    use std::time::Instant;

    // Prefer /var/tmp (disk-backed ext4/xfs) over /tmp (tmpfs) so fsync exercises real storage I/O.
    let base = if Path::new("/var/tmp").is_dir() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!("virtio-fs-fsync-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let g = Arc::new(Guest {
        mem: GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap(),
        fs: VirtioFsBackend::new("t", dir.to_str().unwrap(), false, Owner::default()).unwrap(),
        dir,
    });
    let num_files = 4usize;
    let iters_per_thread = 15usize;

    let mut fhs = Vec::with_capacity(num_files);
    for i in 0..num_files {
        let (id, fh) = g
            .create_open(ROOT, &format!("wal-{i}.bin"), libc::O_RDWR)
            .unwrap();
        g.write(fh, "initial-wal-page").unwrap();
        fhs.push((id, fh));
    }

    let other_id = g.create(ROOT, "probe.txt", "hello").unwrap();

    // Each thread uses its own GuestMemoryMmap so threads never contend on GuestMemoryMmap
    // and only exercise VirtioFsBackend::handle_request lock contention.
    let call_fs = |fs: &VirtioFsBackend,
                   mem: &GuestMemoryMmap,
                   opcode: u32,
                   nodeid: u64,
                   body: &[u8]|
     -> Reply<Vec<u8>> {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 1,
            nodeid,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [
            DescSpan {
                addr: ASK,
                len: ask.len() as u32,
                writable: false,
            },
            DescSpan {
                addr: REPLY,
                len: 0x1_0000,
                writable: true,
            },
        ];
        let len = fs.handle_request(mem, &spans) as usize;
        let mut out = vec![0u8; len];
        mem.read_slice(&mut out, GuestAddress(REPLY)).unwrap();
        let hdr: FuseOutHeader = parse(&out);
        match hdr.error {
            0 => Ok(out.split_off(std::mem::size_of::<FuseOutHeader>())),
            e => Err(-e),
        }
    };

    let t0 = Instant::now();
    let mut handles = Vec::new();
    for (idx, (id, fh)) in fhs.iter().copied().enumerate() {
        let g = Arc::clone(&g);
        handles.push(std::thread::spawn(move || {
            let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
            let payload = format!("wal-record-thread-{idx:02}-{}", "x".repeat(4000));
            let mut latencies_us = Vec::with_capacity(iters_per_thread);
            for iter in 0..iters_per_thread {
                let wreq = FuseWriteIn {
                    fh,
                    offset: (iter as u64) * 4096,
                    size: payload.len() as u32,
                    ..Default::default()
                };
                call_fs(
                    &g.fs,
                    &mem,
                    FUSE_WRITE,
                    id,
                    &[bytes(&wreq), payload.as_bytes().to_vec()].concat(),
                )
                .unwrap();

                let freq = FuseFsyncIn {
                    fh,
                    fsync_flags: 0,
                    padding: 0,
                };
                let s0 = Instant::now();
                call_fs(&g.fs, &mem, FUSE_FSYNC, id, &bytes(&freq)).unwrap();
                latencies_us.push(s0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            latencies_us
        }));
    }

    // Concurrent metadata reader thread measuring getattr tail latency while fsyncs run.
    let g_meta = Arc::clone(&g);
    let meta_handle = std::thread::spawn(move || {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
        let mut lats = Vec::with_capacity(200);
        for _ in 0..200 {
            let s0 = Instant::now();
            call_fs(
                &g_meta.fs,
                &mem,
                FUSE_GETATTR,
                other_id,
                &bytes(&FuseGetattrIn::default()),
            )
            .unwrap();
            lats.push(s0.elapsed().as_secs_f64() * 1_000_000.0);
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        lats
    });

    let mut all_fsync_us = Vec::new();
    for h in handles {
        all_fsync_us.extend(h.join().unwrap());
    }
    let total_secs = t0.elapsed().as_secs_f64();
    let mut meta_us = meta_handle.join().unwrap();

    all_fsync_us.sort_by(|a, b| a.total_cmp(b));
    meta_us.sort_by(|a, b| a.total_cmp(b));
    let pct = |v: &[f64], p: f64| {
        let i = ((p / 100.0) * v.len() as f64).ceil() as usize;
        v[i.saturating_sub(1).min(v.len() - 1)]
    };

    eprintln!(
        "BENCH virtio-fs concurrent fsync ({num_files} threads x {iters_per_thread} ops): wall={:.2}ms ops/s={:.1} p50={:.1}us p95={:.1}us p99={:.1}us",
        total_secs * 1000.0,
        all_fsync_us.len() as f64 / total_secs,
        pct(&all_fsync_us, 50.0),
        pct(&all_fsync_us, 95.0),
        pct(&all_fsync_us, 99.0),
    );
    eprintln!(
        "BENCH virtio-fs concurrent getattr during fsync (n={}): p50={:.1}us p95={:.1}us p99={:.1}us max={:.1}us",
        meta_us.len(),
        pct(&meta_us, 50.0),
        pct(&meta_us, 95.0),
        pct(&meta_us, 99.0),
        meta_us.last().copied().unwrap_or(0.0),
    );

    for (_, fh) in fhs {
        g.release(fh);
    }
}

#[test]
fn syncfs_flushes_mounted_share_and_negotiates_fuse_7_34() {
    let g = Guest::new();

    // FUSE_INIT negotiates minor 39 (>= 34 for FUSE_SYNCFS, >= 39 for FUSE_DIRECT_IO_ALLOW_MMAP).
    let init_req = FuseInitIn {
        major: 7,
        minor: 39,
        max_readahead: 128 << 10,
        flags: 0xffff_ffff,
    };
    let init_out: FuseInitOut = parse(&g.call(FUSE_INIT, 0, &bytes(&init_req)).unwrap());
    assert_eq!(init_out.major, FUSE_KERNEL_VERSION);
    assert_eq!(init_out.minor, 39);
    // Short 16-byte FuseInitIn (without flags2) must not set FUSE_INIT_EXT or flags2.
    assert_eq!(init_out.flags & FUSE_INIT_EXT, 0);
    assert_eq!(init_out.flags2, 0);

    // Extended FuseInitIn with flags2 negotiates FUSE_INIT_EXT + FUSE_DIRECT_IO_ALLOW_MMAP.
    let mut ext_payload = bytes(&init_req);
    ext_payload.extend_from_slice(&0xffff_ffffu32.to_ne_bytes());
    let ext_out: FuseInitOut = parse(&g.call(FUSE_INIT, 0, &ext_payload).unwrap());
    assert_ne!(ext_out.flags & FUSE_INIT_EXT, 0);
    assert_eq!(ext_out.flags2, FUSE_DIRECT_IO_ALLOW_MMAP_F2);

    // FUSE_SYNCFS on ROOT must call host syncfs(2) and succeed (NOT return ENOSYS).
    let (id, fh) = g.create_open(ROOT, "pg_commit.wal", libc::O_RDWR).unwrap();
    g.write(fh, "committed-tx").unwrap();
    let syncfs_in = FuseSyncfsIn { padding: 0 };
    assert_eq!(g.call(FUSE_SYNCFS, ROOT, &bytes(&syncfs_in)), Ok(vec![]));
    // Also works when given a valid child nodeid or nodeid 0.
    assert_eq!(g.call(FUSE_SYNCFS, id, &bytes(&syncfs_in)), Ok(vec![]));
    assert_eq!(g.call(FUSE_SYNCFS, 0, &bytes(&syncfs_in)), Ok(vec![]));
    // Unknown non-zero nodeid returns ENOENT.
    assert_eq!(
        g.call(FUSE_SYNCFS, 999_999, &bytes(&syncfs_in)),
        Err(libc::ENOENT)
    );
    g.release(fh);

    // Read-only share also handles FUSE_SYNCFS cleanly (syncfs on O_RDONLY dir succeeds).
    let ro = Guest::with(true);
    assert_eq!(ro.call(FUSE_SYNCFS, ROOT, &bytes(&syncfs_in)), Ok(vec![]));
}

#[test]
fn fsync_and_fsyncdir_work_concurrently_and_across_passivated_fds() {
    use super::VirtioFsLimits;

    // Exercise passivated FD reopen on FUSE_FSYNC under tight FD limits.
    let dir = std::env::temp_dir().join(format!("virtio-fs-fsync-reopen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let g = Guest {
        mem: GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap(),
        fs: VirtioFsBackend::with_limits(
            "t",
            dir.to_str().unwrap(),
            false,
            Owner::default(),
            VirtioFsLimits {
                max_open_fds: 2,
                max_held_fds: 8,
                max_inodes: 64,
            },
        )
        .unwrap(),
        dir,
    };

    let mut handles = Vec::new();
    for i in 0..5 {
        let (id, fh) = g
            .create_open(ROOT, &format!("f-{i}.wal"), libc::O_RDWR)
            .unwrap();
        g.write(fh, &format!("data-{i}")).unwrap();
        handles.push((id, fh));
    }

    // Earlier FHs were passivated; FUSE_FSYNC must transparently reopen and sync them.
    for (id, fh) in &handles {
        let req = FuseFsyncIn {
            fh: *fh,
            fsync_flags: FUSE_FSYNC_FDATASYNC,
            padding: 0,
        };
        g.call(FUSE_FSYNC, *id, &bytes(&req)).unwrap();
    }

    let dfh = parse::<FuseOpenOut>(
        &g.call(FUSE_OPENDIR, ROOT, &bytes(&FuseOpenIn::default()))
            .unwrap(),
    )
    .fh;
    g.call(
        FUSE_FSYNCDIR,
        ROOT,
        &bytes(&FuseFsyncIn {
            fh: dfh,
            fsync_flags: 0,
            padding: 0,
        }),
    )
    .unwrap();
    g.call(
        FUSE_RELEASEDIR,
        ROOT,
        &bytes(&FuseReleaseIn {
            fh: dfh,
            ..Default::default()
        }),
    )
    .unwrap();
    for (_, fh) in handles {
        g.release(fh);
    }
}

#[test]
fn cache_mode_direct_vs_writeback_negotiates_fuse_init_and_fopen_flags() {
    use super::VirtioFsCacheMode;

    let init_req = FuseInitIn {
        major: 7,
        minor: 39,
        max_readahead: 128 << 10,
        flags: 0xffff_ffff,
    };

    // Default (VirtioFsCacheMode::Direct): zero guest double page-cache.
    let g_direct = Guest::new();
    let direct_init: FuseInitOut = parse(&g_direct.call(FUSE_INIT, 0, &bytes(&init_req)).unwrap());
    let expected_direct = FUSE_PARALLEL_DIROPS | FUSE_ASYNC_READ | FUSE_MAX_PAGES | FUSE_BIG_WRITES;
    assert_eq!(direct_init.flags & expected_direct, expected_direct);
    assert_eq!(direct_init.flags & FUSE_WRITEBACK_CACHE, 0);
    assert_eq!(direct_init.flags & FUSE_DO_READDIRPLUS, 0);
    assert_eq!(direct_init.flags & FUSE_READDIRPLUS_AUTO, 0);

    let create_req = FuseCreateIn {
        flags: libc::O_RDWR as u32,
        mode: 0o644,
        ..Default::default()
    };
    let out = g_direct
        .call(FUSE_CREATE, ROOT, &[bytes(&create_req), cstr("b")].concat())
        .unwrap();
    let e_create: FuseEntryOut = parse(&out);
    let o_create: FuseOpenOut = parse(&out[std::mem::size_of::<FuseEntryOut>()..]);
    assert_eq!((e_create.entry_valid, e_create.attr_valid), (0, 0));
    assert_ne!(o_create.open_flags & FOPEN_DIRECT_IO, 0);
    assert_ne!(o_create.open_flags & FOPEN_PARALLEL_DIRECT_WRITES, 0);
    assert_eq!(o_create.open_flags & FOPEN_KEEP_CACHE, 0);
    g_direct.release(o_create.fh);

    let open_out: FuseOpenOut = parse(
        &g_direct
            .call(
                FUSE_OPEN,
                e_create.nodeid,
                &bytes(&FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    unused: 0,
                }),
            )
            .unwrap(),
    );
    assert_ne!(open_out.open_flags & FOPEN_DIRECT_IO, 0);
    assert_ne!(open_out.open_flags & FOPEN_PARALLEL_DIRECT_WRITES, 0);
    assert_eq!(open_out.open_flags & FOPEN_KEEP_CACHE, 0);
    g_direct.release(open_out.fh);

    let l_out = g_direct.entry(FUSE_LOOKUP, ROOT, &cstr("b")).unwrap();
    assert_eq!((l_out.entry_valid, l_out.attr_valid), (0, 0));

    let mk = g_direct
        .entry(
            FUSE_MKDIR,
            ROOT,
            &[
                bytes(&FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                }),
                cstr("sub"),
            ]
            .concat(),
        )
        .unwrap();
    assert_eq!((mk.entry_valid, mk.attr_valid), (0, 0));

    let a_out: FuseAttrOut = parse(
        &g_direct
            .call(FUSE_GETATTR, e_create.nodeid, &bytes(&FuseGetattrIn::default()))
            .unwrap(),
    );
    assert_eq!(a_out.attr_valid, 0);

    let s_out: FuseAttrOut = parse(
        &g_direct
            .call(
                FUSE_SETATTR,
                e_create.nodeid,
                &bytes(&FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size: 0,
                    ..Default::default()
                }),
            )
            .unwrap(),
    );
    assert_eq!(s_out.attr_valid, 0);

    // op_opendir keeps open_flags == 0 (FOPEN_DIRECT_IO applies to regular files).
    let dfh = parse::<FuseOpenOut>(
        &g_direct
            .call(FUSE_OPENDIR, ROOT, &bytes(&FuseOpenIn::default()))
            .unwrap(),
    );
    assert_eq!(dfh.open_flags, 0);

    // FUSE_READDIRPLUS entries report entry_valid = 0, attr_valid = 0 in Direct mode.
    let rd = g_direct
        .call(
            FUSE_READDIRPLUS,
            ROOT,
            &bytes(&FuseReadIn {
                fh: dfh.fh,
                size: 4096,
                ..Default::default()
            }),
        )
        .unwrap();
    let mut off = 0usize;
    let mut saw_named = false;
    while off + std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseDirent>() <= rd.len()
    {
        let ent: FuseEntryOut = parse(&rd[off..]);
        off += std::mem::size_of::<FuseEntryOut>();
        let d: FuseDirent = parse(&rd[off..]);
        off += std::mem::size_of::<FuseDirent>();
        let name = &rd[off..off + d.namelen as usize];
        off += (d.namelen as usize).next_multiple_of(8);
        if name != b"." && name != b".." {
            assert_eq!((ent.entry_valid, ent.attr_valid), (0, 0));
            saw_named = true;
        }
    }
    assert!(saw_named);
    g_direct
        .call(
            FUSE_RELEASEDIR,
            ROOT,
            &bytes(&FuseReleaseIn {
                fh: dfh.fh,
                ..Default::default()
            }),
        )
        .unwrap();

    // VirtioFsCacheMode::Writeback: guest writeback cache + FOPEN_KEEP_CACHE + READDIRPLUS.
    let wb_dir = std::env::temp_dir().join(format!("virtio-fs-wb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wb_dir);
    std::fs::create_dir_all(&wb_dir).unwrap();
    let g_wb = Guest {
        mem: GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap(),
        fs: VirtioFsBackend::new("t", wb_dir.to_str().unwrap(), false, Owner::default())
            .unwrap()
            .with_cache_mode(VirtioFsCacheMode::Writeback),
        dir: wb_dir,
    };

    let wb_init: FuseInitOut = parse(&g_wb.call(FUSE_INIT, 0, &bytes(&init_req)).unwrap());
    let expected_wb = FUSE_WRITEBACK_CACHE
        | FUSE_PARALLEL_DIROPS
        | FUSE_ASYNC_READ
        | FUSE_MAX_PAGES
        | FUSE_BIG_WRITES
        | FUSE_DO_READDIRPLUS
        | FUSE_READDIRPLUS_AUTO;
    assert_eq!(wb_init.flags & expected_wb, expected_wb);

    let out_wb = g_wb
        .call(FUSE_CREATE, ROOT, &[bytes(&create_req), cstr("a")].concat())
        .unwrap();
    let e_wb: FuseEntryOut = parse(&out_wb);
    let o_wb: FuseOpenOut = parse(&out_wb[std::mem::size_of::<FuseEntryOut>()..]);
    assert!(e_wb.entry_valid > 0 && e_wb.attr_valid > 0);
    assert_ne!(o_wb.open_flags & FOPEN_KEEP_CACHE, 0);
    assert_eq!(o_wb.open_flags & FOPEN_DIRECT_IO, 0);
    g_wb.release(o_wb.fh);

    let l_wb = g_wb.entry(FUSE_LOOKUP, ROOT, &cstr("a")).unwrap();
    assert!(l_wb.entry_valid > 0 && l_wb.attr_valid > 0);
    let a_wb: FuseAttrOut = parse(
        &g_wb
            .call(FUSE_GETATTR, e_wb.nodeid, &bytes(&FuseGetattrIn::default()))
            .unwrap(),
    );
    assert!(a_wb.attr_valid > 0);

    let open_wb: FuseOpenOut = parse(
        &g_wb
            .call(
                FUSE_OPEN,
                e_wb.nodeid,
                &bytes(&FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    unused: 0,
                }),
            )
            .unwrap(),
    );
    assert_ne!(open_wb.open_flags & FOPEN_KEEP_CACHE, 0);
    assert_eq!(open_wb.open_flags & FOPEN_DIRECT_IO, 0);
    g_wb.release(open_wb.fh);
}

#[test]
fn share_spec_parsing_supports_direct_and_writeback_modes() {
    use crate::directory_sharing::{VirtioFsCacheMode, VirtioFsShareSpec};

    let def = VirtioFsShareSpec::parse("sql:/var/lib/sql").unwrap();
    assert_eq!(def.tag, "sql");
    assert_eq!(def.host_path, "/var/lib/sql");
    assert!(def.read_only);
    assert_eq!(def.cache_mode, VirtioFsCacheMode::Direct);

    let rw_direct = VirtioFsShareSpec::parse("kv:/var/lib/kv:rw:direct").unwrap();
    assert!(!rw_direct.read_only);
    assert_eq!(rw_direct.cache_mode, VirtioFsCacheMode::Direct);

    let rw_wb = VirtioFsShareSpec::parse("workspace:/tmp/ws:rw:writeback").unwrap();
    assert_eq!(rw_wb.tag, "workspace");
    assert!(!rw_wb.read_only);
    assert_eq!(rw_wb.cache_mode, VirtioFsCacheMode::Writeback);

    let ro_wb = VirtioFsShareSpec::parse("hanzo-vfs:/var/cache/hanzo-vfs:ro:writeback").unwrap();
    assert!(ro_wb.read_only);
    assert_eq!(ro_wb.cache_mode, VirtioFsCacheMode::Writeback);

    assert!(VirtioFsShareSpec::parse("bad:/tmp/x:direct:writeback").is_err());
    assert!(VirtioFsShareSpec::parse("bad:/tmp/x:ro:rw").is_err());
    assert!(VirtioFsShareSpec::parse("bad:/tmp/x:unknown").is_err());
    assert!(VirtioFsShareSpec::parse(":/tmp/x").is_err());
}

#[test]
fn volume_peer_direct_and_writeback_modes_set_expected_flags_and_ttls() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    use super::VirtioFsCacheMode;

    let dir = std::env::temp_dir().join(format!("virtio-fs-vol-dio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("v.sock");
    let listener = UnixListener::bind(&sock).unwrap();

    let server = std::thread::spawn(move || {
        // Handle two connections: Direct (default) then Writeback.
        for _ in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            let mut hdr_buf = [0u8; std::mem::size_of::<FuseInHeader>()];
            while s.read_exact(&mut hdr_buf).is_ok() {
                let hdr: FuseInHeader = parse(&hdr_buf);
                let mut body = vec![0u8; hdr.len as usize - hdr_buf.len()];
                s.read_exact(&mut body).unwrap();
                let reply_body = match hdr.opcode {
                    FUSE_INIT => bytes(&FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_VERSION,
                        flags: FUSE_WRITEBACK_CACHE
                            | FUSE_PARALLEL_DIROPS
                            | FUSE_ASYNC_READ
                            | FUSE_MAX_PAGES
                            | FUSE_BIG_WRITES
                            | FUSE_DO_READDIRPLUS
                            | FUSE_READDIRPLUS_AUTO,
                        max_write: 1 << 20,
                        max_pages: 256,
                        ..Default::default()
                    }),
                    FUSE_CREATE => {
                        let e = FuseEntryOut {
                            nodeid: 9,
                            entry_valid: 60,
                            attr_valid: 60,
                            ..Default::default()
                        };
                        let o = FuseOpenOut {
                            fh: 3,
                            open_flags: 0,
                            padding: 0,
                        };
                        [bytes(&e), bytes(&o)].concat()
                    }
                    FUSE_OPEN => bytes(&FuseOpenOut {
                        fh: 4,
                        open_flags: 0,
                        padding: 0,
                    }),
                    FUSE_GETATTR => bytes(&FuseAttrOut {
                        attr_valid: 60,
                        ..Default::default()
                    }),
                    FUSE_READDIRPLUS => {
                        let e = FuseEntryOut {
                            nodeid: 9,
                            entry_valid: 60,
                            attr_valid: 60,
                            ..Default::default()
                        };
                        let d = FuseDirent {
                            ino: 9,
                            off: 1,
                            namelen: 1,
                            kind: 8,
                        };
                        [bytes(&e), bytes(&d), b"f\0\0\0\0\0\0\0".to_vec()].concat()
                    }
                    other => panic!("unexpected opcode {other}"),
                };
                let out = FuseOutHeader {
                    len: (std::mem::size_of::<FuseOutHeader>() + reply_body.len()) as u32,
                    error: 0,
                    unique: hdr.unique,
                };
                s.write_all(&bytes(&out)).unwrap();
                s.write_all(&reply_body).unwrap();
            }
        }
    });

    let spec = format!("{}{}", vm_proto::volume::SCHEME, sock.display());
    let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap();
    let call_on = |fs: &VirtioFsBackend, opcode: u32, body: &[u8]| -> Vec<u8> {
        let head = FuseInHeader {
            len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique: 5,
            nodeid: 1,
            ..Default::default()
        };
        let ask = [bytes(&head), body.to_vec()].concat();
        mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
        let spans = [
            DescSpan {
                addr: ASK,
                len: ask.len() as u32,
                writable: false,
            },
            DescSpan {
                addr: REPLY,
                len: 0x1_0000,
                writable: true,
            },
        ];
        let len = fs.handle_request(&mem, &spans) as usize;
        let mut out = vec![0u8; len];
        mem.read_slice(&mut out, GuestAddress(REPLY)).unwrap();
        let hdr: FuseOutHeader = parse(&out);
        assert_eq!(hdr.error, 0);
        out.split_off(std::mem::size_of::<FuseOutHeader>())
    };

    // 1. Direct (default) strips FUSE_WRITEBACK_CACHE, sets FOPEN_DIRECT_IO, and zeroes TTLs.
    {
        let fs = VirtioFsBackend::new("v", &spec, false, Owner::default()).unwrap();
        let init: FuseInitOut = parse(&call_on(&fs, FUSE_INIT, &bytes(&FuseInitIn::default())));
        assert_eq!(init.flags & FUSE_WRITEBACK_CACHE, 0);
        assert_eq!(init.flags & FUSE_DO_READDIRPLUS, 0);

        let c_out = call_on(
            &fs,
            FUSE_CREATE,
            &[bytes(&FuseCreateIn::default()), cstr("f")].concat(),
        );
        let c_ent: FuseEntryOut = parse(&c_out);
        let c_open: FuseOpenOut = parse(&c_out[std::mem::size_of::<FuseEntryOut>()..]);
        assert_eq!((c_ent.entry_valid, c_ent.attr_valid), (0, 0));
        assert_ne!(c_open.open_flags & FOPEN_DIRECT_IO, 0);
        assert_eq!(c_open.open_flags & FOPEN_KEEP_CACHE, 0);

        let o_out: FuseOpenOut = parse(&call_on(&fs, FUSE_OPEN, &bytes(&FuseOpenIn::default())));
        assert_ne!(o_out.open_flags & FOPEN_DIRECT_IO, 0);

        let a_out: FuseAttrOut =
            parse(&call_on(&fs, FUSE_GETATTR, &bytes(&FuseGetattrIn::default())));
        assert_eq!(a_out.attr_valid, 0);

        let rd_ent: FuseEntryOut =
            parse(&call_on(&fs, FUSE_READDIRPLUS, &bytes(&FuseReadIn::default())));
        assert_eq!((rd_ent.entry_valid, rd_ent.attr_valid), (0, 0));
    }

    // 2. Writeback preserves FUSE_WRITEBACK_CACHE + positive TTLs and sets FOPEN_KEEP_CACHE.
    {
        let fs = VirtioFsBackend::new("v", &spec, false, Owner::default())
            .unwrap()
            .with_cache_mode(VirtioFsCacheMode::Writeback);
        let init: FuseInitOut = parse(&call_on(&fs, FUSE_INIT, &bytes(&FuseInitIn::default())));
        assert_ne!(init.flags & FUSE_WRITEBACK_CACHE, 0);
        assert_ne!(init.flags & FUSE_DO_READDIRPLUS, 0);

        let c_out = call_on(
            &fs,
            FUSE_CREATE,
            &[bytes(&FuseCreateIn::default()), cstr("f")].concat(),
        );
        let c_ent: FuseEntryOut = parse(&c_out);
        let c_open: FuseOpenOut = parse(&c_out[std::mem::size_of::<FuseEntryOut>()..]);
        assert_eq!((c_ent.entry_valid, c_ent.attr_valid), (60, 60));
        assert_ne!(c_open.open_flags & FOPEN_KEEP_CACHE, 0);
        assert_eq!(c_open.open_flags & FOPEN_DIRECT_IO, 0);

        let o_out: FuseOpenOut = parse(&call_on(&fs, FUSE_OPEN, &bytes(&FuseOpenIn::default())));
        assert_ne!(o_out.open_flags & FOPEN_KEEP_CACHE, 0);
        assert_eq!(o_out.open_flags & FOPEN_DIRECT_IO, 0);

        let a_out: FuseAttrOut =
            parse(&call_on(&fs, FUSE_GETATTR, &bytes(&FuseGetattrIn::default())));
        assert_eq!(a_out.attr_valid, 60);

        let rd_ent: FuseEntryOut =
            parse(&call_on(&fs, FUSE_READDIRPLUS, &bytes(&FuseReadIn::default())));
        assert_eq!((rd_ent.entry_valid, rd_ent.attr_valid), (60, 60));
    }

    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
