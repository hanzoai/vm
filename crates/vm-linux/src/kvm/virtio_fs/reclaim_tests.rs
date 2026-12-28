//! Regression and FD/inode reclaim tests for `VirtioFsBackend`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
use vm_proto::owner::Owner;

use super::inodes::ROOT;
use super::wire::*;
use super::{DescSpan, Dir, Files, VirtioFsBackend, VirtioFsLimits};

const ASK: u64 = 0x1000;
const REPLY: u64 = 0x8_0000;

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

struct ReclaimGuest {
    mem: GuestMemoryMmap,
    fs: VirtioFsBackend,
    dir: PathBuf,
}

impl Drop for ReclaimGuest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl ReclaimGuest {
    fn new() -> Self {
        Self::with_limits(VirtioFsLimits::default())
    }

    fn with_limits(limits: VirtioFsLimits) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("virtio-fs-reclaim-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        ReclaimGuest {
            mem: GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1 << 20)]).unwrap(),
            fs: VirtioFsBackend::with_limits(
                "t",
                dir.to_str().unwrap(),
                false,
                Owner::default(),
                limits,
            )
            .unwrap(),
            dir,
        }
    }

    fn dir(&self) -> &Dir {
        match &self.fs.files {
            Files::Dir(dir) => dir,
            Files::Volume(_) => unreachable!("a directory share"),
        }
    }

    fn call(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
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
        match head.error {
            0 => Ok(out.split_off(std::mem::size_of::<FuseOutHeader>())),
            e => Err(-e),
        }
    }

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
        assert_eq!(self.fs.handle_request(&self.mem, &spans), 0);
    }

    fn mkdir(&self, dir: u64, name: &str) -> Result<u64, i32> {
        let req = FuseMkdirIn {
            mode: 0o755,
            umask: 0,
        };
        self.call(FUSE_MKDIR, dir, &[bytes(&req), cstr(name)].concat())
            .map(|b| parse::<FuseEntryOut>(&b).nodeid)
    }

    fn create(&self, dir: u64, name: &str, text: &str) -> Result<u64, i32> {
        let (id, fh) = self.create_open(dir, name, libc::O_RDWR)?;
        self.write(fh, text)?;
        self.release(fh);
        Ok(id)
    }

    fn create_open(&self, dir: u64, name: &str, flags: i32) -> Result<(u64, u64), i32> {
        let req = FuseCreateIn {
            flags: flags as u32,
            mode: 0o644,
            ..Default::default()
        };
        let out = self.call(FUSE_CREATE, dir, &[bytes(&req), cstr(name)].concat())?;
        let open: FuseOpenOut = parse(&out[std::mem::size_of::<FuseEntryOut>()..]);
        Ok((parse::<FuseEntryOut>(&out).nodeid, open.fh))
    }

    fn release(&self, fh: u64) {
        let req = FuseReleaseIn {
            fh,
            ..Default::default()
        };
        self.call(FUSE_RELEASE, 0, &bytes(&req)).unwrap();
    }

    fn write(&self, fh: u64, text: &str) -> Result<(), i32> {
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

    fn getattr(&self, id: u64) -> Result<FuseAttr, i32> {
        self.call(FUSE_GETATTR, id, &bytes(&FuseGetattrIn::default()))
            .map(|b| parse::<FuseAttrOut>(&b).attr)
    }

    fn rename(&self, from: (u64, &str), to: (u64, &str), flags: u32) -> Result<(), i32> {
        let req = FuseRename2In {
            newdir: to.0,
            flags,
            padding: 0,
        };
        let body = [bytes(&req), cstr(from.1), cstr(to.1)].concat();
        self.call(FUSE_RENAME2, from.0, &body).map(drop)
    }

    fn unlink(&self, dir: u64, name: &str) -> Result<(), i32> {
        self.call(FUSE_UNLINK, dir, &cstr(name)).map(drop)
    }

    fn host(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap()
    }

    fn known(&self) -> usize {
        self.dir().inodes.lock().unwrap().len()
    }

    fn held_fds(&self) -> usize {
        self.dir().inodes.lock().unwrap().held_fds()
    }
}

#[test]
fn a_removed_directory_leaves_nothing_open() {
    let g = ReclaimGuest::new();
    let part = g.mkdir(ROOT, "part").unwrap();
    let ids: Vec<u64> = (0..100)
        .map(|i| g.create(part, &format!("f{i}"), "x").unwrap())
        .collect();
    std::fs::hard_link(g.dir.join("part/f0"), g.dir.join("kept")).unwrap();
    g.rename((ROOT, "part"), (ROOT, "delete_tmp_part"), 0)
        .unwrap();
    for i in 0..100 {
        g.unlink(part, &format!("f{i}")).unwrap();
    }
    g.call(FUSE_RMDIR, ROOT, &cstr("delete_tmp_part")).unwrap();
    assert_eq!(g.held_fds(), 101);
    for id in ids.into_iter().chain([part]) {
        g.notify(FUSE_FORGET, id, &bytes(&FuseForgetIn { nlookup: 1 }));
    }
    assert_eq!((g.held_fds(), g.known()), (0, 1));
    assert_eq!(g.host("kept"), "x");
}

#[test]
fn a_request_without_room_for_its_reply_does_nothing() {
    let g = ReclaimGuest::new();
    g.create(ROOT, "f", "x").unwrap();
    let body = cstr("f");
    let head = FuseInHeader {
        len: (std::mem::size_of::<FuseInHeader>() + body.len()) as u32,
        opcode: FUSE_UNLINK,
        nodeid: ROOT,
        ..Default::default()
    };
    let ask = [bytes(&head), body].concat();
    g.mem.write_slice(&ask, GuestAddress(ASK)).unwrap();
    let span = DescSpan {
        addr: ASK,
        len: ask.len() as u32,
        writable: false,
    };
    assert_eq!(g.fs.handle_request(&g.mem, &[span]), 0);
    assert_eq!(g.host("f"), "x");
}

#[test]
fn bounded_open_fd_lru_passivates_and_reopens_without_truncating() {
    let g = ReclaimGuest::with_limits(VirtioFsLimits {
        max_open_fds: 4,
        max_held_fds: 8,
        max_inodes: 64,
    });

    let mut handles = Vec::new();
    for i in 0..16 {
        let name = format!("file-{i}");
        let (id, fh) = g
            .create_open(ROOT, &name, libc::O_RDWR | libc::O_TRUNC)
            .unwrap();
        g.write(fh, &format!("payload-{i}")).unwrap();
        let st = g.fs.stats();
        assert!(
            st.open_fds <= 4,
            "open_fds {} exceeded cap 4 at step {i}",
            st.open_fds
        );
        handles.push((id, fh, name));
    }

    let st = g.fs.stats();
    assert_eq!(st.open_fds, 4);
    assert_eq!(st.passivated_fhs, 12);
    assert!(st.evicted_open_fds >= 12);

    for (i, &(_, fh, _)) in handles.iter().enumerate() {
        assert_eq!(g.read_fh(fh), format!("payload-{i}"));
        assert!(g.fs.stats().open_fds <= 4);
    }

    let (_, first_fh, ref first_name) = handles[0];
    g.write(first_fh, "updated-0").unwrap();
    assert_eq!(g.host(first_name), "updated-0");

    for (_, fh, _) in handles {
        g.release(fh);
    }
    let final_st = g.fs.stats();
    assert_eq!(final_st.open_fds, 0);
    assert_eq!(final_st.passivated_fhs, 0);
}

#[test]
fn unlinked_open_files_stay_pinned_and_hard_cap_returns_emfile() {
    let g = ReclaimGuest::with_limits(VirtioFsLimits {
        max_open_fds: 2,
        max_held_fds: 8,
        max_inodes: 64,
    });

    let (id1, fh1) = g.create_open(ROOT, "u1", libc::O_RDWR).unwrap();
    g.write(fh1, "unlinked-1").unwrap();
    g.unlink(ROOT, "u1").unwrap();

    let (id2, fh2) = g.create_open(ROOT, "u2", libc::O_RDWR).unwrap();
    g.write(fh2, "unlinked-2").unwrap();
    g.unlink(ROOT, "u2").unwrap();

    assert_eq!(g.create_open(ROOT, "u3", libc::O_RDWR), Err(libc::EMFILE));
    assert_eq!(g.read_fh(fh1), "unlinked-1");
    assert_eq!(g.read_fh(fh2), "unlinked-2");

    g.release(fh1);
    g.release(fh2);
    g.notify(FUSE_FORGET, id1, &bytes(&FuseForgetIn { nlookup: 1 }));
    g.notify(FUSE_FORGET, id2, &bytes(&FuseForgetIn { nlookup: 1 }));
    assert_eq!(g.fs.stats().open_fds, 0);
    assert_eq!(g.fs.stats().held_fds, 0);
}

#[test]
fn reading_an_unlinked_inode_keeps_it_recent_until_forget() {
    let g = ReclaimGuest::with_limits(VirtioFsLimits {
        max_held_fds: 2,
        ..VirtioFsLimits::default()
    });
    let remove = |name: &str| {
        let id = g.create(ROOT, name, name).unwrap();
        g.unlink(ROOT, name).unwrap();
        id
    };
    let a = remove("a");
    let b = remove("b");
    g.getattr(a).unwrap();
    let c = remove("c");
    assert_eq!(g.getattr(b).err(), Some(libc::ESTALE));
    g.getattr(a).unwrap();
    g.getattr(c).unwrap();
    for id in [a, b, c] {
        g.notify(FUSE_FORGET, id, &bytes(&FuseForgetIn { nlookup: 1 }));
    }
    assert_eq!((g.held_fds(), g.known()), (0, 1));
}

#[test]
fn bounded_held_fds_reclaim_lru_deleted_inodes_under_pressure() {
    let g = ReclaimGuest::with_limits(VirtioFsLimits {
        max_open_fds: 8,
        max_held_fds: 4,
        max_inodes: 64,
    });

    let mut ids = Vec::new();
    for i in 0..16 {
        let name = format!("del-{i}");
        let id = g.create(ROOT, &name, &format!("d{i}")).unwrap();
        g.unlink(ROOT, &name).unwrap();
        ids.push(id);
        assert!(
            g.held_fds() <= 4,
            "held_fds {} exceeded cap 4 at step {i}",
            g.held_fds()
        );
    }

    let st = g.fs.stats();
    assert_eq!(st.held_fds, 4);
    assert_eq!(st.evicted_held_fds, 12);

    for &id in &ids[12..] {
        assert!(g.getattr(id).is_ok());
    }
    for &id in &ids[..12] {
        assert_eq!(g.getattr(id).err(), Some(libc::ESTALE));
    }

    for id in ids {
        g.notify(FUSE_FORGET, id, &bytes(&FuseForgetIn { nlookup: 1 }));
    }
    assert_eq!((g.held_fds(), g.known()), (0, 1));
}

#[test]
fn readdirplus_triggers_idle_inode_reclaim_over_cap() {
    let g = ReclaimGuest::with_limits(VirtioFsLimits {
        max_open_fds: 8,
        max_held_fds: 8,
        max_inodes: 4,
    });
    for i in 0..8 {
        std::fs::write(g.dir.join(format!("f{i}")), "x").unwrap();
    }
    let out = g.call(FUSE_OPENDIR, ROOT, &[]).unwrap();
    let dir_fh = parse::<FuseOpenOut>(&out).fh;
    let req = FuseReadIn {
        fh: dir_fh,
        offset: 0,
        size: 64 * 1024,
        ..Default::default()
    };
    let reply = g.call(FUSE_READDIRPLUS, ROOT, &bytes(&req)).unwrap();
    assert!(!reply.is_empty());
    let mut pos = 0;
    let mut seen = Vec::new();
    let head_len = std::mem::size_of::<FuseEntryOut>() + std::mem::size_of::<FuseDirent>();
    while pos + head_len <= reply.len() {
        let ent: FuseEntryOut = parse(&reply[pos..]);
        let dirent: FuseDirent = parse(&reply[pos + std::mem::size_of::<FuseEntryOut>()..]);
        if ent.nodeid != 0 {
            seen.push(ent.nodeid);
        }
        pos += head_len + (dirent.namelen as usize).next_multiple_of(8);
    }
    assert_eq!(seen.len(), 8);
    for id in seen {
        g.notify(FUSE_FORGET, id, &bytes(&FuseForgetIn { nlookup: 1 }));
    }
    g.call(
        FUSE_RELEASEDIR,
        0,
        &bytes(&FuseReleaseIn {
            fh: dir_fh,
            ..Default::default()
        }),
    )
    .unwrap();
    assert_eq!((g.held_fds(), g.known()), (0, 1));
}
