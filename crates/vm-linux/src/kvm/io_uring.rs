//! Minimal zero-dependency Linux `io_uring` wrapper for batched async `virtio-blk`.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};

const IORING_OP_READV: u8 = 1;
const IORING_OP_WRITEV: u8 = 2;
const IORING_OP_FSYNC: u8 = 3;
const IORING_FSYNC_DATASYNC: u32 = 1;

const IORING_OFF_SQ_RING: libc::off_t = 0;
const IORING_OFF_CQ_RING: libc::off_t = 0x0800_0000;
const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

const IORING_ENTER_GETEVENTS: u32 = 1;
const IORING_FEAT_SINGLE_MMAP: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoUringSqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    op_flags: u32,
    user_data: u64,
    buf_index: u16,
    personality: u16,
    splice_fd_in: i32,
    pad2: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoUringCqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoSqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoCqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: IoSqringOffsets,
    cq_off: IoCqringOffsets,
}

#[derive(Clone, Copy)]
pub(crate) enum UringOp {
    Readv {
        fd: RawFd,
        iovs: *const libc::iovec,
        iovcnt: u32,
        offset: u64,
        user_data: u64,
    },
    Writev {
        fd: RawFd,
        iovs: *const libc::iovec,
        iovcnt: u32,
        offset: u64,
        user_data: u64,
    },
    #[allow(dead_code)]
    Fsync {
        fd: RawFd,
        datasync: bool,
        user_data: u64,
    },
}

pub(crate) struct IoUring {
    ring_fd: RawFd,
    sq_ptr: *mut u8,
    sq_len: usize,
    cq_ptr: *mut u8,
    cq_len: usize,
    sqes_ptr: *mut IoUringSqe,
    sqes_len: usize,
    sq_entries: u32,
    sq_mask: u32,
    sq_tail_off: usize,
    sq_array_off: usize,
    cq_mask: u32,
    cq_head_off: usize,
    cq_tail_off: usize,
    cq_cqes_off: usize,
}

// SAFETY: IoUring exclusively owns its fd and private ring mappings.
unsafe impl Send for IoUring {}

impl IoUring {
    pub(crate) fn new(entries: u32) -> std::io::Result<Self> {
        let mut params = IoUringParams::default();
        let rc = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                entries as libc::c_uint,
                &mut params as *mut IoUringParams,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ring_fd = rc as RawFd;

        let sq_ring_len = params.sq_off.array as usize
            + params.sq_entries as usize * std::mem::size_of::<u32>();
        let cq_ring_len = params.cq_off.cqes as usize
            + params.cq_entries as usize * std::mem::size_of::<IoUringCqe>();
        let single_mmap = params.features & IORING_FEAT_SINGLE_MMAP != 0;
        let sq_len = if single_mmap {
            sq_ring_len.max(cq_ring_len)
        } else {
            sq_ring_len
        };
        let cq_len = if single_mmap { sq_len } else { cq_ring_len };

        let sq_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                sq_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_SQ_RING,
            )
        };
        if sq_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(ring_fd);
            }
            return Err(err);
        }

        let cq_ptr = if single_mmap {
            sq_ptr
        } else {
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    cq_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_POPULATE,
                    ring_fd,
                    IORING_OFF_CQ_RING,
                )
            };
            if ptr == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::munmap(sq_ptr, sq_len);
                    libc::close(ring_fd);
                }
                return Err(err);
            }
            ptr
        };

        let sqes_len = params.sq_entries as usize * std::mem::size_of::<IoUringSqe>();
        let sqes_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                sqes_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd,
                IORING_OFF_SQES,
            )
        };
        if sqes_ptr == libc::MAP_FAILED {
            let err = std::io::Error::last_os_error();
            unsafe {
                if cq_ptr != sq_ptr {
                    libc::munmap(cq_ptr, cq_len);
                }
                libc::munmap(sq_ptr, sq_len);
                libc::close(ring_fd);
            }
            return Err(err);
        }

        let sq_mask = unsafe { *(sq_ptr.cast::<u8>().add(params.sq_off.ring_mask as usize).cast::<u32>()) };
        let cq_mask = unsafe { *(cq_ptr.cast::<u8>().add(params.cq_off.ring_mask as usize).cast::<u32>()) };

        Ok(Self {
            ring_fd,
            sq_ptr: sq_ptr.cast::<u8>(),
            sq_len,
            cq_ptr: cq_ptr.cast::<u8>(),
            cq_len,
            sqes_ptr: sqes_ptr.cast::<IoUringSqe>(),
            sqes_len,
            sq_entries: params.sq_entries,
            sq_mask,
            sq_tail_off: params.sq_off.tail as usize,
            sq_array_off: params.sq_off.array as usize,
            cq_mask,
            cq_head_off: params.cq_off.head as usize,
            cq_tail_off: params.cq_off.tail as usize,
            cq_cqes_off: params.cq_off.cqes as usize,
        })
    }

    /// Submit `ops` in a single batch and wait until all completions are written into `out`.
    pub(crate) fn submit_and_wait(
        &mut self,
        ops: &[UringOp],
        out: &mut [(u64, i32)],
    ) -> std::io::Result<usize> {
        if ops.is_empty() {
            return Ok(0);
        }
        if ops.len() > self.sq_entries as usize || ops.len() > out.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "io_uring batch exceeds ring or output capacity",
            ));
        }

        let sq_tail = unsafe { AtomicU32::from_ptr(self.sq_ptr.add(self.sq_tail_off).cast::<u32>()) };
        let sq_array = unsafe { self.sq_ptr.add(self.sq_array_off).cast::<u32>() };
        let mut tail = sq_tail.load(Ordering::Relaxed);

        for op in ops {
            let idx = tail & self.sq_mask;
            let sqe = match *op {
                UringOp::Readv {
                    fd,
                    iovs,
                    iovcnt,
                    offset,
                    user_data,
                } => IoUringSqe {
                    opcode: IORING_OP_READV,
                    fd,
                    off: offset,
                    addr: iovs as u64,
                    len: iovcnt,
                    user_data,
                    ..IoUringSqe::default()
                },
                UringOp::Writev {
                    fd,
                    iovs,
                    iovcnt,
                    offset,
                    user_data,
                } => IoUringSqe {
                    opcode: IORING_OP_WRITEV,
                    fd,
                    off: offset,
                    addr: iovs as u64,
                    len: iovcnt,
                    user_data,
                    ..IoUringSqe::default()
                },
                UringOp::Fsync {
                    fd,
                    datasync,
                    user_data,
                } => IoUringSqe {
                    opcode: IORING_OP_FSYNC,
                    fd,
                    op_flags: if datasync { IORING_FSYNC_DATASYNC } else { 0 },
                    user_data,
                    ..IoUringSqe::default()
                },
            };
            unsafe {
                self.sqes_ptr.add(idx as usize).write(sqe);
                sq_array.add(idx as usize).write(idx);
            }
            tail = tail.wrapping_add(1);
        }
        sq_tail.store(tail, Ordering::Release);

        let cq_head = unsafe { AtomicU32::from_ptr(self.cq_ptr.add(self.cq_head_off).cast::<u32>()) };
        let cq_tail = unsafe { AtomicU32::from_ptr(self.cq_ptr.add(self.cq_tail_off).cast::<u32>()) };
        let cqes = unsafe { self.cq_ptr.add(self.cq_cqes_off).cast::<IoUringCqe>() };

        let mut to_submit = ops.len() as u32;
        let mut collected = 0usize;
        let mut head = cq_head.load(Ordering::Relaxed);

        while collected < ops.len() {
            let need = (ops.len() - collected) as u32;
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.ring_fd,
                    to_submit,
                    need,
                    IORING_ENTER_GETEVENTS,
                    std::ptr::null::<libc::sigset_t>(),
                    0usize,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            to_submit = to_submit.saturating_sub(rc as u32);

            let ctail = cq_tail.load(Ordering::Acquire);
            while head != ctail && collected < out.len() {
                let cqe = unsafe { *cqes.add((head & self.cq_mask) as usize) };
                out[collected] = (cqe.user_data, cqe.res);
                collected += 1;
                head = head.wrapping_add(1);
            }
            cq_head.store(head, Ordering::Release);
        }

        Ok(collected)
    }
}

impl Drop for IoUring {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.sqes_ptr.cast::<libc::c_void>(), self.sqes_len);
            libc::munmap(self.sq_ptr.cast::<libc::c_void>(), self.sq_len);
            if self.cq_ptr != self.sq_ptr {
                libc::munmap(self.cq_ptr.cast::<libc::c_void>(), self.cq_len);
            }
            libc::close(self.ring_fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn abi_struct_sizes() {
        assert_eq!(std::mem::size_of::<IoUringSqe>(), 64);
        assert_eq!(std::mem::size_of::<IoUringCqe>(), 16);
        assert_eq!(std::mem::size_of::<IoSqringOffsets>(), 40);
        assert_eq!(std::mem::size_of::<IoCqringOffsets>(), 40);
        assert_eq!(std::mem::size_of::<IoUringParams>(), 120);
    }

    #[test]
    fn batched_writev_fsync_readv_roundtrip() {
        let mut ring = match IoUring::new(32) {
            Ok(r) => r,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => return,
            Err(e) => panic!("io_uring_setup failed: {e}"),
        };

        let dir = std::env::temp_dir().join(format!("hanzo-iouring-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("batch.raw");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.set_len(8 * 4096).unwrap();
        let fd = file.as_raw_fd();

        let src: Vec<Vec<u8>> = (0..8)
            .map(|i| (0..4096).map(|j| ((i * 31 + j) & 0xff) as u8).collect())
            .collect();
        let w_iovs: Vec<libc::iovec> = src
            .iter()
            .map(|b| libc::iovec {
                iov_base: b.as_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();
        let w_ops: Vec<UringOp> = (0..8)
            .map(|i| UringOp::Writev {
                fd,
                iovs: &w_iovs[i],
                iovcnt: 1,
                offset: (i * 4096) as u64,
                user_data: i as u64,
            })
            .collect();
        let mut cqes = [(0u64, 0i32); 8];
        assert_eq!(ring.submit_and_wait(&w_ops, &mut cqes).unwrap(), 8);
        for &(_, res) in &cqes {
            assert_eq!(res, 4096);
        }

        let mut fsync_cqe = [(0u64, 0i32); 1];
        assert_eq!(
            ring.submit_and_wait(
                &[UringOp::Fsync {
                    fd,
                    datasync: true,
                    user_data: 99,
                }],
                &mut fsync_cqe,
            )
            .unwrap(),
            1
        );
        assert_eq!(fsync_cqe[0], (99, 0));

        let mut dst: Vec<Vec<u8>> = (0..8).map(|_| vec![0u8; 4096]).collect();
        let r_iovs: Vec<libc::iovec> = dst
            .iter_mut()
            .map(|b| libc::iovec {
                iov_base: b.as_mut_ptr() as *mut libc::c_void,
                iov_len: b.len(),
            })
            .collect();
        let r_ops: Vec<UringOp> = (0..8)
            .map(|i| UringOp::Readv {
                fd,
                iovs: &r_iovs[i],
                iovcnt: 1,
                offset: (i * 4096) as u64,
                user_data: i as u64,
            })
            .collect();
        cqes = [(0u64, 0i32); 8];
        assert_eq!(ring.submit_and_wait(&r_ops, &mut cqes).unwrap(), 8);
        for &(_, res) in &cqes {
            assert_eq!(res, 4096);
        }
        assert_eq!(dst, src);

        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
