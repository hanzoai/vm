//! Graceful `SIGTERM` shutdown hook for `hanzo-vm` (`run`, `--console`, and `--stdio`).
//!
//! Uses an async-signal-safe self-pipe so `SIGTERM` (e.g. from `hanzod`'s
//! `SystemVm::stop`) wakes a watcher thread that flushes guest disk state
//! (`sync`, bounded so a wedged guest cannot hang shutdown) and calls
//! `sandbox.stop()`, cleanly unblocking both `boot::run_command` and
//! `stdio::serve_stdio_loop`.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use vm::{Sandbox, VmState};

static SIGNAL_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

const SYNC_TIMEOUT: Duration = Duration::from_secs(30);
/// After the VM stops, how long the main thread has to return on its own.
const EXIT_GRACE: Duration = Duration::from_secs(5);

extern "C" fn handle_sigterm(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    let fd = SIGNAL_WRITE_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            libc::write(fd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }
}

pub(crate) fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

pub(crate) struct ShutdownGuard {
    read_fd: i32,
    write_fd: i32,
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ShutdownGuard {
    pub(crate) fn install(
        sandbox: Arc<Sandbox>,
        stdio_wake: Option<mpsc::Sender<Option<String>>>,
    ) -> Self {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Self {
                read_fd: -1,
                write_fd: -1,
                done: Arc::new(AtomicBool::new(true)),
                handle: None,
            };
        }
        let (read_fd, write_fd) = (fds[0], fds[1]);
        unsafe {
            for fd in [read_fd, write_fd] {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
            let wflags = libc::fcntl(write_fd, libc::F_GETFL);
            if wflags >= 0 {
                libc::fcntl(write_fd, libc::F_SETFL, wflags | libc::O_NONBLOCK);
            }
        }

        SIGNAL_WRITE_FD.store(write_fd, Ordering::Release);

        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_sigterm as *const () as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        }

        // If SIGTERM arrived before SIGNAL_WRITE_FD was published, wake now.
        if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
            let byte: u8 = 1;
            unsafe {
                libc::write(write_fd, &byte as *const u8 as *const libc::c_void, 1);
            }
        }

        let done = Arc::new(AtomicBool::new(false));
        let done_clone = done.clone();
        let handle = std::thread::Builder::new()
            .name("hanzo-vm-sigterm".into())
            .spawn(move || {
                let mut buf = [0u8; 16];
                loop {
                    let n = unsafe {
                        libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n <= 0 {
                        if n < 0
                            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                        {
                            continue;
                        }
                        break;
                    }
                    if done_clone.load(Ordering::Acquire) {
                        break;
                    }
                    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                        if sandbox.state() == VmState::Running {
                            let (sync_tx, sync_rx) = mpsc::channel();
                            let sb_sync = sandbox.clone();
                            let _ = std::thread::Builder::new()
                                .name("hanzo-vm-sync".into())
                                .spawn(move || {
                                    let _ = sb_sync.exec(
                                        &["sync"],
                                        &mut std::io::sink(),
                                        &mut std::io::sink(),
                                    );
                                    let _ = sync_tx.send(());
                                });
                            let _ = sync_rx.recv_timeout(SYNC_TIMEOUT);
                        }
                        let _ = sandbox.stop();
                        if let Some(ref tx) = stdio_wake {
                            let _ = tx.send(None);
                        }
                        // A guest command's output stream never ends once the
                        // guest is gone, so `run` would wait forever. The guest
                        // has synced and its vCPUs are stopped: leave.
                        let deadline = std::time::Instant::now() + EXIT_GRACE;
                        while !done_clone.load(Ordering::Acquire) {
                            if std::time::Instant::now() >= deadline {
                                eprintln!("hanzo-vm: SIGTERM: guest stopped, exiting");
                                std::process::exit(143);
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        break;
                    }
                }
            })
            .ok();

        Self {
            read_fd,
            write_fd,
            done,
            handle,
        }
    }
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        SIGNAL_WRITE_FD.store(-1, Ordering::Release);
        if self.write_fd >= 0 {
            let byte: u8 = 0;
            unsafe {
                libc::write(self.write_fd, &byte as *const u8 as *const libc::c_void, 1);
                libc::close(self.write_fd);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if self.read_fd >= 0 {
            unsafe {
                libc::close(self.read_fd);
            }
        }
    }
}
