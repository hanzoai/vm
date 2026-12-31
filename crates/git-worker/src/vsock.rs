//! Linux `AF_VSOCK` and Unix domain socket listeners and dialers for `git-worker`.
//!
//! All `unsafe` syscall boundaries are confined to this module; the ZAP v2 protocol
//! codec and Git sandbox runner remain `#![forbid(unsafe_code)]`.

#[cfg(target_os = "linux")]
pub mod linux_vsock {
    use std::io;
    use std::net::TcpStream;
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
    use std::time::Duration;

    /// Linux kernel `VMADDR_CID_HOST` (always 2).
    pub const VMADDR_CID_HOST: u32 = 2;
    /// Linux kernel `VMADDR_CID_ANY` (`0xFFFF_FFFF`).
    pub const VMADDR_CID_ANY: u32 = u32::MAX;

    const LISTEN_BACKLOG: libc::c_int = 128;
    const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
    const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
    const VSOCK_BUF_BYTES: u64 = 2 * 1024 * 1024;

    /// Kernel ABI layout of `struct sockaddr_vm` (16 bytes, identical across glibc and musl).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    impl SockaddrVm {
        fn new(cid: u32, port: u32) -> Self {
            Self {
                svm_family: libc::AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_flags: 0,
                svm_zero: [0; 3],
            }
        }
    }

    /// Listening `AF_VSOCK` stream socket inside the microVM guest.
    pub struct VsockListener {
        fd: RawFd,
        host_only: bool,
    }

    impl VsockListener {
        /// Bind and listen on `AF_VSOCK` `VMADDR_CID_ANY:port`.
        /// When `host_only` is `true`, connections from any CID other than `VMADDR_CID_HOST` (2)
        /// are closed immediately on accept.
        pub fn bind(port: u32, host_only: bool) -> io::Result<Self> {
            // SAFETY: Standard POSIX socket creation for AF_VSOCK.
            let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            // Best-effort 2 MiB socket buffer sizing (matches vm-guest).
            let buf_target = VSOCK_BUF_BYTES;
            unsafe {
                let _ = libc::setsockopt(
                    fd,
                    libc::AF_VSOCK,
                    SO_VM_SOCKETS_BUFFER_MAX_SIZE,
                    (&raw const buf_target).cast(),
                    std::mem::size_of::<u64>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::AF_VSOCK,
                    SO_VM_SOCKETS_BUFFER_SIZE,
                    (&raw const buf_target).cast(),
                    std::mem::size_of::<u64>() as libc::socklen_t,
                );
            }

            let addr = SockaddrVm::new(VMADDR_CID_ANY, port);
            let ret = unsafe {
                libc::bind(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
                )
            };
            if ret < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }

            let ret = unsafe { libc::listen(fd, LISTEN_BACKLOG) };
            if ret < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }

            Ok(Self { fd, host_only })
        }

        /// Toggle non-blocking mode on the listening `AF_VSOCK` fd.
        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            let flags = unsafe { libc::fcntl(self.fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            let next = if nonblocking {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            };
            if unsafe { libc::fcntl(self.fd, libc::F_SETFL, next) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// Accept the next permitted `AF_VSOCK` peer as a `TcpStream` (full duplex fd).
        pub fn accept(&self) -> io::Result<(TcpStream, u32)> {
            loop {
                let mut peer = SockaddrVm::new(0, 0);
                let mut len = std::mem::size_of::<SockaddrVm>() as libc::socklen_t;
                let client_fd = unsafe {
                    libc::accept(
                        self.fd,
                        (&raw mut peer).cast::<libc::sockaddr>(),
                        &raw mut len,
                    )
                };
                if client_fd < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }

                let valid_addr = (len as usize) >= std::mem::size_of::<SockaddrVm>()
                    && peer.svm_family == libc::AF_VSOCK as libc::sa_family_t;
                if !valid_addr || (self.host_only && peer.svm_cid != VMADDR_CID_HOST) {
                    unsafe { libc::close(client_fd) };
                    continue;
                }

                // SAFETY: `client_fd` is a freshly accepted, uniquely owned socket fd.
                let stream = unsafe { TcpStream::from_raw_fd(client_fd) };
                return Ok((stream, peer.svm_cid));
            }
        }
    }

    impl AsRawFd for VsockListener {
        fn as_raw_fd(&self) -> RawFd {
            self.fd
        }
    }

    impl Drop for VsockListener {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    /// Dial a guest `AF_VSOCK` `(cid, port)` with bounded non-blocking connect timeout
    /// (matches `vm-linux::VirtualMachine::connect_to_vsock_port`).
    pub fn connect_vsock(cid: u32, port: u32, timeout: Duration) -> io::Result<TcpStream> {
        let sock = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }

        unsafe {
            let flags = libc::fcntl(sock, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let addr = SockaddrVm::new(cid, port);
        let ret = unsafe {
            libc::connect(
                sock,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINPROGRESS) {
                unsafe { libc::close(sock) };
                return Err(err);
            }

            let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: sock,
                events: libc::POLLOUT,
                revents: 0,
            };
            let poll_ret = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if poll_ret == 0 {
                unsafe { libc::close(sock) };
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vsock connect timed out",
                ));
            }
            if poll_ret < 0 {
                let perr = io::Error::last_os_error();
                unsafe { libc::close(sock) };
                return Err(perr);
            }

            let mut so_err: libc::c_int = 0;
            let mut err_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            unsafe {
                libc::getsockopt(
                    sock,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&raw mut so_err).cast(),
                    &raw mut err_len,
                );
            }
            if so_err != 0 {
                unsafe { libc::close(sock) };
                return Err(io::Error::from_raw_os_error(so_err));
            }
        }

        unsafe {
            let flags = libc::fcntl(sock, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(sock, libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }

        // SAFETY: `sock` is connected and uniquely owned here.
        Ok(unsafe { TcpStream::from_raw_fd(sock) })
    }
}

#[cfg(unix)]
pub mod unix_socket {
    use std::fs;
    use std::io;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    /// Unix domain socket listener that unlinks its socket file on drop.
    pub struct BoundUnixListener {
        listener: UnixListener,
        path: PathBuf,
    }

    impl BoundUnixListener {
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            let path = path.as_ref().to_path_buf();
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let listener = UnixListener::bind(&path)?;
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            }
            Ok(Self { listener, path })
        }

        pub fn accept(&self) -> io::Result<UnixStream> {
            let (stream, _) = self.listener.accept()?;
            Ok(stream)
        }

        pub fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for BoundUnixListener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    pub fn connect_unix(path: impl AsRef<Path>) -> io::Result<UnixStream> {
        UnixStream::connect(path)
    }
}
