#[cfg(target_os = "linux")]
mod guest {
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    use vm_proto::auth;
    use vm_proto::frame::{self, BinCodec};
    use vm_proto::{
        ChmodRequest, CopyRequest, DirEntry, DiscardRequest, DownloadProgress, DownloadRequest,
        ExecRequest, ForwardRequest, ForwardResponse, FsOkResponse, MkdirRequest, MountRequest,
        MountResponse, ReadDirRequest, ReadDirResponse, ReadFileRequest, RemoveRequest,
        RenameRequest, StatRequest, StatResponse, WatchEvent, WatchRequest, WriteFileRequest,
        WriteFileResponse,
    };
    use vm_proto::{VSOCK_PORT, VSOCK_PORT_FORWARD};

    /// The run token the host put on the kernel command line, or last handed
    /// the guest over a connection that had presented it. Without one the
    /// guest serves nobody.
    static TOKEN: std::sync::RwLock<Option<auth::Token>> = std::sync::RwLock::new(None);

    fn token() -> Option<auth::Token> {
        *TOKEN
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_token(token: auth::Token) {
        *TOKEN
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(token);
    }

    /// How long a peer gets, in all, to present the token before it is
    /// dropped. A stranger cannot hold a thread longer by connecting and
    /// saying nothing, or by saying it slowly. The host answers at once, and
    /// retries a connection that was dropped.
    const AUTH_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

    /// Peers that have connected and not yet proved the token, per port.
    static PENDING_CONTROL: auth::Pending = auth::Pending::new(auth::MAX_PENDING);
    static PENDING_FORWARD: auth::Pending = auth::Pending::new(auth::MAX_PENDING);

    /// True once the peer has proved it holds the run token. Every connection
    /// on both vsock ports goes through here before anything else is read.
    /// The pre-auth place it holds is given back either way.
    fn admitted(stream: &mut std::net::TcpStream, place: auth::Slot) -> bool {
        auth::serve_within(stream, token().as_ref(), AUTH_WAIT, || place.claim())
    }

    /// The address of a vsock peer, as `accept` returns it.
    #[repr(C)]
    struct SockaddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    impl SockaddrVm {
        fn new(port: u32, cid: u32) -> Self {
            Self {
                svm_family: libc::AF_VSOCK as libc::sa_family_t,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_flags: 0,
                svm_zero: [0; 3],
            }
        }

        /// Whether `len` bytes of this address name the host. An address the
        /// kernel did not fill in, or of another family, names nobody.
        fn is_host(&self, len: libc::socklen_t) -> bool {
            len as usize >= std::mem::size_of::<Self>()
                && self.svm_family == libc::AF_VSOCK as libc::sa_family_t
                && auth::peer_is_host(self.svm_cid)
        }
    }

    /// Take the next connection off `listener_fd`. Only the host is served: a
    /// process inside the guest can read the token from `/proc/cmdline`, and
    /// its connections arrive from the guest's own CID, so they are closed
    /// here. `None` when nothing was accepted or the peer is not the host.
    fn accept_host(listener_fd: i32) -> Option<std::net::TcpStream> {
        let mut peer = SockaddrVm::new(0, 0);
        let mut len = std::mem::size_of::<SockaddrVm>() as libc::socklen_t;
        let fd = unsafe {
            libc::accept(
                listener_fd,
                &mut peer as *mut SockaddrVm as *mut libc::sockaddr,
                &mut len,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: fd is a socket accept() just returned and nothing else owns.
        let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        peer.is_host(len).then_some(stream)
    }

    /// Give an accepted peer its own thread and a pre-auth place; when the
    /// places are taken the oldest peer that has not proved itself is cut
    /// loose. A peer that cannot be had a thread is dropped, which closes it;
    /// a thread that cannot be started must never take PID 1 down with it.
    fn dispatch(
        stream: std::net::TcpStream,
        pending: &'static auth::Pending,
        handle: fn(std::net::TcpStream, auth::Slot),
    ) {
        let Some(place) = pending.take(&stream) else {
            return;
        };
        let _ = std::thread::Builder::new().spawn(move || handle(stream, place));
    }

    fn uptime_ms() -> f64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as f64 * 1000.0 + ts.tv_nsec as f64 / 1e6
    }

    static STDERR_IS_NULL: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Boot stage log with a monotonic timestamp. Uses a raw write so a
    /// missing or broken console can never panic PID 1.
    fn stage(msg: &str) {
        if STDERR_IS_NULL.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let s = format!("vm-guest[{:7.1}ms]: {}\n", uptime_ms(), msg);
        unsafe { libc::write(2, s.as_ptr() as *const libc::c_void, s.len()) };
    }

    fn fd_is_dev_null(fd: i32) -> bool {
        unsafe {
            let mut st_fd: libc::stat = std::mem::zeroed();
            let mut st_null: libc::stat = std::mem::zeroed();
            libc::fstat(fd, &mut st_fd) == 0
                && libc::stat(c"/dev/null".as_ptr(), &mut st_null) == 0
                && st_fd.st_dev == st_null.st_dev
                && st_fd.st_ino == st_null.st_ino
        }
    }

    /// Ensure fds 0-2 exist so stdio writes never hit EBADF. When the VM has
    /// no console device the kernel starts PID 1 with no open fds.
    fn ensure_stdio() {
        unsafe {
            if libc::fcntl(2, libc::F_GETFD) >= 0 {
                if fd_is_dev_null(2) {
                    STDERR_IS_NULL.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                return;
            }
            let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if fd >= 0 {
                for t in 0..3 {
                    libc::dup2(fd, t);
                }
                if fd > 2 {
                    libc::close(fd);
                }
                STDERR_IS_NULL.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    fn mount_fs(source: &str, target: &str, fstype: &str, data: Option<&str>) -> bool {
        mount_fs_with_flags(source, target, fstype, 0, data)
    }

    fn mount_fs_with_flags(
        source: &str,
        target: &str,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> bool {
        use std::ffi::CString;

        let c_source = CString::new(source).unwrap();
        let c_target = CString::new(target).unwrap();
        let c_fstype = CString::new(fstype).unwrap();

        let data_ptr = data.map(|d| CString::new(d).unwrap());
        let ret = unsafe {
            libc::mount(
                c_source.as_ptr(),
                c_target.as_ptr(),
                c_fstype.as_ptr(),
                flags,
                data_ptr
                    .as_ref()
                    .map_or(std::ptr::null(), |d| d.as_ptr() as *const libc::c_void),
            )
        };
        if ret != 0 {
            eprintln!(
                "vm-guest: failed to mount {} on {}: {}",
                source,
                target,
                std::io::Error::last_os_error()
            );
            return false;
        }
        true
    }

    /// Returns true if the kernel command line contains the exact
    /// whitespace-delimited token `hanzo.overlay=tmpfs`.
    pub(crate) fn wants_tmpfs_overlay(cmdline: &str) -> bool {
        cmdline
            .split_whitespace()
            .any(|tok| tok == "hanzo.overlay=tmpfs")
    }

    /// When `hanzo.overlay=tmpfs` is present on `/proc/cmdline`, layer a
    /// writable tmpfs-backed overlayfs over the read-only root and `pivot_root`
    /// onto it. Falls back to writable tmpfs mounts on `/tmp`, `/run`, and
    /// `/var/tmp` if overlay/pivot fails so the guest still boots cleanly.
    fn setup_tmpfs_root_overlay() {
        use std::ffi::CString;

        let mounted_proc = if !std::path::Path::new("/proc/cmdline").exists() {
            mount_fs("proc", "/proc", "proc", None)
        } else {
            false
        };
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        if mounted_proc {
            let _ = unsafe { libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH) };
        }
        if !wants_tmpfs_overlay(&cmdline) {
            return;
        }

        let candidates = ["/mnt/.root-overlay", "/run", "/mnt", "/tmp"];
        let mut base: Option<&str> = None;
        for dir in candidates {
            let p = std::path::Path::new(dir);
            if !p.is_dir() {
                let _ = std::fs::create_dir_all(p);
            }
            if p.is_dir() && mount_fs("tmpfs", dir, "tmpfs", Some("mode=0755")) {
                base = Some(dir);
                break;
            }
        }

        let Some(base) = base else {
            stage("warning: no mountpoint available for tmpfs root overlay; falling back");
            fallback_writable_tmpfs();
            return;
        };

        let upper = format!("{base}/upper");
        let work = format!("{base}/work");
        let merged = format!("{base}/merged");
        if std::fs::create_dir_all(&upper).is_err()
            || std::fs::create_dir_all(&work).is_err()
            || std::fs::create_dir_all(&merged).is_err()
        {
            stage("warning: failed to create overlay dirs; falling back to tmpfs mounts");
            fallback_writable_tmpfs();
            return;
        }

        let opts = format!("lowerdir=/,upperdir={upper},workdir={work}");
        if !mount_fs("overlay", &merged, "overlay", Some(&opts)) {
            stage("warning: overlayfs root mount failed; falling back to tmpfs mounts");
            fallback_writable_tmpfs();
            return;
        }

        let oldroot = format!("{merged}/.oldroot");
        if std::fs::create_dir_all(&oldroot).is_err() {
            let c_merged = CString::new(merged.as_str()).unwrap();
            unsafe { libc::umount2(c_merged.as_ptr(), libc::MNT_DETACH) };
            stage("warning: failed to create .oldroot; falling back to tmpfs mounts");
            fallback_writable_tmpfs();
            return;
        }

        let c_merged = CString::new(merged.as_str()).unwrap();
        let c_oldroot = CString::new(oldroot.as_str()).unwrap();
        let rc =
            unsafe { libc::syscall(libc::SYS_pivot_root, c_merged.as_ptr(), c_oldroot.as_ptr()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let _ = unsafe { libc::umount2(c_merged.as_ptr(), libc::MNT_DETACH) };
            stage(&format!(
                "warning: pivot_root failed ({err}); falling back to tmpfs mounts"
            ));
            fallback_writable_tmpfs();
            return;
        }

        unsafe {
            let _ = libc::chdir(c"/".as_ptr());
            // Move kernel-mounted devtmpfs onto the new root if present so
            // existing device nodes stay live even if the image contains /dev/null.
            let _ = libc::mount(
                c"/.oldroot/dev".as_ptr(),
                c"/dev".as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            );
            let _ = libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH);
        }
        stage("writable tmpfs overlayfs root active");
    }

    fn fallback_writable_tmpfs() {
        for dir in ["/tmp", "/run", "/var/tmp"] {
            if std::path::Path::new(dir).is_dir() {
                mount_fs("tmpfs", dir, "tmpfs", None);
            }
        }
    }

    fn mount_filesystems() {
        mount_fs("proc", "/proc", "proc", None);
        // Reclaim clean guest VFS/page cache promptly and bound dirty writeback
        // so virtio-balloon free-page reporting returns unused host RAM instead
        // of pinning duplicate host RssAnon.
        let _ = std::fs::write("/proc/sys/vm/vfs_cache_pressure", b"200\n");
        let _ = std::fs::write("/proc/sys/vm/dirty_background_bytes", b"16777216\n");
        let _ = std::fs::write("/proc/sys/vm/dirty_bytes", b"67108864\n");
        mount_fs("sysfs", "/sys", "sysfs", None);
        if !std::path::Path::new("/dev/null").exists() {
            mount_fs("devtmpfs", "/dev", "devtmpfs", None);
        }
        std::fs::create_dir_all("/dev/pts").ok();
        mount_fs(
            "devpts",
            "/dev/pts",
            "devpts",
            Some("newinstance,ptmxmode=0666"),
        );
        mount_fs("tmpfs", "/tmp", "tmpfs", None);
        // POSIX shared memory. Every Linux system has one and a container
        // runtime expects it: containerd bind-mounts the host's /dev/shm into
        // any pod that shares the host IPC namespace, and refuses to start the
        // sandbox at all when there is nothing there to bind.
        std::fs::create_dir_all("/dev/shm").ok();
        mount_fs_with_flags(
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=1777"),
        );
        // Runtime state directory expected by k3s, containerd, and CNI.
        std::fs::create_dir_all("/run").ok();
        mount_fs_with_flags(
            "tmpfs",
            "/run",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        );
        mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", None);
        // BPF filesystem for container runtimes and CNI plugins; non-fatal if
        // a minimal guest kernel omits bpffs.
        if std::path::Path::new("/sys/fs/bpf").is_dir() {
            if !mount_fs_with_flags(
                "bpf",
                "/sys/fs/bpf",
                "bpf",
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                None,
            ) {
                stage("warning: bpffs mount failed; continuing without /sys/fs/bpf");
            }
        } else {
            stage("warning: /sys/fs/bpf absent; continuing without bpffs");
        }
    }

    fn process_mount(req: &MountRequest) -> MountResponse {
        if let Err(e) = std::fs::create_dir_all(&req.guest_path) {
            return MountResponse {
                tag: req.tag.clone(),
                ok: false,
                error: Some(format!(
                    "failed to create mount point {}: {}",
                    req.guest_path, e
                )),
            };
        }

        let result = if req.read_only {
            mount_overlay(&req.tag, &req.guest_path)
        } else {
            mount_direct(&req.tag, &req.guest_path)
        };
        match result {
            Ok(()) => MountResponse {
                tag: req.tag.clone(),
                ok: true,
                error: None,
            },
            Err(msg) => MountResponse {
                tag: req.tag.clone(),
                ok: false,
                error: Some(msg),
            },
        }
    }

    fn mount_overlay(tag: &str, guest_path: &str) -> Result<(), String> {
        let virtiofs_dir = format!("/mnt/.virtiofs/{}", tag);
        let overlay_dir = format!("/mnt/.overlay/{}", tag);
        let upper_dir = format!("{}/upper", overlay_dir);
        let work_dir = format!("{}/work", overlay_dir);

        std::fs::create_dir_all(&virtiofs_dir)
            .and_then(|_| std::fs::create_dir_all(&upper_dir))
            .and_then(|_| std::fs::create_dir_all(&work_dir))
            .map_err(|e| format!("failed to create staging dirs: {}", e))?;

        if !mount_fs(tag, &virtiofs_dir, "virtiofs", None) {
            return Err(format!("failed to mount virtiofs device '{}'", tag));
        }

        if !mount_fs("tmpfs", &overlay_dir, "tmpfs", None) {
            return Err(format!("failed to mount tmpfs for overlay on '{}'", tag));
        }

        // Re-create upper/work after tmpfs mount
        std::fs::create_dir_all(&upper_dir)
            .and_then(|_| std::fs::create_dir_all(&work_dir))
            .map_err(|e| format!("failed to create overlay dirs after tmpfs: {}", e))?;

        let overlay_opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            virtiofs_dir, upper_dir, work_dir
        );
        if !mount_fs("overlay", guest_path, "overlay", Some(&overlay_opts)) {
            return Err(format!("failed to mount overlay at {}", guest_path));
        }

        eprintln!("vm-guest: mounted {} -> {} (overlay)", tag, guest_path);
        Ok(())
    }

    fn mount_direct(tag: &str, guest_path: &str) -> Result<(), String> {
        if !mount_fs(tag, guest_path, "virtiofs", None) {
            return Err(format!(
                "failed to mount virtiofs device '{}' at {}",
                tag, guest_path
            ));
        }
        eprintln!("vm-guest: mounted {} -> {} (direct rw)", tag, guest_path);
        Ok(())
    }

    // ifr_name is c_char: unsigned on aarch64 (cast is a no-op there),
    // signed on x86_64 (cast is required). Keep the cast for both arches.
    #[allow(clippy::unnecessary_cast)]
    fn bring_up_interface(sock: i32, name: &[u8]) {
        unsafe {
            let mut ifr: libc::ifreq = std::mem::zeroed();
            let copy_len = name.len().min(libc::IFNAMSIZ);
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                ifr.ifr_name.as_mut_ptr() as *mut u8,
                copy_len,
            );

            let display_name = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) < 0 {
                eprintln!("vm-guest: failed to get {} flags", display_name);
                return;
            }

            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) < 0 {
                eprintln!("vm-guest: failed to bring up {}", display_name);
            }
        }
    }

    // --- Networking setup ---
    // With direct boot (no initramfs) the guest owns network setup: when a
    // virtio-net device is present (--allow-net proxy), eth0 gets the static
    // proxy address. When an initramfs configured it already, this is a no-op.

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum GuestNetMode {
        /// Host-managed L2 TAP NIC (`hanzo.net=tap`): bring link up and let guest/DHCP/CNI assign L3.
        Tap,
        /// `vm-proxy` virtual network: static guest IP `.2` and gateway/DNS `.1` inside CIDR.
        Proxy { guest_cidr: String, gateway: String },
    }

    pub(crate) fn parse_guest_net_cmdline(cmdline: &str) -> GuestNetMode {
        for tok in cmdline.split_whitespace() {
            if tok == "hanzo.net=tap" {
                return GuestNetMode::Tap;
            }
            if let Some(cidr) = tok.strip_prefix("hanzo.guest_cidr=") {
                if let Some((ip_str, prefix_str)) = cidr.split_once('/') {
                    if let (Ok(ip), Ok(prefix)) = (
                        ip_str.parse::<std::net::Ipv4Addr>(),
                        prefix_str.parse::<u8>(),
                    ) {
                        if (1..=30).contains(&prefix) {
                            let mask = u32::MAX << (32 - prefix);
                            let base = u32::from(ip) & mask;
                            let gw = std::net::Ipv4Addr::from(base + 1);
                            let guest = std::net::Ipv4Addr::from(base + 2);
                            return GuestNetMode::Proxy {
                                guest_cidr: format!("{guest}/{prefix}"),
                                gateway: gw.to_string(),
                            };
                        }
                    }
                }
            }
        }
        // RFC 6598 default (100.64.250.0/24): never collides with RFC 1918 LANs.
        GuestNetMode::Proxy {
            guest_cidr: "100.64.250.2/24".to_string(),
            gateway: "100.64.250.1".to_string(),
        }
    }

    /// Configure `eth0` from `/proc/cmdline` (`hanzo.net=tap` or `hanzo.guest_cidr=...`).
    fn configure_eth0() {
        let ip = |args: &[&str]| {
            let _ = Command::new("ip")
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        };
        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        match parse_guest_net_cmdline(&cmdline) {
            GuestNetMode::Tap => {
                ip(&["link", "set", "eth0", "up"]);
                eprintln!("vm-guest: eth0 link up (tap mode)");
            }
            GuestNetMode::Proxy {
                guest_cidr,
                gateway,
            } => {
                ip(&["addr", "add", &guest_cidr, "dev", "eth0"]);
                ip(&["link", "set", "eth0", "up"]);
                ip(&["route", "add", "default", "via", &gateway]);
                let _ = std::fs::write("/etc/resolv.conf", format!("nameserver {gateway}\n"));
                eprintln!("vm-guest: eth0 configured ({guest_cidr} via {gateway})");
            }
        }
    }

    fn setup_networking() {
        unsafe {
            let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if sock < 0 {
                eprintln!("vm-guest: failed to create socket for networking setup");
                return;
            }

            bring_up_interface(sock, b"lo\0");

            // Check if eth0 exists (network device present)
            let has_eth0 = {
                let mut ifr: libc::ifreq = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(c"eth0".as_ptr(), ifr.ifr_name.as_mut_ptr(), 5);
                libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) == 0
            };

            if !has_eth0 {
                libc::close(sock);
                eprintln!("vm-guest: no network device (sandbox mode)");
                return;
            }

            // Check if eth0 already has an IP (configured by initramfs)
            let has_ip = {
                let mut ifr: libc::ifreq = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(c"eth0".as_ptr(), ifr.ifr_name.as_mut_ptr(), 5);
                libc::ioctl(sock, libc::SIOCGIFADDR as _, &mut ifr) == 0
            };

            libc::close(sock);

            if has_ip {
                eprintln!("vm-guest: network already configured (by initramfs)");
            } else {
                configure_eth0();
            }
        }
    }

    /// Grow the root ext4 filesystem to fill /dev/vda (online resize ioctl,
    /// no e2fsprogs needed). With direct boot there is no initramfs running
    /// resize2fs, so --disk-size beyond the image's filesystem lands here.
    /// The filesystem block count comes from the ext4 superblock (byte 1024
    /// of the device: s_blocks_count_lo at +4, s_log_block_size at +24), so
    /// the common case — disk equals the image — is an exact no-op.
    fn grow_rootfs() {
        use std::os::unix::fs::FileExt;
        const BLKGETSIZE64: libc::c_ulong = 0x8008_1272; // _IOR(0x12, 114, size_t)
        const EXT4_IOC_RESIZE_FS: libc::c_ulong = 0x4008_6610; // _IOW('f', 16, u64)

        let Ok(dev) = std::fs::File::open("/dev/vda") else {
            return;
        };
        let mut sb = [0u8; 28];
        if dev.read_exact_at(&mut sb, 1024).is_err() {
            return;
        }
        let fs_blocks = u32::from_le_bytes(sb[4..8].try_into().unwrap()) as u64;
        let log_bsize = u32::from_le_bytes(sb[24..28].try_into().unwrap());
        if log_bsize > 6 {
            return; // not a sane ext4 superblock
        }
        let bsize = 1024u64 << log_bsize;

        let mut dev_bytes: u64 = 0;
        let r = unsafe {
            libc::ioctl(
                std::os::unix::io::AsRawFd::as_raw_fd(&dev),
                BLKGETSIZE64 as _,
                &mut dev_bytes,
            )
        };
        drop(dev);
        if r != 0 {
            return;
        }
        let target = dev_bytes / bsize;
        if target <= fs_blocks {
            return;
        }

        let Ok(root) = std::fs::File::open("/") else {
            return;
        };
        let ok = unsafe {
            libc::ioctl(
                std::os::unix::io::AsRawFd::as_raw_fd(&root),
                EXT4_IOC_RESIZE_FS as _,
                &target,
            ) == 0
        };
        if ok {
            stage(&format!(
                "rootfs grown to {} blocks ({}MB)",
                target,
                target * bsize / 1024 / 1024
            ));
        } else {
            eprintln!(
                "vm-guest: online resize to {} blocks failed: {}",
                target,
                std::io::Error::last_os_error()
            );
        }
    }

    fn reap_zombies() {
        loop {
            // PID 1 owns adopted orphans. Never reap an exec thread's child
            // before that thread can acquire its pidfd or collect its status.
            let ret = unsafe {
                libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG | libc::__WNOTHREAD)
            };
            if ret <= 0 {
                break;
            }
        }
    }

    /// Connections the kernel queues for an accept loop that is busy.
    const LISTEN_BACKLOG: i32 = 128;

    fn create_vsock_listener(port: u32) -> i32 {
        unsafe {
            let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
            if fd < 0 {
                panic!(
                    "vm-guest: failed to create vsock socket: {}",
                    std::io::Error::last_os_error()
                );
            }
            const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
            const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
            let buf_target: u64 = 2 * 1024 * 1024;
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

            let addr = SockaddrVm::new(port, libc::VMADDR_CID_ANY);

            let ret = libc::bind(
                fd,
                &addr as *const SockaddrVm as *const libc::sockaddr,
                std::mem::size_of::<SockaddrVm>() as libc::socklen_t,
            );
            if ret < 0 {
                panic!(
                    "vm-guest: failed to bind vsock on port {}: {}",
                    port,
                    std::io::Error::last_os_error()
                );
            }

            let ret = libc::listen(fd, LISTEN_BACKLOG);
            if ret < 0 {
                panic!(
                    "vm-guest: failed to listen on vsock: {}",
                    std::io::Error::last_os_error()
                );
            }

            fd
        }
    }

    /// Write a complete ZAP1 binary frame to `fd` via `writev`, looping on
    /// partial writes or `EINTR` so large 64 KiB chunks never truncate.
    fn write_all_frame_fd(fd: i32, msg_type: u8, flags: u16, payload: &[u8]) -> bool {
        let hdr = frame::encode_header(msg_type, flags, 0, payload);
        let mut h: &[u8] = &hdr;
        let mut p: &[u8] = payload;
        while !h.is_empty() || !p.is_empty() {
            let n = unsafe {
                if !h.is_empty() && !p.is_empty() {
                    let iov = [
                        libc::iovec {
                            iov_base: h.as_ptr() as *mut libc::c_void,
                            iov_len: h.len(),
                        },
                        libc::iovec {
                            iov_base: p.as_ptr() as *mut libc::c_void,
                            iov_len: p.len(),
                        },
                    ];
                    libc::writev(fd, iov.as_ptr(), 2)
                } else if !h.is_empty() {
                    libc::write(fd, h.as_ptr() as *const libc::c_void, h.len())
                } else {
                    libc::write(fd, p.as_ptr() as *const libc::c_void, p.len())
                }
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            let written = n as usize;
            if written >= h.len() {
                let rem = written - h.len();
                h = &[];
                p = &p[rem..];
            } else {
                h = &h[written..];
            }
        }
        true
    }

    /// Write a ZAP1 binary frame with `flags = 0`.
    fn write_frame_fd(fd: i32, msg_type: u8, payload: &[u8]) {
        let _ = write_all_frame_fd(fd, msg_type, 0, payload);
    }

    fn handle_connection(mut stream: std::net::TcpStream, place: auth::Slot) {
        if !admitted(&mut stream, place) {
            return;
        }
        let _ = stream.set_nodelay(true);
        let mut reader = std::io::BufReader::with_capacity(
            64 * 1024,
            stream.try_clone().expect("failed to clone stream"),
        );
        let mut writer = stream;
        let mut payload = Vec::with_capacity(4096);

        while let Ok(Some((msg_type, flags, _req_id))) =
            frame::read_zap_frame_into(&mut reader, frame::MAX_FRAME, &mut payload)
        {
            match msg_type {
                frame::REKEY_REQ => match auth::rekeyed(&payload) {
                    Some(fresh) => {
                        set_token(fresh);
                        let _ = frame::write_frame(&mut writer, frame::REKEY_RESP, &[]);
                    }
                    None => {
                        let _ = frame::write_frame(&mut writer, frame::ERROR, b"invalid run token");
                    }
                },
                frame::MOUNT_REQ => {
                    let mount_req = match MountRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid mount request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    let resp = process_mount(&mount_req);
                    let _ = frame::send_bin(&mut writer, frame::MOUNT_RESP, &resp);
                }
                frame::EXEC_REQ => {
                    // Zero-copy fastpath for keep-alive non-stdin exec: borrows `&str`
                    // slices straight from `&payload` with zero `Vec<String>` or `HashMap`
                    // heap allocations, spawns zero auxiliary threads, and keeps vsock open.
                    if (flags & frame::EXEC_FLAG_NO_STDIN) != 0 && reader.buffer().is_empty() {
                        let view = match vm_proto::zap::ExecReqView::parse(&payload) {
                            Ok(v) => v,
                            Err(e) => {
                                let msg = format!("invalid exec request: {}", e);
                                let _ =
                                    frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                                continue;
                            }
                        };
                        if view.argv_len() == 0 {
                            let _ = frame::write_frame(&mut writer, frame::ERROR, b"empty argv");
                            continue;
                        }
                        if !view.is_tty() {
                            let raw_fd = std::os::unix::io::AsRawFd::as_raw_fd(&writer);
                            if !handle_piped_exec_keepalive_view(&view, raw_fd) {
                                return;
                            }
                            continue;
                        }
                    }

                    let req = match ExecRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid exec request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };

                    if req.argv.is_empty() {
                        let _ = frame::write_frame(&mut writer, frame::ERROR, b"empty argv");
                        continue;
                    }

                    if req.tty.unwrap_or(false) {
                        // Preserve frames coalesced with EXEC_REQ, including an
                        // immediate signal sent before the PTY is ready.
                        let pending = reader.buffer().to_vec();
                        drop(reader);
                        let raw_fd = std::os::fd::IntoRawFd::into_raw_fd(writer);
                        handle_tty_exec(raw_fd, &req, pending);
                        return;
                    }

                    // Non-TTY streaming stdin mode: takes ownership of streams
                    handle_piped_exec(&req, reader, writer);
                    return;
                }
                frame::WATCH_REQ => {
                    let req = match WatchRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid watch request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_watch(&req, writer);
                    return;
                }
                frame::READ_FILE_REQ => {
                    let req = match ReadFileRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid read_file request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_read_file(&req, &mut writer);
                }
                frame::WRITE_FILE_REQ => {
                    let req = match WriteFileRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid write_file request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_write_file(&req, &mut reader, &mut writer);
                }
                frame::MKDIR_REQ => {
                    let req = match MkdirRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid mkdir request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_mkdir(&req, &mut writer);
                }
                frame::READ_DIR_REQ => {
                    let req = match ReadDirRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid read_dir request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_read_dir(&req, &mut writer);
                }
                frame::STAT_REQ => {
                    let req = match StatRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid stat request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_stat(&req, &mut writer);
                }
                frame::REMOVE_REQ => {
                    let req = match RemoveRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid remove request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_remove(&req, &mut writer);
                }
                frame::DISCARD_REQ => {
                    let req = match DiscardRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid discard request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_discard(&req, &mut writer);
                }
                frame::RENAME_REQ => {
                    let req = match RenameRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid rename request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_rename(&req, &mut writer);
                }
                frame::COPY_REQ => {
                    let req = match CopyRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid copy request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_copy(&req, &mut writer);
                }
                frame::CHMOD_REQ => {
                    let req = match ChmodRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid chmod request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_chmod(&req, &mut writer);
                }
                frame::DOWNLOAD_REQ => {
                    let req = match DownloadRequest::from_bin_bytes(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid download request: {}", e);
                            let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                            continue;
                        }
                    };
                    handle_download(&req, &mut writer);
                }
                frame::ATTEST_REQ => {
                    // 64 bytes, no more and no fewer: the payload IS the field a
                    // report is taken over, so a short one would be padded by
                    // the driver and a long one truncated — either way the
                    // report would answer for bytes nobody chose.
                    let Ok(bind) = <[u8; 64]>::try_from(payload.as_slice()) else {
                        let msg = format!("attest takes 64 bytes, got {}", payload.len());
                        let _ = frame::write_frame(&mut writer, frame::ERROR, msg.as_bytes());
                        continue;
                    };
                    let st = vm_measure::attest::status(&bind);
                    let encoded = frame::encode_attest_status(&st.platform, st.report.as_deref());
                    let _ = frame::write_frame(&mut writer, frame::ATTEST_RESP, &encoded);
                }
                _ => {} // unknown type, skip
            }
        }
    }

    fn handle_read_file(req: &ReadFileRequest, writer: &mut impl Write) {
        match std::fs::read(&req.path) {
            Ok(data) => {
                let _ = frame::write_frame(writer, frame::READ_FILE_RESP, &data);
            }
            Err(e) => {
                let msg = format!("read_file {}: {}", req.path, e);
                let _ = frame::write_frame(writer, frame::ERROR, msg.as_bytes());
            }
        }
    }

    fn handle_write_file(req: &WriteFileRequest, reader: &mut impl Read, writer: &mut impl Write) {
        let data = match frame::read_frame(reader) {
            Ok(Some((frame::WRITE_FILE_DATA, payload))) => payload,
            _ => {
                let resp = WriteFileResponse {
                    ok: false,
                    error: Some("expected WRITE_FILE_DATA frame".into()),
                };
                let _ = frame::send_bin(writer, frame::WRITE_FILE_RESP, &resp);
                return;
            }
        };

        if data.len() as u64 != req.len {
            let resp = WriteFileResponse {
                ok: false,
                error: Some(format!(
                    "length mismatch: expected {}, got {}",
                    req.len,
                    data.len()
                )),
            };
            let _ = frame::send_bin(writer, frame::WRITE_FILE_RESP, &resp);
            return;
        }

        if let Some(parent) = std::path::Path::new(&req.path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        match std::fs::write(&req.path, &data) {
            Ok(()) => {
                let resp = WriteFileResponse {
                    ok: true,
                    error: None,
                };
                let _ = frame::send_bin(writer, frame::WRITE_FILE_RESP, &resp);
            }
            Err(e) => {
                let resp = WriteFileResponse {
                    ok: false,
                    error: Some(format!("write_file {}: {}", req.path, e)),
                };
                let _ = frame::send_bin(writer, frame::WRITE_FILE_RESP, &resp);
            }
        }
    }

    fn send_fs_ok(writer: &mut impl Write) {
        let resp = FsOkResponse {
            ok: true,
            error: None,
        };
        let _ = frame::send_bin(writer, frame::FS_OK_RESP, &resp);
    }

    fn send_fs_err(writer: &mut impl Write, msg: String) {
        let _ = frame::write_frame(writer, frame::ERROR, msg.as_bytes());
    }

    fn handle_mkdir(req: &MkdirRequest, writer: &mut impl Write) {
        let result = if req.recursive {
            std::fs::create_dir_all(&req.path)
        } else {
            std::fs::create_dir(&req.path)
        };
        match result {
            Ok(()) => send_fs_ok(writer),
            Err(e) => send_fs_err(writer, format!("mkdir {}: {}", req.path, e)),
        }
    }

    fn handle_download(req: &DownloadRequest, writer: &mut impl Write) {
        let response = match ureq::get(&req.url).call() {
            Ok(r) => r,
            Err(e) => {
                send_fs_err(writer, format!("download failed: {e}"));
                return;
            }
        };

        let total_bytes = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let mut body = response.into_body().into_reader();

        if req.extract {
            // Stream through gzip + tar, reporting progress.
            // `strip_components` mirrors `tar --strip-components=N` — the caller
            // knows whether their tarball is directory-wrapped (Node, Pi → strip 1)
            // or flat (Codex → strip 0). The guest doesn't inspect structure.
            let progress_writer = DownloadProgressWriter {
                writer,
                bytes: 0,
                total_bytes,
                last_report: 0,
            };
            let tee = TeeReader::new(&mut body, progress_writer);
            let decoder = flate2::read::GzDecoder::new(tee);
            let mut archive = tar::Archive::new(decoder);

            if let Err(e) = std::fs::create_dir_all(&req.path) {
                send_fs_err(writer, format!("mkdir {}: {e}", req.path));
                return;
            }

            let dest = std::path::Path::new(&req.path);
            let strip = req.strip_components as usize;
            let entries = match archive.entries() {
                Ok(e) => e,
                Err(e) => {
                    send_fs_err(writer, format!("read tar entries: {e}"));
                    return;
                }
            };
            for entry in entries {
                let mut entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        send_fs_err(writer, format!("tar entry: {e}"));
                        return;
                    }
                };
                let path = match entry.path() {
                    Ok(p) => p.into_owned(),
                    Err(e) => {
                        send_fs_err(writer, format!("tar path: {e}"));
                        return;
                    }
                };
                let out_rel: std::path::PathBuf = path.components().skip(strip).collect();
                if out_rel.as_os_str().is_empty() {
                    continue; // e.g. the top-level directory entry when strip >= 1
                }
                let out_path = dest.join(&out_rel);
                if let Some(parent) = out_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Err(e) = entry.unpack(&out_path) {
                    send_fs_err(writer, format!("extract {}: {e}", out_rel.display()));
                    return;
                }
            }
        } else {
            // Download to a single file
            if let Some(parent) = std::path::Path::new(&req.path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let mut file = match std::fs::File::create(&req.path) {
                Ok(f) => f,
                Err(e) => {
                    send_fs_err(writer, format!("create {}: {e}", req.path));
                    return;
                }
            };

            let mut buf = [0u8; 65536];
            let mut bytes_downloaded: u64 = 0;
            let mut last_report: u64 = 0;
            loop {
                match body.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if file.write_all(&buf[..n]).is_err() {
                            send_fs_err(writer, format!("write {}: I/O error", req.path));
                            return;
                        }
                        bytes_downloaded += n as u64;
                        if bytes_downloaded - last_report >= 65536 {
                            last_report = bytes_downloaded;
                            let progress = DownloadProgress {
                                bytes_downloaded,
                                total_bytes,
                            };
                            let _ = frame::send_bin(writer, frame::DOWNLOAD_PROGRESS, &progress);
                        }
                    }
                    Err(e) => {
                        send_fs_err(writer, format!("download read: {e}"));
                        return;
                    }
                }
            }
        }

        send_fs_ok(writer);
    }

    /// Reader wrapper that reports download progress through the frame protocol.
    struct DownloadProgressWriter<'a, W: Write> {
        writer: &'a mut W,
        bytes: u64,
        total_bytes: Option<u64>,
        last_report: u64,
    }

    /// Tee reader: reads from inner, writes to writer (for progress tracking).
    struct TeeReader<'a, R: Read, W: Write> {
        inner: R,
        progress: DownloadProgressWriter<'a, W>,
    }

    impl<'a, R: Read, W: Write> TeeReader<'a, R, W> {
        fn new(inner: R, progress: DownloadProgressWriter<'a, W>) -> Self {
            Self { inner, progress }
        }
    }

    impl<'a, R: Read, W: Write> Read for TeeReader<'a, R, W> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.progress.bytes += n as u64;
            if self.progress.bytes - self.progress.last_report >= 65536 {
                self.progress.last_report = self.progress.bytes;
                let progress = DownloadProgress {
                    bytes_downloaded: self.progress.bytes,
                    total_bytes: self.progress.total_bytes,
                };
                let _ = frame::send_bin(self.progress.writer, frame::DOWNLOAD_PROGRESS, &progress);
            }
            Ok(n)
        }
    }

    fn handle_read_dir(req: &ReadDirRequest, writer: &mut impl Write) {
        match std::fs::read_dir(&req.path) {
            Ok(iter) => {
                let mut entries = Vec::new();
                for entry in iter.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let meta = entry.metadata();
                    let (entry_type, size) = match &meta {
                        Ok(m) if m.file_type().is_symlink() => ("symlink", m.len()),
                        Ok(m) if m.is_dir() => ("dir", m.len()),
                        Ok(m) => ("file", m.len()),
                        Err(_) => ("file", 0),
                    };
                    entries.push(DirEntry {
                        name,
                        entry_type: entry_type.to_string(),
                        size,
                    });
                }
                let resp = ReadDirResponse { entries };
                let _ = frame::send_bin(writer, frame::READ_DIR_RESP, &resp);
            }
            Err(e) => send_fs_err(writer, format!("read_dir {}: {}", req.path, e)),
        }
    }

    fn handle_stat(req: &StatRequest, writer: &mut impl Write) {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(&req.path) {
            Ok(m) => {
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let resp = StatResponse {
                    size: m.len(),
                    mode: m.mode(),
                    mtime,
                    is_dir: m.is_dir(),
                    is_file: m.is_file(),
                    is_symlink: m.file_type().is_symlink(),
                };
                let _ = frame::send_bin(writer, frame::STAT_RESP, &resp);
            }
            Err(e) => send_fs_err(writer, format!("stat {}: {}", req.path, e)),
        }
    }

    fn handle_remove(req: &RemoveRequest, writer: &mut impl Write) {
        let result = if req.recursive {
            std::fs::remove_dir_all(&req.path)
        } else {
            std::fs::remove_file(&req.path).or_else(|_| std::fs::remove_dir(&req.path))
        };
        match result {
            Ok(()) => send_fs_ok(writer),
            Err(e) => send_fs_err(writer, format!("remove {}: {}", req.path, e)),
        }
    }

    fn handle_discard(req: &DiscardRequest, writer: &mut impl Write) {
        // Find the overlay upper dir for the mount point containing this path
        let mount_point = if req.path.starts_with("/workspace") {
            "/workspace"
        } else {
            return send_fs_err(writer, format!("discard: unsupported path {}", req.path));
        };

        let upper_dir = match resolve_overlay_upper(mount_point) {
            Some((upper, _, _)) => upper,
            None => {
                return send_fs_err(writer, "discard: not an overlay mount".to_string());
            }
        };

        // Map /workspace/foo/bar.rs → {upper_dir}/foo/bar.rs
        let rel = req.path.strip_prefix(mount_point).unwrap_or(&req.path);
        let upper_path = format!("{}{}", upper_dir, rel);

        // The entry might be:
        //  1. A modified/created file or dir in the upper → remove it
        //  2. A whiteout (char device 0,0) for a deleted file → remove it
        //  3. Nothing at this exact path, but a parent dir is opaque
        //     (whole directory was deleted) → remove the opaque xattr
        //     from the nearest opaque ancestor so the lower entry shows through

        let upper = std::path::Path::new(&upper_path);
        let result = if upper.is_dir() {
            std::fs::remove_dir_all(&upper_path)
        } else if upper.exists() || upper.symlink_metadata().is_ok() {
            // exists() returns false for whiteouts/special files, but
            // symlink_metadata succeeds for any inode including char devices
            std::fs::remove_file(&upper_path)
        } else {
            // Nothing at this path in upper — check for an opaque parent dir.
            // Walk up from the target to find the nearest opaque directory and
            // remove it entirely so the whole subtree from lower is restored.
            match find_opaque_ancestor(&upper_dir, rel) {
                Some(opaque_dir) => std::fs::remove_dir_all(&opaque_dir),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("nothing to discard at {}", upper_path),
                )),
            }
        };

        match result {
            Ok(()) => {
                // Drop the kernel's dentry/inode cache so the overlay VFS
                // re-reads from lower+upper after our direct upper-dir mutation.
                let _ = std::fs::write("/proc/sys/vm/drop_caches", b"2");
                send_fs_ok(writer);
            }
            Err(e) => send_fs_err(writer, format!("discard {}: {}", upper_path, e)),
        }
    }

    /// Walk up from `rel` (e.g. "/src/main.rs") looking for an opaque directory
    /// in the upper dir. Returns the full upper path of the opaque dir if found.
    fn find_opaque_ancestor(upper_dir: &str, rel: &str) -> Option<String> {
        let mut current = rel;
        loop {
            let (parent, _) = current.rsplit_once('/')?;
            if parent.is_empty() {
                return None; // reached root, nothing to do
            }
            let candidate = format!("{}{}", upper_dir, parent);
            let p = std::path::Path::new(&candidate);
            if p.is_dir() && is_overlay_opaque(&candidate) {
                return Some(candidate);
            }
            current = parent;
        }
    }

    /// Check if a directory has the overlay opaque xattr (trusted.overlay.opaque=y).
    fn is_overlay_opaque(path: &str) -> bool {
        use std::ffi::CString;
        let Ok(c_path) = CString::new(path) else {
            return false;
        };
        let attr = c"trusted.overlay.opaque";
        let mut buf = [0u8; 2];
        let ret = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                attr.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        ret == 1 && buf[0] == b'y'
    }

    fn handle_rename(req: &RenameRequest, writer: &mut impl Write) {
        match std::fs::rename(&req.old_path, &req.new_path) {
            Ok(()) => send_fs_ok(writer),
            Err(e) => send_fs_err(
                writer,
                format!("rename {} -> {}: {}", req.old_path, req.new_path, e),
            ),
        }
    }

    fn handle_copy(req: &CopyRequest, writer: &mut impl Write) {
        let result = if req.recursive {
            copy_dir_recursive(
                std::path::Path::new(&req.src),
                std::path::Path::new(&req.dst),
            )
        } else {
            std::fs::copy(&req.src, &req.dst).map(|_| ())
        };
        match result {
            Ok(()) => send_fs_ok(writer),
            Err(e) => send_fs_err(writer, format!("copy {} -> {}: {}", req.src, req.dst, e)),
        }
    }

    /// Iterative directory copy. Preserves permissions, detects self-copy
    /// via dev+ino to prevent infinite loops.
    /// Inspired by https://github.com/mdunsmuir/copy_dir (MIT).
    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        // Detect copying a directory into itself (would loop forever).
        let dst_id = if dst.exists() {
            let m = std::fs::metadata(dst)?;
            Some((m.dev(), m.ino()))
        } else {
            std::fs::create_dir_all(dst)?;
            let m = std::fs::metadata(dst)?;
            Some((m.dev(), m.ino()))
        };

        let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
        while let Some((s, d)) = stack.pop() {
            let src_meta = std::fs::metadata(&s)?;
            std::fs::create_dir_all(&d)?;

            for entry in std::fs::read_dir(&s)? {
                let entry = entry?;
                let src_child = entry.path();
                let dst_child = d.join(entry.file_name());
                let ft = entry.file_type()?;

                if ft.is_dir() {
                    // Skip if this dir IS the destination (self-copy guard).
                    let child_meta = std::fs::metadata(&src_child)?;
                    let child_id = (child_meta.dev(), child_meta.ino());
                    if dst_id == Some(child_id) {
                        continue;
                    }
                    stack.push((src_child, dst_child));
                } else {
                    std::fs::copy(&src_child, &dst_child)?;
                }
            }

            // Preserve source directory permissions.
            std::fs::set_permissions(&d, src_meta.permissions())?;
        }
        Ok(())
    }

    fn handle_chmod(req: &ChmodRequest, writer: &mut impl Write) {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(req.mode);
        match std::fs::set_permissions(&req.path, perms) {
            Ok(()) => send_fs_ok(writer),
            Err(e) => send_fs_err(writer, format!("chmod {}: {}", req.path, e)),
        }
    }

    /// Pre-parsed, async-signal-safe process isolation settings applied inside
    /// `pre_exec` (or forked TTY child) before `exec`.
    struct PreparedExecIsolation {
        uid: Option<u32>,
        gid: Option<u32>,
        additional_gids: Vec<libc::gid_t>,
        no_new_privileges: bool,
        rlimits: Vec<(libc::c_int, libc::rlimit)>,
    }

    fn parse_rlimit_resource(name: &str) -> std::io::Result<libc::c_int> {
        let res = match name {
            "RLIMIT_AS" => libc::RLIMIT_AS,
            "RLIMIT_CORE" => libc::RLIMIT_CORE,
            "RLIMIT_CPU" => libc::RLIMIT_CPU,
            "RLIMIT_DATA" => libc::RLIMIT_DATA,
            "RLIMIT_FSIZE" => libc::RLIMIT_FSIZE,
            "RLIMIT_LOCKS" => libc::RLIMIT_LOCKS,
            "RLIMIT_MEMLOCK" => libc::RLIMIT_MEMLOCK,
            "RLIMIT_MSGQUEUE" => libc::RLIMIT_MSGQUEUE,
            "RLIMIT_NICE" => libc::RLIMIT_NICE,
            "RLIMIT_NOFILE" => libc::RLIMIT_NOFILE,
            "RLIMIT_NPROC" => libc::RLIMIT_NPROC,
            "RLIMIT_RSS" => libc::RLIMIT_RSS,
            "RLIMIT_RTPRIO" => libc::RLIMIT_RTPRIO,
            "RLIMIT_RTTIME" => libc::RLIMIT_RTTIME,
            "RLIMIT_SIGPENDING" => libc::RLIMIT_SIGPENDING,
            "RLIMIT_STACK" => libc::RLIMIT_STACK,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsupported rlimit resource '{name}'"),
                ));
            }
        };
        Ok(res as libc::c_int)
    }

    impl PreparedExecIsolation {
        fn prepare<'a>(
            uid: Option<u32>,
            gid: Option<u32>,
            additional_gids: impl IntoIterator<Item = u32>,
            no_new_privileges: bool,
            rlimits: impl IntoIterator<Item = (&'a str, u64, u64)>,
        ) -> std::io::Result<Self> {
            let mut parsed_rlimits = Vec::new();
            for (name, soft, hard) in rlimits {
                if soft > hard {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid rlimit '{name}': soft ({soft}) > hard ({hard})"),
                    ));
                }
                let resource = parse_rlimit_resource(name)?;
                parsed_rlimits.push((
                    resource,
                    libc::rlimit {
                        rlim_cur: soft as libc::rlim_t,
                        rlim_max: hard as libc::rlim_t,
                    },
                ));
            }
            let gids: Vec<libc::gid_t> = additional_gids
                .into_iter()
                .map(|g| g as libc::gid_t)
                .collect();
            Ok(Self {
                uid,
                gid,
                additional_gids: gids,
                no_new_privileges,
                rlimits: parsed_rlimits,
            })
        }

        fn from_request(req: &ExecRequest) -> std::io::Result<Self> {
            Self::prepare(
                req.uid,
                req.gid,
                req.additional_gids.iter().copied(),
                req.no_new_privileges,
                req.rlimits
                    .iter()
                    .map(|r| (r.resource.as_str(), r.soft, r.hard)),
            )
        }

        fn from_view(view: &vm_proto::zap::ExecReqView<'_>) -> std::io::Result<Self> {
            Self::prepare(
                view.uid(),
                view.gid(),
                view.additional_gids(),
                view.no_new_privileges(),
                view.rlimits(),
            )
        }

        /// Enforce rlimits -> setgroups/setgid/setuid -> PR_SET_NO_NEW_PRIVS.
        /// Async-signal-safe: allocates nothing and invokes only libc syscalls.
        #[allow(clippy::unnecessary_cast)]
        unsafe fn apply_in_child(&self) -> std::io::Result<()> {
            // 1. Apply rlimits before dropping root/CAP_SYS_RESOURCE.
            for (resource, lim) in &self.rlimits {
                if libc::setrlimit(*resource as _, lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }

            // 2. Apply supplementary groups, primary GID, and UID in strict privilege-drop order.
            let drop_creds = self.uid.is_some_and(|u| u != 0)
                || self.gid.is_some_and(|g| g != 0)
                || !self.additional_gids.is_empty();
            if drop_creds {
                let gptr = if self.additional_gids.is_empty() {
                    std::ptr::null()
                } else {
                    self.additional_gids.as_ptr()
                };
                if libc::setgroups(self.additional_gids.len() as _, gptr) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(g) = self.gid {
                    if libc::setgid(g as libc::gid_t) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some(u) = self.uid {
                    if libc::setuid(u as libc::uid_t) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }

            // 3. Enforce PR_SET_NO_NEW_PRIVS after credential transition.
            if self.no_new_privileges
                && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }

            Ok(())
        }
    }

    /// Zero-copy, zero-allocation, single-thread `poll(2)` execution path for
    /// non-stdin `EXEC_REQ` (`EXEC_FLAG_NO_STDIN`): reads `&str` slices directly
    /// from the wire payload (`0` `Vec<String>`, `0` `HashMap`), spawns zero
    /// auxiliary threads, drains stdout/stderr in 64 KiB `writev` frames, emits
    /// `EXIT_FLAG_KEEPALIVE`, and returns `true` so `handle_connection` reuses vsock.
    fn handle_piped_exec_keepalive_view(
        req: &vm_proto::zap::ExecReqView<'_>,
        vsock_fd: i32,
    ) -> bool {
        use std::os::unix::io::AsRawFd;

        let mut argv = req.argv();
        let Some(prog) = argv.next() else {
            return write_all_frame_fd(vsock_fd, frame::ERROR, 0, b"empty argv");
        };
        let isolation = match PreparedExecIsolation::from_view(req) {
            Ok(iso) => iso,
            Err(e) => {
                let msg = format!("invalid exec isolation: {e}");
                return write_all_frame_fd(vsock_fd, frame::ERROR, 0, msg.as_bytes());
            }
        };
        let mut cmd = Command::new(prog);
        cmd.args(argv);
        for (k, v) in req.env() {
            cmd.env(k, v);
        }
        if let Some(cwd) = req.cwd() {
            cmd.current_dir(cwd);
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                libc::setpgid(0, 0);
                isolation.apply_in_child()
            });
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let msg = format!("failed to spawn: {}", e);
                return write_all_frame_fd(vsock_fd, frame::ERROR, 0, msg.as_bytes());
            }
        };

        let child_pid = child.id() as i32;
        let child_stdout = child.stdout.take().unwrap();
        let child_stderr = child.stderr.take().unwrap();
        let out_fd = child_stdout.as_raw_fd();
        let err_fd = child_stderr.as_raw_fd();

        unsafe {
            for fd in [out_fd, err_fd] {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
        }

        let mut out_open = true;
        let mut err_open = true;
        let mut buf = [0u8; 65536];

        while out_open || err_open {
            let mut fds = [
                libc::pollfd {
                    fd: vsock_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if out_open { out_fd } else { -1 },
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if err_open { err_fd } else { -1 },
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            let ret = unsafe { libc::poll(fds.as_mut_ptr(), 3, -1) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                let _ = child.wait();
                return false;
            }

            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                loop {
                    let n = unsafe {
                        libc::read(out_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n > 0 {
                        if !write_all_frame_fd(vsock_fd, frame::STDOUT, 0, &buf[..n as usize]) {
                            unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                            let _ = child.wait();
                            return false;
                        }
                    } else if n == 0 {
                        out_open = false;
                        break;
                    } else {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        if e.raw_os_error() != Some(libc::EAGAIN)
                            && e.raw_os_error() != Some(libc::EWOULDBLOCK)
                        {
                            out_open = false;
                        }
                        break;
                    }
                }
            }

            if fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                loop {
                    let n = unsafe {
                        libc::read(err_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n > 0 {
                        if !write_all_frame_fd(vsock_fd, frame::STDERR, 0, &buf[..n as usize]) {
                            unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                            let _ = child.wait();
                            return false;
                        }
                    } else if n == 0 {
                        err_open = false;
                        break;
                    } else {
                        let e = std::io::Error::last_os_error();
                        if e.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        if e.raw_os_error() != Some(libc::EAGAIN)
                            && e.raw_os_error() != Some(libc::EWOULDBLOCK)
                        {
                            err_open = false;
                        }
                        break;
                    }
                }
            }

            if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                let _ = child.wait();
                return false;
            }
            if fds[0].revents & libc::POLLIN != 0 {
                let mut peek = [0u8; 1];
                let n = unsafe {
                    libc::recv(
                        vsock_fd,
                        peek.as_mut_ptr() as *mut libc::c_void,
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if n == 0 {
                    unsafe { libc::kill(-child_pid, libc::SIGTERM) };
                    let _ = child.wait();
                    return false;
                }
            }
        }

        drop(child_stdout);
        drop(child_stderr);
        let exit_code = exit_code(child.wait());
        write_all_frame_fd(
            vsock_fd,
            frame::EXIT,
            frame::EXIT_FLAG_KEEPALIVE,
            &frame::exit_payload(exit_code),
        )
    }

    fn exit_code(wait: std::io::Result<std::process::ExitStatus>) -> i32 {
        let Ok(status) = wait else { return -1 };
        status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(-1)
    }

    // Called by the spawning thread before its first wait. The input reader
    // can outlive wait(), so it may only signal through this kernel handle.
    fn child_handle(pid: libc::pid_t) -> std::io::Result<std::os::fd::OwnedFd> {
        if pid <= 1 {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let target = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
        // pidfd_open alone also accepts unrelated processes. Check that this
        // thread owns the child without consuming an already available exit.
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
        let rc = unsafe {
            libc::waitid(
                libc::P_PIDFD,
                fd as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG | libc::__WNOTHREAD,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(target)
    }

    fn signal_child(child: &std::os::fd::OwnedFd, payload: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let signal = match payload {
            // The CLI sends an empty terminate frame. Native task requests
            // carry exactly one big-endian signal number.
            [] => libc::SIGTERM,
            [a, b, c, d] => i32::from_be_bytes([*a, *b, *c, *d]),
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        };
        if !(1..=libc::SIGRTMAX()).contains(&signal) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                child.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn handle_piped_exec<R: Read + Send + 'static>(
        req: &ExecRequest,
        vsock_reader: R,
        vsock_writer: std::net::TcpStream,
    ) {
        let isolation = match PreparedExecIsolation::from_request(req) {
            Ok(iso) => iso,
            Err(e) => {
                let msg = format!("invalid exec isolation: {e}");
                let mut w = vsock_writer;
                let _ = frame::write_frame(&mut w, frame::ERROR, msg.as_bytes());
                return;
            }
        };
        let mut cmd = Command::new(&req.argv[0]);
        if req.argv.len() > 1 {
            cmd.args(&req.argv[1..]);
        }
        for (k, v) in &req.env {
            cmd.env(k, v);
        }
        if let Some(ref cwd) = req.cwd {
            cmd.current_dir(cwd);
        }
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        // Isolate the child from the guest init process group.
        unsafe {
            cmd.pre_exec(move || {
                libc::setpgid(0, 0);
                isolation.apply_in_child()
            });
        }

        match cmd.spawn() {
            Ok(mut child) => {
                let target = match child_handle(child.id() as i32) {
                    Ok(target) => target,
                    Err(e) => {
                        if e.raw_os_error() != Some(libc::ECHILD) {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                        let mut w = vsock_writer;
                        let _ = frame::write_frame(&mut w, frame::ERROR, e.to_string().as_bytes());
                        return;
                    }
                };

                // Channel serializes all frame writes to prevent interleaving
                let (tx, rx) = std::sync::mpsc::channel::<(u8, Vec<u8>)>();

                // Writer thread: drains channel, writes frames to vsock
                let mut frame_writer = vsock_writer;
                let writer_thread = std::thread::spawn(move || {
                    for (frame_type, payload) in rx {
                        if frame::write_frame(&mut frame_writer, frame_type, &payload).is_err() {
                            break;
                        }
                    }
                    // Release the control reader even if the host keeps its writer.
                    let _ = frame_writer.shutdown(std::net::Shutdown::Read);
                });

                // Thread: child stdout -> STDOUT frames (64 KiB chunks)
                let child_stdout = child.stdout.take().unwrap();
                let tx_stdout = tx.clone();
                let stdout_thread = std::thread::spawn(move || {
                    let mut stdout = child_stdout;
                    let mut buf = [0u8; 65536];
                    loop {
                        match stdout.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx_stdout.send((frame::STDOUT, buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                // Thread: child stderr -> STDERR frames (64 KiB chunks)
                let child_stderr = child.stderr.take().unwrap();
                let tx_stderr = tx.clone();
                let stderr_thread = std::thread::spawn(move || {
                    let mut stderr = child_stderr;
                    let mut buf = [0u8; 65536];
                    loop {
                        match stderr.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx_stderr.send((frame::STDERR, buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                // Thread: vsock STDIN/KILL frames -> child stdin
                let child_stdin = child.stdin.take().unwrap();
                let input_thread = std::thread::spawn(move || {
                    let mut stdin = Some(child_stdin);
                    let mut reader = vsock_reader;
                    loop {
                        match frame::read_frame(&mut reader) {
                            Ok(Some((frame::STDIN, data))) => {
                                // Closing stdin does not close the signal channel.
                                if data.is_empty()
                                    || stdin.as_mut().is_some_and(|s| s.write_all(&data).is_err())
                                {
                                    stdin = None;
                                }
                            }
                            Ok(Some((frame::KILL, payload))) => {
                                if let Err(e) = signal_child(&target, &payload) {
                                    eprintln!("vm-guest: signal rejected: {e}");
                                }
                            }
                            _ => break,
                        }
                    }
                });

                // Wait for output to drain, then wait for child
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                let exit_code = exit_code(child.wait());

                let _ = tx.send((frame::EXIT, frame::exit_payload(exit_code).to_vec()));
                drop(tx);
                let _ = writer_thread.join();

                // Input thread will exit when vsock closes or we drop
                drop(input_thread);
            }
            Err(e) => {
                let msg = format!("failed to spawn: {}", e);
                let mut w = vsock_writer;
                let _ = frame::write_frame(&mut w, frame::ERROR, msg.as_bytes());
            }
        }
    }

    /// Find the overlay upper dir for a mount point by parsing /proc/mounts.
    /// Returns (watch_path, prefix_to_strip, prefix_to_add) if overlay found.
    fn resolve_overlay_upper(mount_point: &str) -> Option<(String, String, String)> {
        let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            if parts[0] != "overlay" || parts[1] != mount_point {
                continue;
            }
            // Parse mount options to find upperdir=...
            for opt in parts[3].split(',') {
                if let Some(upper) = opt.strip_prefix("upperdir=") {
                    return Some((
                        upper.to_string(),       // watch this path
                        upper.to_string(),       // strip this prefix from events
                        mount_point.to_string(), // replace with this
                    ));
                }
            }
        }
        None
    }

    fn handle_watch(req: &WatchRequest, mut writer: std::net::TcpStream) {
        use notify::{RecursiveMode, Watcher};
        use std::os::unix::io::AsRawFd;

        // Watch the overlay mount directly. Linux >= 5.11 propagates inotify
        // events from the upper layer through to the merged mount, so we see
        // creates/modifies/deletes with proper file paths in the caller's
        // namespace — no whiteout char devices, no path rewriting.
        let watch_dir = req.path.clone();

        let (tx, rx) = std::sync::mpsc::channel();

        let mut watcher =
            match notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
                if let Ok(event) = res {
                    let _ = tx.send(event);
                }
            }) {
                Ok(w) => w,
                Err(_) => return,
            };

        if watcher
            .watch(std::path::Path::new(&watch_dir), RecursiveMode::Recursive)
            .is_err()
        {
            return;
        }

        let gitignore = {
            let mut builder = ignore::gitignore::GitignoreBuilder::new(&req.path);
            let _ = builder.add_line(None, ".git");
            builder.add(format!("{}/.gitignore", req.path));
            builder.build().unwrap_or_else(|_| {
                let mut b = ignore::gitignore::GitignoreBuilder::new(&req.path);
                let _ = b.add_line(None, ".git");
                b.build().unwrap()
            })
        };

        let vsock_raw = writer.as_raw_fd();

        loop {
            // Block until next event (or timeout to check vsock hangup)
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(event) => {
                    // Drain buffered events
                    let mut events = vec![event];
                    while let Ok(ev) = rx.try_recv() {
                        events.push(ev);
                    }

                    for event in events {
                        // Access events (open/read/close) are noise for diff
                        // tracking and agent hooks alike — only real content
                        // changes matter.
                        if matches!(event.kind, notify::EventKind::Access(_)) {
                            continue;
                        }
                        for path in &event.paths {
                            if gitignore.matched(path, path.is_dir()).is_ignore() {
                                continue;
                            }
                            if path.is_dir() {
                                continue;
                            }
                            let path_str = match path.to_str() {
                                Some(p) => p,
                                None => continue,
                            };
                            let kind = if event.kind.is_remove() {
                                vm_proto::watch_kind::DELETE
                            } else {
                                vm_proto::watch_kind::MODIFY
                            };
                            let evt = WatchEvent {
                                kind,
                                path: path_str.to_string(),
                            };
                            if frame::write_frame(&mut writer, frame::WATCH_EVENT, &evt.encode())
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }

            // Check vsock hangup
            let mut vfds = [libc::pollfd {
                fd: vsock_raw,
                events: 0,
                revents: 0,
            }];
            unsafe { libc::poll(vfds.as_mut_ptr(), 1, 0) };
            if vfds[0].revents & libc::POLLHUP != 0 {
                break;
            }
        }
    }

    fn handle_tty_exec(vsock_fd: i32, req: &ExecRequest, pending: Vec<u8>) {
        use std::ffi::CString;

        let isolation = match PreparedExecIsolation::from_request(req) {
            Ok(iso) => iso,
            Err(e) => {
                let msg = format!("invalid exec isolation: {e}");
                write_frame_fd(vsock_fd, frame::ERROR, msg.as_bytes());
                unsafe { libc::close(vsock_fd) };
                return;
            }
        };

        unsafe {
            // Set up initial winsize
            let ws = libc::winsize {
                ws_row: req.rows.unwrap_or(24),
                ws_col: req.cols.unwrap_or(80),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };

            // Allocate PTY pair
            let mut master: libc::c_int = 0;
            let mut slave: libc::c_int = 0;
            if libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const libc::winsize as *mut libc::winsize,
            ) < 0
            {
                write_frame_fd(vsock_fd, frame::ERROR, b"openpty failed");
                libc::close(vsock_fd);
                return;
            }

            let pid = libc::fork();
            if pid < 0 {
                write_frame_fd(vsock_fd, frame::ERROR, b"fork failed");
                libc::close(master);
                libc::close(slave);
                libc::close(vsock_fd);
                return;
            }

            if pid == 0 {
                // === CHILD ===
                libc::close(master);
                libc::close(vsock_fd);
                libc::setsid();
                libc::ioctl(slave, libc::TIOCSCTTY, 0);
                libc::dup2(slave, 0);
                libc::dup2(slave, 1);
                libc::dup2(slave, 2);
                if slave > 2 {
                    libc::close(slave);
                }

                // Close any other inherited fds using Linux close_range(2)
                // (async-signal-safe after fork), falling back to RLIMIT_NOFILE.
                if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) != 0 {
                    let mut lim = libc::rlimit {
                        rlim_cur: 1024,
                        rlim_max: 1024,
                    };
                    let max_fd = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0
                        && lim.rlim_cur != libc::RLIM_INFINITY
                    {
                        lim.rlim_cur.min(65_536) as i32
                    } else {
                        1024
                    };
                    for fd in 3..max_fd {
                        libc::close(fd);
                    }
                }

                // Change directory if requested
                if let Some(ref cwd) = req.cwd {
                    if let Ok(dir) = CString::new(cwd.as_str()) {
                        libc::chdir(dir.as_ptr());
                    }
                }

                // Set environment
                for (k, v) in &req.env {
                    if let Ok(var) = CString::new(format!("{}={}", k, v)) {
                        libc::putenv(var.into_raw());
                    }
                }
                if !req.env.contains_key("TERM") {
                    let term = CString::new("TERM=xterm-256color").unwrap();
                    libc::putenv(term.into_raw());
                }
                if !req.env.contains_key("PATH") {
                    let path = CString::new(
                        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    )
                    .unwrap();
                    libc::putenv(path.into_raw());
                }

                // Enforce rlimits, uid/gid/groups drop, and no_new_privileges before execvp.
                if let Err(err) = isolation.apply_in_child() {
                    let msg = format!("hanzo-vm: isolation failed: {err}\n");
                    libc::write(2, msg.as_ptr() as *const libc::c_void, msg.len());
                    libc::_exit(126);
                }

                // Build argv and exec
                let c_args: Vec<CString> = req
                    .argv
                    .iter()
                    .map(|s| CString::new(s.as_str()).unwrap_or_else(|_| CString::new("").unwrap()))
                    .collect();
                let c_argv: Vec<*const libc::c_char> = c_args
                    .iter()
                    .map(|s| s.as_ptr())
                    .chain(std::iter::once(std::ptr::null()))
                    .collect();

                libc::execvp(c_argv[0], c_argv.as_ptr());

                // If execvp returns, it failed - print error to the PTY
                let err = std::io::Error::last_os_error();
                let msg = format!("hanzo-vm: {}: {}\n", req.argv[0], err);
                libc::write(2, msg.as_ptr() as *const libc::c_void, msg.len());
                libc::_exit(127);
            }

            // === PARENT ===
            libc::close(slave);
            pty_poll_loop(vsock_fd, master, pid, pending);
            libc::close(master);
            libc::close(vsock_fd);
        }
    }

    fn pty_poll_loop(
        vsock_fd: i32,
        master_fd: i32,
        child_pid: libc::pid_t,
        mut vsock_buf: Vec<u8>,
    ) {
        let target = match child_handle(child_pid) {
            Ok(target) => target,
            Err(e) => {
                if e.raw_os_error() != Some(libc::ECHILD) {
                    // Only the spawning thread can reap this fresh fork.
                    unsafe {
                        libc::kill(child_pid, libc::SIGKILL);
                        libc::waitpid(child_pid, std::ptr::null_mut(), 0);
                    }
                }
                write_frame_fd(vsock_fd, frame::ERROR, e.to_string().as_bytes());
                return;
            }
        };
        let drain = |vsock_buf: &mut Vec<u8>| {
            // Process complete binary frames
            while let Some((msg_type, payload_start, total_len)) = frame::try_parse(vsock_buf) {
                let payload = &vsock_buf[payload_start..total_len];
                match msg_type {
                    frame::STDIN => unsafe {
                        libc::write(
                            master_fd,
                            payload.as_ptr() as *const libc::c_void,
                            payload.len(),
                        );
                    },
                    frame::RESIZE => {
                        if let Some((rows, cols)) = frame::parse_resize(payload) {
                            unsafe {
                                let ws = libc::winsize {
                                    ws_row: rows,
                                    ws_col: cols,
                                    ws_xpixel: 0,
                                    ws_ypixel: 0,
                                };
                                libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
                            }
                        }
                    }
                    frame::KILL => {
                        if let Err(e) = signal_child(&target, payload) {
                            eprintln!("vm-guest: signal rejected: {e}");
                        }
                    }
                    _ => {}
                }
                vsock_buf.drain(..total_len);
            }
        };
        drain(&mut vsock_buf);
        let mut read_buf = [0u8; 65536];

        loop {
            let mut fds = [
                libc::pollfd {
                    fd: vsock_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: master_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            let ret = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }

            // Check vsock for stdin, resize and signal frames.
            if fds[0].revents & libc::POLLIN != 0 {
                let n = unsafe {
                    libc::read(
                        vsock_fd,
                        read_buf.as_mut_ptr() as *mut libc::c_void,
                        read_buf.len(),
                    )
                };
                if n <= 0 {
                    // Host disconnected — signal child and exit
                    let _ = signal_child(&target, &libc::SIGHUP.to_be_bytes());
                    break;
                }
                vsock_buf.extend_from_slice(&read_buf[..n as usize]);

                drain(&mut vsock_buf);
            }

            if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                let _ = signal_child(&target, &libc::SIGHUP.to_be_bytes());
                break;
            }

            // Check PTY master for output — send raw bytes as STDOUT frames
            if fds[1].revents & libc::POLLIN != 0 {
                let n = unsafe {
                    libc::read(
                        master_fd,
                        read_buf.as_mut_ptr() as *mut libc::c_void,
                        read_buf.len(),
                    )
                };
                if n > 0 {
                    write_frame_fd(vsock_fd, frame::STDOUT, &read_buf[..n as usize]);
                }
            }

            if fds[1].revents & libc::POLLHUP != 0 {
                // Child closed PTY — drain remaining output
                loop {
                    let n = unsafe {
                        libc::read(
                            master_fd,
                            read_buf.as_mut_ptr() as *mut libc::c_void,
                            read_buf.len(),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                    write_frame_fd(vsock_fd, frame::STDOUT, &read_buf[..n as usize]);
                }
                break;
            }
        }

        // Wait for child and send exit code
        let mut status: libc::c_int = 0;
        let exit_code = loop {
            if unsafe { libc::waitpid(child_pid, &mut status, 0) } == child_pid {
                break exit_code(Ok(std::process::ExitStatus::from_raw(status)));
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break -1;
            }
        };

        write_frame_fd(vsock_fd, frame::EXIT, &frame::exit_payload(exit_code));
    }

    fn forward_accept_loop(listener_fd: i32) {
        loop {
            if let Some(stream) = accept_host(listener_fd) {
                dispatch(stream, &PENDING_FORWARD, handle_forward_connection);
            }
        }
    }

    fn handle_forward_connection(mut stream: std::net::TcpStream, place: auth::Slot) {
        if !admitted(&mut stream, place) {
            return;
        }
        let _ = stream.set_nodelay(true);

        // Read the forward request frame
        let (_msg_type, payload) = match frame::read_frame(&mut stream) {
            Ok(Some(f)) => f,
            _ => return,
        };

        let req = match ForwardRequest::from_bin_bytes(&payload) {
            Ok(r) => r,
            Err(e) => {
                let resp = ForwardResponse {
                    status: "error".into(),
                    message: Some(format!("invalid request: {}", e)),
                };
                let _ = frame::send_bin(&mut stream, frame::FWD_RESP, &resp);
                return;
            }
        };

        // Connect to the target port on localhost inside the guest
        let tcp_stream = match std::net::TcpStream::connect(("127.0.0.1", req.port)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("vm-guest: forward to port {} failed: {}", req.port, e);
                let resp = ForwardResponse {
                    status: "error".into(),
                    message: Some(format!("connection refused: {}", e)),
                };
                let _ = frame::send_bin(&mut stream, frame::FWD_RESP, &resp);
                return;
            }
        };

        // Send success response
        let resp = ForwardResponse {
            status: "ok".into(),
            message: None,
        };
        if frame::send_bin(&mut stream, frame::FWD_RESP, &resp).is_err() {
            return;
        }

        // Bidirectional relay between vsock and TCP
        forward_relay(stream, tcp_stream);
    }

    fn forward_relay(vsock: std::net::TcpStream, tcp: std::net::TcpStream) {
        let mut vsock_read = vsock.try_clone().expect("clone vsock");
        let mut tcp_write = tcp.try_clone().expect("clone tcp");
        let mut tcp_read = tcp;
        let mut vsock_write = vsock;

        let t1 = std::thread::spawn(move || {
            let _ = std::io::copy(&mut vsock_read, &mut tcp_write);
            let _ = tcp_write.shutdown(std::net::Shutdown::Write);
        });
        let t2 = std::thread::spawn(move || {
            let _ = std::io::copy(&mut tcp_read, &mut vsock_write);
            let _ = vsock_write.shutdown(std::net::Shutdown::Write);
        });
        let _ = t1.join();
        let _ = t2.join();
    }

    extern "C" fn sigchld_handler(_: libc::c_int) {
        // Noop — actual reaping happens in the main loop
    }

    extern "C" fn sigterm_handler(signal: libc::c_int) {
        unsafe {
            // A PTY child can receive a queued signal between fork and exec.
            // Never let the inherited init handler power off its entire VM.
            if libc::getpid() != 1 {
                libc::signal(signal, libc::SIG_DFL);
                libc::raise(signal);
                return;
            }
            libc::sync();
            libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
        }
    }

    fn is_valid_machine_id(raw: &str) -> bool {
        let id = raw.trim();
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && id.bytes().any(|b| b != b'0')
    }

    fn format_machine_id(bytes: &[u8; 16]) -> String {
        use std::fmt::Write as _;
        let mut id = String::with_capacity(33);
        for b in bytes {
            let _ = write!(&mut id, "{b:02x}");
        }
        id.push('\n');
        id
    }

    fn ensure_machine_id_at(path: &std::path::Path) -> std::io::Result<bool> {
        match std::fs::read_to_string(path) {
            Ok(existing) if is_valid_machine_id(&existing) => return Ok(false),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut bytes = [0u8; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        if bytes.iter().all(|&b| b == 0) {
            bytes[0] = 1;
        }
        std::fs::write(path, format_machine_id(&bytes))?;
        Ok(true)
    }

    fn ensure_machine_id() {
        match ensure_machine_id_at(std::path::Path::new("/etc/machine-id")) {
            Ok(true) => stage("machine-id initialized"),
            Ok(false) => {}
            Err(e) => stage(&format!(
                "warning: could not initialize /etc/machine-id: {e}"
            )),
        }
    }

    /// Raise PID 1 `RLIMIT_NOFILE` so guest workloads (k3s, containerd, databases)
    /// inherit a high file-descriptor ceiling instead of the kernel's 1024 default.
    fn raise_nofile_limit() {
        const TARGET_NOFILE: libc::rlim_t = 1_048_576;
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return;
        }
        if lim.rlim_cur >= TARGET_NOFILE {
            return;
        }
        let max_target = if lim.rlim_max == libc::RLIM_INFINITY {
            TARGET_NOFILE
        } else {
            lim.rlim_max.max(TARGET_NOFILE)
        };
        let raised = libc::rlimit {
            rlim_cur: TARGET_NOFILE,
            rlim_max: max_target,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
            let fallback_cur = if lim.rlim_max == libc::RLIM_INFINITY {
                65_536
            } else {
                lim.rlim_max.min(TARGET_NOFILE)
            };
            if lim.rlim_cur < fallback_cur {
                let fallback = libc::rlimit {
                    rlim_cur: fallback_cur,
                    rlim_max: lim.rlim_max,
                };
                unsafe {
                    libc::setrlimit(libc::RLIMIT_NOFILE, &fallback);
                }
            }
        }
    }

    pub fn run() -> ! {
        ensure_stdio();
        raise_nofile_limit();
        stage("starting as PID 1");

        // Set PATH early so all child processes inherit it
        std::env::set_var(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );

        setup_tmpfs_root_overlay();
        mount_filesystems();
        ensure_stdio();
        stage("filesystems mounted");

        // Before anything runs that could see time move: the one step onto the
        // host's clock. The boot RTC is only good to a second.
        vm_guest::clock::set_at_boot();

        let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        match auth::from_cmdline(&cmdline) {
            Some(token) => {
                set_token(token);
                stage(auth::GUEST_AUTH);
            }
            None => stage("no run token on the kernel command line: refusing every connection"),
        }

        // Fill /dev/vda if the host asked for a bigger disk than the image.
        // Skip for immutable/overlay rootfs (SquashFS/EROFS or hanzo.overlay=tmpfs).
        // Runs off the critical path so the vsock listener opens sooner.
        if !wants_tmpfs_overlay(&cmdline) {
            std::thread::spawn(grow_rootfs);
        }

        // Keep the clock on the host's for as long as the guest runs.
        std::thread::spawn(|| vm_guest::clock::keep(&std::sync::atomic::AtomicBool::new(false)));

        // Set hostname and make localhost + hostname resolvable
        let hostname = b"hanzo-vm\0";
        unsafe {
            libc::sethostname(hostname.as_ptr() as *const libc::c_char, hostname.len() - 1);
        }
        if !std::path::Path::new("/etc/hosts").exists() {
            std::fs::write(
                "/etc/hosts",
                "127.0.0.1\tlocalhost\n127.0.1.1\thanzo-vm\n::1\tlocalhost ip6-localhost ip6-loopback\n",
            )
            .ok();
        }

        ensure_machine_id();

        setup_networking();
        stage("networking ready");

        // Register signal handlers (PID 1 has no default signal dispositions)
        unsafe {
            libc::signal(
                libc::SIGCHLD,
                sigchld_handler as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGTERM,
                sigterm_handler as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGINT,
                sigterm_handler as *const () as libc::sighandler_t,
            );
        }

        let listener_fd = create_vsock_listener(VSOCK_PORT);
        stage(&format!("vsock listening on port {}", VSOCK_PORT));

        let fwd_listener_fd = create_vsock_listener(VSOCK_PORT_FORWARD);
        stage(&format!(
            "port forward listener on port {}",
            VSOCK_PORT_FORWARD
        ));
        std::thread::spawn(move || {
            forward_accept_loop(fwd_listener_fd);
        });

        loop {
            if let Some(stream) = accept_host(listener_fd) {
                dispatch(stream, &PENDING_CONTROL, handle_connection);
            }
            reap_zombies();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const FULL: libc::socklen_t = std::mem::size_of::<SockaddrVm>() as libc::socklen_t;

        #[test]
        fn a_new_token_replaces_the_old_for_every_later_connection() {
            set_token([1; auth::TOKEN_LEN]);
            assert_eq!(token(), Some([1; auth::TOKEN_LEN]));
            set_token([2; auth::TOKEN_LEN]);
            assert_eq!(token(), Some([2; auth::TOKEN_LEN]));
        }

        #[test]
        fn the_host_is_served() {
            assert!(SockaddrVm::new(5000, auth::HOST_CID).is_host(FULL));
        }

        #[test]
        fn a_peer_inside_the_guest_is_not() {
            for cid in [0, 1, 3, 4, u32::MAX] {
                assert!(!SockaddrVm::new(5000, cid).is_host(FULL), "cid {cid}");
            }
        }

        #[test]
        fn wants_tmpfs_overlay_matches_exact_token() {
            assert!(wants_tmpfs_overlay(
                "root=/dev/vda ro rootfstype=squashfs hanzo.overlay=tmpfs quiet"
            ));
            assert!(wants_tmpfs_overlay("hanzo.overlay=tmpfs"));
            assert!(!wants_tmpfs_overlay(
                "root=/dev/vda rw rootfstype=ext4 quiet"
            ));
            assert!(!wants_tmpfs_overlay("hanzo.overlay=tmpfs2"));
            assert!(!wants_tmpfs_overlay("foo=hanzo.overlay=tmpfs"));
            assert!(!wants_tmpfs_overlay("hanzo.overlay=other"));
        }

        #[test]
        fn guest_net_cmdline_defaults_to_rfc6598_and_parses_custom_and_tap() {
            assert_eq!(
                parse_guest_net_cmdline("root=/dev/vda rw quiet"),
                GuestNetMode::Proxy {
                    guest_cidr: "100.64.250.2/24".into(),
                    gateway: "100.64.250.1".into(),
                }
            );
            assert_eq!(
                parse_guest_net_cmdline("root=/dev/vda hanzo.guest_cidr=172.28.40.0/24 quiet"),
                GuestNetMode::Proxy {
                    guest_cidr: "172.28.40.2/24".into(),
                    gateway: "172.28.40.1".into(),
                }
            );
            assert_eq!(
                parse_guest_net_cmdline("root=/dev/vda hanzo.net=tap quiet"),
                GuestNetMode::Tap
            );
        }

        #[test]
        fn machine_id_initializes_missing_or_empty_and_preserves_valid() {
            let path =
                std::env::temp_dir().join(format!("vm-guest-machine-id-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);

            assert!(ensure_machine_id_at(&path).unwrap());
            let first = std::fs::read_to_string(&path).unwrap();
            assert!(is_valid_machine_id(&first));
            assert_eq!(first.len(), 33);
            assert!(first.ends_with('\n'));

            assert!(!ensure_machine_id_at(&path).unwrap());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), first);

            std::fs::write(&path, "").unwrap();
            assert!(ensure_machine_id_at(&path).unwrap());
            assert!(is_valid_machine_id(
                &std::fs::read_to_string(&path).unwrap()
            ));

            std::fs::write(&path, "00000000000000000000000000000000\n").unwrap();
            assert!(ensure_machine_id_at(&path).unwrap());
            assert!(is_valid_machine_id(
                &std::fs::read_to_string(&path).unwrap()
            ));

            let _ = std::fs::remove_file(&path);
        }

        #[test]
        fn an_address_the_kernel_did_not_fill_in_is_not() {
            assert!(!SockaddrVm::new(5000, auth::HOST_CID).is_host(0));
            assert!(!SockaddrVm::new(5000, auth::HOST_CID).is_host(FULL - 1));
            let mut other = SockaddrVm::new(5000, auth::HOST_CID);
            other.svm_family = libc::AF_INET as libc::sa_family_t;
            assert!(!other.is_host(FULL));
        }

        #[test]
        fn signals_target_only_the_unreaped_child() {
            assert!(child_handle(0).is_err());
            assert!(child_handle(1).is_err());
            assert!(child_handle(std::process::id() as i32).is_err());
            let mut child = Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let input = child.stdin.take().unwrap();
            let target = child_handle(child.id() as i32).unwrap();
            for payload in [&[9][..], &[0; 4], &[0xff; 4], &[0; 5]] {
                assert_eq!(
                    signal_child(&target, payload).unwrap_err().kind(),
                    std::io::ErrorKind::InvalidInput
                );
            }
            assert!(child.try_wait().unwrap().is_none());
            signal_child(&target, &9u32.to_be_bytes()).unwrap();
            assert_eq!(exit_code(child.wait()), 137);
            // A detached reader still holding this fd cannot signal a new PID.
            assert_eq!(
                signal_child(&target, &[]).unwrap_err().raw_os_error(),
                Some(libc::ESRCH)
            );
            drop(input);
        }

        #[test]
        fn orphan_reaper_leaves_other_threads_exit_status_intact() {
            let mut child = Command::new("/bin/sh")
                .args(["-c", "exit 23"])
                .spawn()
                .unwrap();
            // Block until the child is waitable, leaving the status unconsumed.
            let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::uninit();
            assert_eq!(
                unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child.id(),
                        info.as_mut_ptr(),
                        libc::WEXITED | libc::WNOWAIT,
                    )
                },
                0
            );
            std::thread::spawn(reap_zombies).join().unwrap();
            assert_eq!(exit_code(child.wait()), 23);
            assert_eq!(
                exit_code(Err(std::io::Error::from_raw_os_error(libc::ECHILD))),
                -1
            );
        }

        #[test]
        fn keepalive_piped_exec_streams_output_and_keeps_connection_open() {
            let mut fds = [0i32; 2];
            assert_eq!(
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
                0
            );
            let guest_fd = fds[0];
            let host_fd = fds[1];

            let handle = std::thread::spawn(move || {
                let mut frame_buf = Vec::new();
                let empty_env = std::collections::HashMap::new();
                for word in ["first", "second"] {
                    let script = format!("printf 'out-{word}'; printf 'err-{word}' >&2");
                    let argv = ["/bin/sh", "-c", script.as_str()];
                    vm_proto::zap::encode_vsock_exec_frame_into(
                        frame::EXEC_FLAG_NO_STDIN,
                        1,
                        argv.iter().copied(),
                        &empty_env,
                        &empty_env,
                        None,
                        &mut frame_buf,
                    )
                    .unwrap();
                    let view =
                        vm_proto::zap::ExecReqView::parse(&frame_buf[frame::ZAP_HEADER_SIZE..])
                            .unwrap();
                    assert!(handle_piped_exec_keepalive_view(&view, guest_fd));
                }
                unsafe { libc::close(guest_fd) };
            });

            let mut host_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(host_fd) };
            let mut payload = Vec::new();
            for word in ["first", "second"] {
                let mut got_out = Vec::new();
                let mut got_err = Vec::new();
                let keepalive_exit;
                loop {
                    let (mt, fl, _) = frame::read_zap_frame_into(
                        &mut host_stream,
                        frame::MAX_FRAME,
                        &mut payload,
                    )
                    .unwrap()
                    .unwrap();
                    match mt {
                        frame::STDOUT => got_out.extend_from_slice(&payload),
                        frame::STDERR => got_err.extend_from_slice(&payload),
                        frame::EXIT => {
                            assert_eq!(frame::parse_exit_code(&payload), Some(0));
                            keepalive_exit = (fl & frame::EXIT_FLAG_KEEPALIVE) != 0;
                            break;
                        }
                        other => panic!("unexpected frame 0x{other:02x}"),
                    }
                }
                assert!(keepalive_exit);
                assert_eq!(got_out, format!("out-{word}").as_bytes());
                assert_eq!(got_err, format!("err-{word}").as_bytes());
            }
            handle.join().unwrap();
        }

        #[test]
        fn exec_isolation_enforces_no_new_privileges_and_rlimits_and_rejects_bad_rlimit() {
            // Invalid rlimit name and soft > hard must fail closed before fork.
            assert!(PreparedExecIsolation::prepare(
                None,
                None,
                [],
                false,
                [("RLIMIT_DOES_NOT_EXIST", 1, 1)],
            )
            .is_err());
            assert!(PreparedExecIsolation::prepare(
                None,
                None,
                [],
                false,
                [("RLIMIT_NOFILE", 512, 256)],
            )
            .is_err());

            // End-to-end piped exec enforces PR_SET_NO_NEW_PRIVS=1 and RLIMIT_NOFILE=128 in child.
            let mut fds = [0i32; 2];
            assert_eq!(
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
                0
            );
            let guest_fd = fds[0];
            let host_fd = fds[1];

            let handle = std::thread::spawn(move || {
                let req = ExecRequest {
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "grep '^NoNewPrivs:' /proc/self/status; ulimit -n".into(),
                    ],
                    env: std::collections::HashMap::new(),
                    tty: None,
                    rows: None,
                    cols: None,
                    cwd: None,
                    uid: None,
                    gid: None,
                    additional_gids: Vec::new(),
                    no_new_privileges: true,
                    rlimits: vec![vm_proto::ExecRlimit {
                        resource: "RLIMIT_NOFILE".into(),
                        soft: 128,
                        hard: 128,
                    }],
                };
                let bytes = req.to_bin_bytes();
                let view = vm_proto::zap::ExecReqView::parse(&bytes).unwrap();
                assert!(view.no_new_privileges());
                assert_eq!(
                    view.rlimits().collect::<Vec<_>>(),
                    vec![("RLIMIT_NOFILE", 128, 128)]
                );
                assert!(handle_piped_exec_keepalive_view(&view, guest_fd));
                unsafe { libc::close(guest_fd) };
            });

            let mut host_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(host_fd) };
            let mut payload = Vec::new();
            let mut out = Vec::new();
            loop {
                let (mt, _, _) =
                    frame::read_zap_frame_into(&mut host_stream, frame::MAX_FRAME, &mut payload)
                        .unwrap()
                        .unwrap();
                match mt {
                    frame::STDOUT => out.extend_from_slice(&payload),
                    frame::EXIT => {
                        assert_eq!(frame::parse_exit_code(&payload), Some(0));
                        break;
                    }
                    frame::STDERR => {}
                    other => panic!("unexpected frame 0x{other:02x}"),
                }
            }
            handle.join().unwrap();

            let text = String::from_utf8(out).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2, "unexpected output: {text:?}");
            assert_eq!(lines[0].trim(), "NoNewPrivs:\t1");
            assert_eq!(lines[1].trim(), "128");
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    guest::run();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("vm-guest is a Linux-only binary meant to run inside a VM");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod order {
    /// The boot step is in `run` once, ahead of everything that starts a
    /// thread or a process or listens.
    #[test]
    fn the_clock_is_set_before_anything_starts() {
        let source = include_str!("main.rs");
        let run = &source[source.find("pub fn run() -> ! {").unwrap()..];
        let run = &run[..run.find("\n    }\n").unwrap()];
        let call = concat!("clock::", "set_at_boot()");
        assert_eq!(source.matches(call).count(), 1);
        let set = run.find(call).unwrap();
        for starts in [
            "thread::spawn",
            "Command::",
            "ensure_machine_id()",
            "setup_networking()",
            "create_vsock_listener(",
        ] {
            assert!(run.find(starts).is_none_or(|at| set < at), "{starts}");
        }
    }
}
