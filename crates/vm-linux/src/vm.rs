use std::net::TcpStream;
use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crossbeam_channel::{bounded, Receiver, Sender};

use crate::configuration::VirtualMachineConfiguration;
use crate::error::{Result, VzError};
use crate::kvm::{self, layout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    Stopped = 0,
    Running = 1,
    Paused = 2,
    Error = 3,
    Unknown = -1,
}

pub struct VirtualMachine {
    vm: Mutex<Result<kvm::KvmVm>>,
    state_tx: Sender<VmState>,
    state_rx: Receiver<VmState>,
    running: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
}

impl VirtualMachine {
    /// Clients may require the guest's kernel-registered address before boot.
    pub const EXCLUSIVE_GUEST_CID: bool = true;

    pub fn new(config: &VirtualMachineConfiguration) -> Self {
        let inner = config.inner.borrow();
        let (state_tx, state_rx) = bounded(4);
        let running = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));

        let create_config = kvm::VmCreateConfig {
            cpu_count: inner.cpu_count,
            memory_bytes: inner.memory_size,
            kernel_path: inner.kernel_path.clone(),
            initrd_path: inner.initrd_path.clone(),
            command_line: inner.command_line.clone(),
            serial_write_fd: inner.serial_write_fd,
            serial_read_fd: inner.serial_read_fd,
            disks: inner
                .disks
                .iter()
                .map(|d| kvm::VmDiskConfig {
                    path: d.path.clone(),
                    read_only: d.read_only,
                    ephemeral: d.ephemeral,
                })
                .collect(),
            network_fd: inner.network_fd,
            network_tap: inner.network_tap.clone(),
            network_mac: inner.network_mac,
            has_vsock: inner.has_socket,
            mounts: inner.mounts.clone(),
            nested_virt: inner.nested_virt,
            balloon: inner.balloon.as_ref().map(|b| kvm::balloon::BalloonConfig {
                size_bytes: b.size(),
                deflate_on_oom: b.deflate_on_oom(),
                free_page_reporting: b.free_page_reporting(),
            }),
            pin_cpus: inner.pin_cpus,
            lock_memory: inner.lock_memory,
        };

        VirtualMachine {
            vm: Mutex::new(kvm::KvmVm::create(create_config)),
            state_tx,
            state_rx,
            running,
            paused,
            stop_signal,
        }
    }

    /// Restore a live memory+device snapshot from `dir` and resume execution.
    pub fn from_snapshot(dir: &Path) -> Result<Self> {
        let kvm_vm = kvm::KvmVm::from_snapshot(dir)?;
        let (state_tx, state_rx) = bounded(4);
        let vm = VirtualMachine {
            vm: Mutex::new(Ok(kvm_vm)),
            state_tx,
            state_rx,
            running: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            stop_signal: Arc::new((Mutex::new(false), Condvar::new())),
        };
        vm.start()?;
        Ok(vm)
    }

    /// Snapshot guest RAM, vCPU registers, interrupt controller, and virtio
    /// devices into `dir`. Pauses the VM if running and leaves it paused.
    pub fn snapshot(&self, dir: &Path) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let kvm_vm = vm.as_mut().map_err(|e| e.clone())?;
        kvm_vm.snapshot(dir)?;
        if !self.paused.swap(true, Ordering::AcqRel) {
            let _ = self.state_tx.try_send(VmState::Paused);
        }
        Ok(())
    }

    pub fn supported() -> bool {
        // Check if /dev/kvm is accessible
        std::path::Path::new("/dev/kvm").exists()
    }

    pub fn start(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let kvm_vm = vm.as_mut().map_err(|e| e.clone())?;

        kvm_vm
            .start()
            .map_err(|e| VzError::new(format!("failed to start VM: {}", e)))?;

        self.running.store(true, Ordering::Release);

        // Notify state change
        let _ = self.state_tx.try_send(VmState::Running);

        // Spawn a monitor thread woken immediately via Condvar on stop(),
        // with a lightweight fallback wait for guest-initiated poweroff.
        let running = kvm_vm.running.clone();
        let state_tx = self.state_tx.clone();
        let vm_running = self.running.clone();
        let stop_signal = self.stop_signal.clone();
        *stop_signal.0.lock().unwrap() = false;
        std::thread::Builder::new()
            .name("hanzo-vm-monitor".into())
            .spawn(move || {
                let (lock, cvar) = &*stop_signal;
                let mut stopped = lock.lock().unwrap();
                while running.load(Ordering::Acquire) && !*stopped {
                    let (next, _) = cvar
                        .wait_timeout(stopped, std::time::Duration::from_millis(10))
                        .unwrap();
                    stopped = next;
                }
                vm_running.store(false, Ordering::Release);
                let _ = state_tx.try_send(VmState::Stopped);
            })
            .ok();

        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        if let Ok(kvm_vm) = vm.as_mut() {
            kvm_vm.stop();
        }
        self.running.store(false, Ordering::Release);
        self.paused.store(false, Ordering::Release);
        {
            let (lock, cvar) = &*self.stop_signal;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        let _ = self.state_tx.try_send(VmState::Stopped);
        Ok(())
    }

    pub fn pause(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let kvm_vm = vm.as_mut().map_err(|e| e.clone())?;
        kvm_vm.pause()?;
        self.paused.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Paused);
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let kvm_vm = vm.as_mut().map_err(|e| e.clone())?;
        kvm_vm.resume()?;
        self.paused.store(false, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Running);
        Ok(())
    }

    pub fn state_channel(&self) -> Receiver<VmState> {
        self.state_rx.clone()
    }

    pub fn can_start(&self) -> bool {
        self.vm.lock().unwrap().is_ok()
    }

    pub fn can_stop(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn can_pause(&self) -> bool {
        self.running.load(Ordering::Acquire) && !self.paused.load(Ordering::Acquire)
    }
    pub fn can_resume(&self) -> bool {
        self.running.load(Ordering::Acquire) && self.paused.load(Ordering::Acquire)
    }

    pub fn can_request_stop(&self) -> bool {
        self.can_stop()
    }

    /// Return the kernel-claimed exclusive guest vsock CID while active.
    pub fn guest_cid(&self) -> Option<u32> {
        let vm = self.vm.lock().ok()?;
        let vm = vm.as_ref().ok()?;
        vm.vsock.as_ref().and_then(|v| v.active_cid())
    }

    /// The guest's registered vsock address, only while its device is active.
    /// A VM that failed to claim an address, never activated its device, or
    /// reset it yields an error here, so nothing is ever dialed.
    fn dial_target(&self) -> Result<u32> {
        let vm = self.vm.lock().unwrap();
        let vm = vm.as_ref().map_err(Clone::clone)?;
        if !vm.running.load(Ordering::Acquire) {
            return Err(VzError::new("VM is not running"));
        }
        vm.vsock
            .as_ref()
            .and_then(|v| v.active_cid())
            .ok_or_else(|| VzError::new("guest vsock is not ready"))
    }

    /// Connect to a vsock port on the guest via AF_VSOCK.
    pub fn connect_to_vsock_port(&self, port: u32) -> Result<TcpStream> {
        self.connect_to_vsock_port_timeout(port, 100)
    }

    /// Connect to a vsock port on the guest via AF_VSOCK with an explicit
    /// `poll(2)` timeout in milliseconds.
    pub fn connect_to_vsock_port_timeout(&self, port: u32, timeout_ms: i32) -> Result<TcpStream> {
        // The claim outlives this call, so the address stays ours while dialing
        // without holding the VM lock across the connect timeout.
        Self::dial_timeout(self.dial_target()?, port, timeout_ms)
    }

    fn dial_timeout(cid: u32, port: u32, timeout_ms: i32) -> Result<TcpStream> {
        let sock = unsafe { libc::socket(layout::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if sock < 0 {
            return Err(VzError::new(format!(
                "failed to create vsock socket: {}",
                std::io::Error::last_os_error()
            )));
        }
        Self::tune_vsock_buffers(sock);

        // Use non-blocking connect + poll to implement the timeout.
        // SO_SNDTIMEO doesn't work for AF_VSOCK on some kernels.
        unsafe {
            let flags = libc::fcntl(sock, libc::F_GETFL);
            libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let addr = libc::sockaddr_vm {
            svm_family: layout::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0u8; 4],
        };

        let ret = unsafe {
            libc::connect(
                sock,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };

        if ret < 0 {
            let errno = std::io::Error::last_os_error();
            if errno.raw_os_error() != Some(libc::EINPROGRESS) {
                unsafe { libc::close(sock) };
                return Err(VzError::new(format!("vsock connect failed: {}", errno)));
            }

            let mut pfd = libc::pollfd {
                fd: sock,
                events: libc::POLLOUT,
                revents: 0,
            };
            let poll_ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if poll_ret <= 0 {
                unsafe { libc::close(sock) };
                return Err(VzError::new("vsock connect timed out"));
            }

            // Check if connect succeeded
            let mut err: libc::c_int = 0;
            let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            unsafe {
                libc::getsockopt(
                    sock,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut err as *mut _ as *mut libc::c_void,
                    &mut len,
                );
            }
            if err != 0 {
                unsafe { libc::close(sock) };
                return Err(VzError::new(format!(
                    "vsock connect failed: {}",
                    std::io::Error::from_raw_os_error(err)
                )));
            }
        }

        // Restore blocking mode for normal I/O
        unsafe {
            let flags = libc::fcntl(sock, libc::F_GETFL);
            libc::fcntl(sock, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }

        Ok(unsafe { TcpStream::from_raw_fd(sock) })
    }

    /// Register a host-side AF_VSOCK listener for guest→host connections on `port`.
    /// Only connections originating from this VM's exclusive `guest_cid` are accepted.
    pub fn listen_on_vsock_port(&self, port: u32) -> Result<VsockListener> {
        const VMADDR_CID_HOST: u32 = 2;
        let expected_cid = {
            let vm = self.vm.lock().unwrap();
            let vm = vm.as_ref().map_err(Clone::clone)?;
            vm.vsock
                .as_ref()
                .map(|v| v.cid())
                .ok_or_else(|| VzError::new("guest vsock device is not configured"))?
        };

        let sock = unsafe { libc::socket(layout::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if sock < 0 {
            return Err(VzError::new(format!(
                "failed to create AF_VSOCK listener socket: {}",
                std::io::Error::last_os_error()
            )));
        }
        Self::tune_vsock_buffers(sock);

        let addr = libc::sockaddr_vm {
            svm_family: layout::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: VMADDR_CID_HOST,
            svm_zero: [0u8; 4],
        };
        if unsafe {
            libc::bind(
                sock,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        } < 0
        {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            return Err(VzError::new(format!(
                "failed to bind AF_VSOCK port {}: {}",
                port, err
            )));
        }

        if unsafe { libc::listen(sock, 64) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            return Err(VzError::new(format!(
                "failed to listen on AF_VSOCK port {}: {}",
                port, err
            )));
        }

        let (tx, rx) = crossbeam_channel::unbounded::<TcpStream>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let thread = std::thread::Builder::new()
            .name(format!("hanzo-vsock-listen-{port}"))
            .spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    let mut pfd = libc::pollfd {
                        fd: sock,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if ready <= 0 {
                        continue;
                    }
                    let mut peer = libc::sockaddr_vm {
                        svm_family: 0,
                        svm_reserved1: 0,
                        svm_port: 0,
                        svm_cid: 0,
                        svm_zero: [0u8; 4],
                    };
                    let mut peer_len = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                    let client_fd = unsafe {
                        libc::accept(
                            sock,
                            &mut peer as *mut libc::sockaddr_vm as *mut libc::sockaddr,
                            &mut peer_len,
                        )
                    };
                    if client_fd < 0 {
                        continue;
                    }
                    if peer.svm_cid != expected_cid {
                        unsafe { libc::close(client_fd) };
                        continue;
                    }
                    Self::tune_vsock_buffers(client_fd);
                    let stream = unsafe { TcpStream::from_raw_fd(client_fd) };
                    if tx.send(stream).is_err() {
                        break;
                    }
                }
                unsafe { libc::close(sock) };
            })
            .map_err(|e| {
                unsafe { libc::close(sock) };
                VzError::new(format!("spawn AF_VSOCK listener thread: {}", e))
            })?;

        Ok(VsockListener {
            rx,
            stop,
            thread: Some(thread),
        })
    }

    /// Raise AF_VSOCK ring buffer window to 2 MiB to eliminate 64–256 KiB
    /// credit-update VM-exit ping-pong on continuous streaming workloads.
    #[inline]
    fn tune_vsock_buffers(sock: libc::c_int) {
        const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
        const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
        let target: u64 = 2 * 1024 * 1024;
        unsafe {
            let _ = libc::setsockopt(
                sock,
                layout::AF_VSOCK,
                SO_VM_SOCKETS_BUFFER_MAX_SIZE,
                (&raw const target).cast(),
                std::mem::size_of::<u64>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                sock,
                layout::AF_VSOCK,
                SO_VM_SOCKETS_BUFFER_SIZE,
                (&raw const target).cast(),
                std::mem::size_of::<u64>() as libc::socklen_t,
            );
        }
    }

    pub fn state(&self) -> VmState {
        if self.vm.lock().unwrap().is_err() {
            return VmState::Error;
        }
        if self.running.load(Ordering::Acquire) {
            if self.paused.load(Ordering::Acquire) {
                VmState::Paused
            } else {
                VmState::Running
            }
        } else {
            VmState::Stopped
        }
    }
}

/// Active host-side AF_VSOCK listener scoped to one guest's CID.
pub struct VsockListener {
    rx: Receiver<TcpStream>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl VsockListener {
    pub fn incoming(&self) -> &Receiver<TcpStream> {
        &self.rx
    }
}

impl Drop for VsockListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_claim_cannot_start_or_dial_on_retry() {
        let (state_tx, state_rx) = bounded(1);
        let vm = VirtualMachine {
            vm: Mutex::new(Err(VzError::new("CID claim failed"))),
            state_tx,
            state_rx,
            running: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            stop_signal: Arc::new((Mutex::new(false), Condvar::new())),
        };
        assert!(!vm.can_start());
        assert_eq!(vm.state(), VmState::Error);
        assert_eq!(vm.start().unwrap_err().to_string(), "CID claim failed");
        for _ in 0..2 {
            assert_eq!(
                vm.connect_to_vsock_port(42).unwrap_err().to_string(),
                "CID claim failed"
            );
        }
    }
}
