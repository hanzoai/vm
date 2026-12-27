use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use crossbeam_channel::{bounded, Receiver, Sender};

use crate::configuration::VirtualMachineConfiguration;
use crate::error::{Result, VzError};
use crate::whpx::vcpu::{WhpxConfig, WhpxDiskConfig, WhpxVm};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    Stopped = 0,
    Running = 1,
    Paused = 2,
    Error = 3,
    Unknown = -1,
}

pub struct VirtualMachine {
    vm: Mutex<Result<WhpxVm>>,
    state_tx: Sender<VmState>,
    state_rx: Receiver<VmState>,
    running: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
}

impl VirtualMachine {
    /// WHPX uses an in-process vsock multiplexer; kernel-level exclusive CIDs
    /// are Linux `vhost-vsock` only.
    pub const EXCLUSIVE_GUEST_CID: bool = false;

    pub fn new(config: &VirtualMachineConfiguration) -> Self {
        let inner = config.inner.borrow();
        let (state_tx, state_rx) = bounded(4);
        let running = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));

        let create_config = WhpxConfig {
            cpu_count: inner.cpu_count,
            memory_bytes: inner.memory_size,
            kernel_path: inner.kernel_path.clone(),
            initrd_path: inner.initrd_path.clone(),
            command_line: inner.command_line.clone(),
            serial_read_fd: inner.serial_read_fd,
            serial_write_fd: inner.serial_write_fd,
            disks: inner
                .disks
                .iter()
                .map(|d| WhpxDiskConfig {
                    path: d.path.clone(),
                    read_only: d.read_only,
                    ephemeral: d.ephemeral,
                })
                .collect(),
            network_fd: inner.network_fd,
            network_tap: inner.network_tap.clone(),
            network_mac: inner.network_mac,
            has_vsock: inner.has_socket,
            has_entropy: inner.has_entropy,
            mounts: inner.mounts.clone(),
            nested_virt: inner.nested_virt,
            pin_cpus: inner.pin_cpus,
        };

        let vm = config
            .validate()
            .and_then(|()| WhpxVm::create(create_config));

        VirtualMachine {
            vm: Mutex::new(vm),
            state_tx,
            state_rx,
            running,
            paused,
            stop_signal,
        }
    }

    pub fn from_snapshot(_dir: &Path) -> Result<Self> {
        Err(VzError::new(
            "live memory snapshot restore is not yet supported on Windows WHPX",
        ))
    }

    pub fn snapshot(&self, _dir: &Path) -> Result<()> {
        Err(VzError::new(
            "live memory snapshot is not yet supported on Windows WHPX",
        ))
    }

    pub fn supported() -> bool {
        WhpxVm::supported()
    }

    pub fn start(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let whpx_vm = vm.as_mut().map_err(|e| e.clone())?;
        whpx_vm.start()?;

        self.running.store(true, Ordering::Release);
        self.paused.store(false, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Running);

        let running = whpx_vm.running_flag();
        let state_tx = self.state_tx.clone();
        let vm_running = self.running.clone();
        let stop_signal = self.stop_signal.clone();
        *stop_signal.0.lock().unwrap() = false;
        std::thread::Builder::new()
            .name("hanzo-whpx-monitor".into())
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
        if let Ok(whpx_vm) = vm.as_mut() {
            whpx_vm.stop();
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
        let whpx_vm = vm.as_mut().map_err(|e| e.clone())?;
        whpx_vm.pause()?;
        self.paused.store(true, Ordering::Release);
        let _ = self.state_tx.try_send(VmState::Paused);
        Ok(())
    }

    pub fn resume(&self) -> Result<()> {
        let mut vm = self.vm.lock().unwrap();
        let whpx_vm = vm.as_mut().map_err(|e| e.clone())?;
        whpx_vm.resume()?;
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

    pub fn guest_cid(&self) -> Option<u32> {
        None
    }

    pub fn connect_to_vsock_port(&self, port: u32) -> Result<TcpStream> {
        self.connect_to_vsock_port_timeout(port, 100)
    }

    pub fn connect_to_vsock_port_timeout(&self, _port: u32, _timeout_ms: i32) -> Result<TcpStream> {
        Err(VzError::new(
            "guest vsock transport is not yet implemented on Windows WHPX",
        ))
    }

    pub fn listen_on_vsock_port(&self, _port: u32) -> Result<VsockListener> {
        Err(VzError::new(
            "guest vsock listener is not yet implemented on Windows WHPX",
        ))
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

/// Host-side vsock listener handle for API parity with `vm-linux` and `vm-darwin`.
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
    use crate::bootloader::LinuxBootLoader;

    #[test]
    fn non_windows_host_reports_whpx_unavailable_cleanly() {
        let bl = LinuxBootLoader::new_with_kernel("vmlinux");
        let cfg = VirtualMachineConfiguration::new(&bl, 1, 64 * 1024 * 1024);
        let vm = VirtualMachine::new(&cfg);

        #[cfg(not(target_os = "windows"))]
        {
            assert!(!VirtualMachine::supported());
            assert!(!vm.can_start());
            assert_eq!(vm.state(), VmState::Error);
            let err = vm.start().unwrap_err().to_string();
            assert!(err.contains("WHPX"));
            assert!(vm.connect_to_vsock_port(1024).is_err());
        }
    }
}
