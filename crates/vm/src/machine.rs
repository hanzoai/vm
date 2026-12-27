//! Thin dispatch over the host hypervisor backend.
//!
//! Normal Linux runs (arm64 and x86_64) use native KVM (`vm-linux`). On x86_64
//! Linux only, `vm-ch` (Cloud Hypervisor) is retained for `from_snapshot` and
//! explicit `live_snapshot(true)` runs until native snapshot/restore lands.

use std::net::TcpStream;
use std::path::Path;

use anyhow::{anyhow, bail, Result};
use crossbeam_channel::Receiver;

use crate::backend::{self, VirtualMachine, VmState};

pub(crate) enum MachineVsockListener {
    Native(backend::VsockListener),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    Ch(vm_ch::VsockListener),
}

impl MachineVsockListener {
    pub(crate) fn incoming(&self) -> &Receiver<TcpStream> {
        match self {
            Self::Native(l) => l.incoming(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch(l) => l.incoming(),
        }
    }
}

pub(crate) enum Machine {
    Native(VirtualMachine),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    Ch {
        vm: vm_ch::VirtualMachine,
        state_rx: Receiver<VmState>,
    },
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn map_ch_state(state: vm_ch::VmState) -> VmState {
    match state {
        vm_ch::VmState::Stopped => VmState::Stopped,
        vm_ch::VmState::Running => VmState::Running,
        vm_ch::VmState::Paused => VmState::Paused,
        vm_ch::VmState::Error => VmState::Error,
        vm_ch::VmState::Unknown => VmState::Unknown,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn bridge_ch_states(src: Receiver<vm_ch::VmState>) -> Receiver<VmState> {
    let (tx, rx) = crossbeam_channel::bounded(8);
    let _ = std::thread::Builder::new()
        .name("hanzo-vm-ch-state".into())
        .spawn(move || {
            while let Ok(st) = src.recv() {
                if tx.send(map_ch_state(st)).is_err() {
                    break;
                }
            }
        });
    rx
}

impl Machine {
    pub(crate) fn from_native(vm: VirtualMachine) -> Self {
        Self::Native(vm)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn from_ch(vm: vm_ch::VirtualMachine) -> Self {
        let state_rx = bridge_ch_states(vm.state_channel());
        Self::Ch { vm, state_rx }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(crate) fn from_snapshot(dir: &Path) -> Result<Self> {
        let vm = vm_ch::VirtualMachine::from_snapshot(dir)
            .map_err(|e| anyhow!("Failed to restore snapshot: {}", e))?;
        Ok(Self::from_ch(vm))
    }

    pub(crate) fn start(&self) -> Result<()> {
        match self {
            Self::Native(vm) => vm.start().map_err(|e| anyhow!("Failed to start VM: {}", e)),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm.start().map_err(|e| anyhow!("Failed to start VM: {}", e)),
        }
    }

    pub(crate) fn stop(&self) -> Result<()> {
        match self {
            Self::Native(vm) => vm.stop().map_err(|e| anyhow!("Failed to stop VM: {}", e)),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm.stop().map_err(|e| anyhow!("Failed to stop VM: {}", e)),
        }
    }

    pub(crate) fn pause(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        match self {
            Self::Native(vm) => vm.pause().map_err(|e| anyhow!("Failed to pause VM: {}", e)),
            #[cfg(target_arch = "x86_64")]
            Self::Ch { vm, .. } => vm.pause().map_err(|e| anyhow!("Failed to pause VM: {}", e)),
        }
        #[cfg(not(target_os = "linux"))]
        bail!("pause is not implemented on this backend")
    }

    pub(crate) fn resume(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        match self {
            Self::Native(vm) => vm
                .resume()
                .map_err(|e| anyhow!("Failed to resume VM: {}", e)),
            #[cfg(target_arch = "x86_64")]
            Self::Ch { vm, .. } => vm
                .resume()
                .map_err(|e| anyhow!("Failed to resume VM: {}", e)),
        }
        #[cfg(not(target_os = "linux"))]
        bail!("resume is not implemented on this backend")
    }

    pub(crate) fn can_pause(&self) -> bool {
        match self {
            Self::Native(vm) => vm.can_pause(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm.can_pause(),
        }
    }

    pub(crate) fn can_resume(&self) -> bool {
        match self {
            Self::Native(vm) => vm.can_resume(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm.can_resume(),
        }
    }

    pub(crate) fn state(&self) -> VmState {
        match self {
            Self::Native(vm) => vm.state(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => map_ch_state(vm.state()),
        }
    }

    pub(crate) fn state_channel(&self) -> Receiver<VmState> {
        match self {
            Self::Native(vm) => vm.state_channel(),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { state_rx, .. } => state_rx.clone(),
        }
    }

    pub(crate) fn guest_cid(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        match self {
            Self::Native(vm) => vm.guest_cid(),
            #[cfg(target_arch = "x86_64")]
            Self::Ch { vm, .. } => vm.guest_cid(),
        }
        #[cfg(not(target_os = "linux"))]
        None
    }

    pub(crate) fn connect_to_vsock_port(&self, port: u32) -> Result<TcpStream> {
        match self {
            Self::Native(vm) => vm
                .connect_to_vsock_port(port)
                .map_err(|e| anyhow!("{}", e)),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm
                .connect_to_vsock_port(port)
                .map_err(|e| anyhow!("{}", e)),
        }
    }

    pub(crate) fn listen_on_vsock_port(&self, port: u32) -> Result<MachineVsockListener> {
        match self {
            Self::Native(vm) => vm
                .listen_on_vsock_port(port)
                .map(MachineVsockListener::Native)
                .map_err(|e| anyhow!("{}", e)),
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            Self::Ch { vm, .. } => vm
                .listen_on_vsock_port(port)
                .map(MachineVsockListener::Ch)
                .map_err(|e| anyhow!("{}", e)),
        }
    }

    pub(crate) fn snapshot(&self, dir: &Path) -> Result<()> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        match self {
            Self::Ch { vm, .. } => vm
                .snapshot(dir)
                .map_err(|e| anyhow!("Failed to snapshot VM: {}", e)),
            Self::Native(_) => bail!(
                "live memory snapshot requires --live-snapshot (or VmConfigBuilder::live_snapshot(true)) on x86_64 Linux"
            ),
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = dir;
            bail!("live memory snapshot is currently supported on linux x86_64 (use checkpoint for disk snapshots)")
        }
    }
}
