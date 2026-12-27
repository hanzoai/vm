//! Legacy x86 I/O port devices: 16550A/8250 COM1 serial console and
//! ACPI/i8042 shutdown/reset ports.

use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kvm_ioctls::VmFd;
use serde::{Deserialize, Serialize};

use super::acpi;
use crate::kvm::devices::MmioDevice;

pub const COM1: u64 = 0x3f8;
pub const COM1_IRQ: u32 = 4;
pub const I8042_COMMAND: u64 = 0x64;
const I8042_RESET: u8 = 0xfe;

const LCR_DLAB: u8 = 0x80;
const MCR_LOOP: u8 = 0x10;
const IER_RX: u8 = 0x01;
const IER_THRE: u8 = 0x02;
const LSR_DR: u8 = 0x01;
const LSR_THRE: u8 = 0x20;
const LSR_TEMT: u8 = 0x40;
const MSR_DEFAULT: u8 = 0xb0; // DCD | DSR | CTS

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UartSnapshot {
    pub dll: u8,
    pub dlm: u8,
    pub ier: u8,
    pub fcr: u8,
    pub lcr: u8,
    pub mcr: u8,
    pub scr: u8,
    pub thr_empty_irq: bool,
}

/// Minimal 16550A UART for COM1 (`ttyS0`).
pub struct Uart {
    write_fd: Option<RawFd>,
    read_fd: Option<RawFd>,
    vm_fd: Arc<VmFd>,
    dll: u8,
    dlm: u8,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    thr_empty_irq: bool,
    rx_buf: VecDeque<u8>,
}

impl Uart {
    pub fn new(write_fd: Option<RawFd>, read_fd: Option<RawFd>, vm_fd: Arc<VmFd>) -> Self {
        Uart {
            write_fd,
            read_fd,
            vm_fd,
            dll: 0x0c, // 9600 baud default
            dlm: 0,
            ier: 0,
            fcr: 0,
            lcr: 0x03, // 8N1
            mcr: 0,
            scr: 0,
            thr_empty_irq: false,
            rx_buf: VecDeque::new(),
        }
    }

    pub fn snapshot_state(&self) -> UartSnapshot {
        UartSnapshot {
            dll: self.dll,
            dlm: self.dlm,
            ier: self.ier,
            fcr: self.fcr,
            lcr: self.lcr,
            mcr: self.mcr,
            scr: self.scr,
            thr_empty_irq: self.thr_empty_irq,
        }
    }

    pub fn restore_state(&mut self, s: &UartSnapshot) {
        self.dll = s.dll;
        self.dlm = s.dlm;
        self.ier = s.ier;
        self.fcr = s.fcr;
        self.lcr = s.lcr;
        self.mcr = s.mcr;
        self.scr = s.scr;
        self.thr_empty_irq = s.thr_empty_irq;
    }

    fn pulse_irq(&self) {
        let _ = self.vm_fd.set_irq_line(COM1_IRQ, true);
        let _ = self.vm_fd.set_irq_line(COM1_IRQ, false);
    }

    fn poll_rx(&mut self) {
        let Some(fd) = self.read_fd else { return };
        if self.rx_buf.len() >= 64 {
            return;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut buf = [0u8; 32];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                self.rx_buf.extend(&buf[..n as usize]);
            }
        }
    }

    fn read_byte(&mut self, offset: u64) -> u8 {
        match offset {
            0 => {
                if self.lcr & LCR_DLAB != 0 {
                    self.dll
                } else {
                    self.poll_rx();
                    self.rx_buf.pop_front().unwrap_or(0)
                }
            }
            1 => {
                if self.lcr & LCR_DLAB != 0 {
                    self.dlm
                } else {
                    self.ier
                }
            }
            2 => {
                let fifo = if self.fcr & 1 != 0 { 0xc0 } else { 0x00 };
                self.poll_rx();
                if !self.rx_buf.is_empty() && (self.ier & IER_RX != 0) {
                    fifo | 0x04
                } else if self.thr_empty_irq && (self.ier & IER_THRE != 0) {
                    self.thr_empty_irq = false;
                    fifo | 0x02
                } else {
                    fifo | 0x01
                }
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => {
                self.poll_rx();
                let mut lsr = LSR_THRE | LSR_TEMT;
                if !self.rx_buf.is_empty() {
                    lsr |= LSR_DR;
                }
                lsr
            }
            6 => {
                if self.mcr & MCR_LOOP != 0 {
                    // Loopback maps MCR[3:0] -> MSR[7:4] per 16550A spec.
                    let mut msr = 0u8;
                    if self.mcr & 0x01 != 0 {
                        msr |= 0x20; // DTR -> DSR
                    }
                    if self.mcr & 0x02 != 0 {
                        msr |= 0x10; // RTS -> CTS
                    }
                    if self.mcr & 0x04 != 0 {
                        msr |= 0x40; // OUT1 -> RI
                    }
                    if self.mcr & 0x08 != 0 {
                        msr |= 0x80; // OUT2 -> DCD
                    }
                    msr
                } else {
                    MSR_DEFAULT
                }
            }
            7 => self.scr,
            _ => 0xff,
        }
    }

    fn write_byte(&mut self, offset: u64, val: u8) {
        match offset {
            0 => {
                if self.lcr & LCR_DLAB != 0 {
                    self.dll = val;
                } else if self.mcr & MCR_LOOP != 0 {
                    self.rx_buf.push_back(val);
                    if self.ier & IER_RX != 0 {
                        self.pulse_irq();
                    }
                } else {
                    if let Some(fd) = self.write_fd {
                        unsafe {
                            libc::write(fd, &val as *const u8 as *const libc::c_void, 1);
                        }
                    }
                    self.thr_empty_irq = true;
                    if self.ier & IER_THRE != 0 {
                        self.pulse_irq();
                    }
                }
            }
            1 => {
                if self.lcr & LCR_DLAB != 0 {
                    self.dlm = val;
                } else {
                    let prev_thre = self.ier & IER_THRE != 0;
                    self.ier = val & 0x0f;
                    if !prev_thre && (self.ier & IER_THRE != 0) {
                        self.thr_empty_irq = true;
                        self.pulse_irq();
                    }
                }
            }
            2 => {
                self.fcr = val;
                if val & 0x02 != 0 {
                    self.rx_buf.clear();
                }
            }
            3 => self.lcr = val,
            4 => self.mcr = val,
            7 => self.scr = val,
            _ => {}
        }
    }
}

impl MmioDevice for Arc<Mutex<Uart>> {
    fn read(&self, offset: u64, data: &mut [u8]) {
        if let Some(slot) = data.first_mut() {
            *slot = self.lock().unwrap().read_byte(offset);
        }
    }

    fn write(&self, offset: u64, data: &[u8]) {
        if let Some(&val) = data.first() {
            self.lock().unwrap().write_byte(offset, val);
        }
    }
}

/// ACPI PM/reset ports (`PM_BASE..PM_BASE+PM_LEN`) and the legacy i8042 reset
/// port (`0x64`). Writing a shutdown or reset command stops the vCPU run loop.
pub struct PowerPorts {
    running: Arc<AtomicBool>,
}

impl PowerPorts {
    pub fn new(running: Arc<AtomicBool>) -> Self {
        PowerPorts { running }
    }
}

impl MmioDevice for PowerPorts {
    fn read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn write(&self, offset: u64, data: &[u8]) {
        let stop = match offset {
            0 => data.first() == Some(&I8042_RESET),
            acpi::PM1A_CNT_OFFSET => {
                let mut bytes = [0u8; 2];
                let len = data.len().min(2);
                bytes[..len].copy_from_slice(&data[..len]);
                u16::from_le_bytes(bytes) & acpi::PM1_SLP_EN != 0
            }
            acpi::RESET_OFFSET => data.first() == Some(&acpi::RESET_VALUE),
            _ => false,
        };
        if stop {
            self.running.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_ports_stop_only_on_shutdown_or_reset() {
        let running = Arc::new(AtomicBool::new(true));
        let ports = PowerPorts::new(running.clone());

        // Random probe bytes on i8042 or PM1a_CNT must not stop the VM.
        ports.write(0, &[0xaa]);
        ports.write(acpi::PM1A_CNT_OFFSET, &0x0001u16.to_le_bytes());
        assert!(running.load(Ordering::Acquire));

        // ACPI S5 sleep (SLP_EN | SLP_TYP=5) stops it.
        ports.write(
            acpi::PM1A_CNT_OFFSET,
            &(acpi::PM1_SLP_EN | (5 << 10)).to_le_bytes(),
        );
        assert!(!running.load(Ordering::Acquire));

        // ACPI reset stops it.
        running.store(true, Ordering::Release);
        ports.write(acpi::RESET_OFFSET, &[acpi::RESET_VALUE]);
        assert!(!running.load(Ordering::Acquire));

        // i8042 reset stops it.
        running.store(true, Ordering::Release);
        ports.write(0, &[I8042_RESET]);
        assert!(!running.load(Ordering::Acquire));
    }
}
