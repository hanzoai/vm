use std::collections::VecDeque;
use std::os::unix::io::RawFd;

use smoltcp::phy::{self, Checksum, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

const MTU: usize = 1514; // 14-byte Ethernet header + 1500-byte IP payload
const TX_STACK_BUF: usize = 2048;
const MAX_PENDING_FRAMES: usize = 256;

/// smoltcp Device backed by a Unix datagram socketpair fd.
///
/// One end of the socketpair is given to VZFileHandleNetworkDeviceAttachment
/// (the VM side). This Device reads/writes the other end (the host side),
/// giving us raw L2 Ethernet frames from/to the guest.
pub struct VZDevice {
    fd: RawFd,
    wake_fd: Option<RawFd>,
    recv_buf: Vec<u8>,
    /// Frames pre-read by `drain_recv()`, waiting to be consumed by smoltcp.
    pending_rx: VecDeque<Vec<u8>>,
}

impl VZDevice {
    #[cfg(test)]
    pub fn new(fd: RawFd) -> Self {
        Self::with_wake_fd(fd, None)
    }

    pub fn with_wake_fd(fd: RawFd, wake_fd: Option<RawFd>) -> Self {
        VZDevice {
            fd,
            wake_fd,
            recv_buf: vec![0u8; MTU + 64], // slack for oversized frames
            pending_rx: VecDeque::new(),
        }
    }

    /// Non-blocking read of a single frame from the socketpair.
    fn recv_one_frame(&mut self) -> Option<Vec<u8>> {
        let n = unsafe {
            libc::recv(
                self.fd,
                self.recv_buf.as_mut_ptr() as *mut libc::c_void,
                self.recv_buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            return None;
        }
        Some(self.recv_buf[..n as usize].to_vec())
    }

    /// Drain all available frames from the socketpair (non-blocking).
    /// Call this before `Interface::poll()` so we can inspect frames
    /// (e.g. to detect TCP SYN and dynamically add listening sockets).
    /// ICMP frames are silently dropped — the proxy only handles TCP and
    /// DNS (UDP 53). Without this filter, smoltcp auto-replies to ICMP
    /// echo requests for any IP (due to any_ip=true), which leaks a
    /// response channel even though no data actually reaches the internet.
    pub fn drain_recv(&mut self) {
        while self.pending_rx.len() < MAX_PENDING_FRAMES {
            match self.recv_one_frame() {
                Some(frame) if Self::is_icmp(&frame) => continue,
                Some(frame) => self.pending_rx.push_back(frame),
                None => break,
            }
        }
    }

    /// Check if a raw Ethernet frame carries an ICMP packet.
    /// Ethernet header: dst(6) + src(6) + ethertype(2) = 14 bytes.
    /// IPv4 header byte 9 (offset 23 from frame start) is the protocol field.
    fn is_icmp(frame: &[u8]) -> bool {
        const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
        const IP_PROTO_ICMP: u8 = 1;
        frame.len() >= 24 && frame[12..14] == ETHERTYPE_IPV4 && frame[23] == IP_PROTO_ICMP
    }

    /// Iterate over all pending frames for inspection (e.g. SYN detection).
    pub fn pending_frames(&self) -> impl Iterator<Item = &[u8]> {
        self.pending_rx.iter().map(|v| v.as_slice())
    }

    pub fn has_pending(&self) -> bool {
        !self.pending_rx.is_empty()
    }

    pub fn wait_readable(&self, timeout_ms: i32) -> bool {
        let mut pfds = [
            libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if self.wake_fd.is_some() { 2 } else { 1 };
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return err.kind() == std::io::ErrorKind::Interrupted;
        }
        if let Some(wfd) = self.wake_fd {
            if pfds[1].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                loop {
                    let n = unsafe {
                        libc::read(
                            wfd,
                            drain.as_mut_ptr() as *mut libc::c_void,
                            drain.len(),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                }
            }
        }
        if pfds[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return false;
        }
        if pfds[0].revents & libc::POLLHUP != 0 && pfds[0].revents & libc::POLLIN == 0 {
            return false;
        }
        true
    }
}

pub struct VZRxToken {
    buffer: Vec<u8>,
}

impl phy::RxToken for VZRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

pub struct VZTxToken {
    fd: RawFd,
}

impl phy::TxToken for VZTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if len <= TX_STACK_BUF {
            let mut stack_buf = [0u8; TX_STACK_BUF];
            let slice = &mut stack_buf[..len];
            let result = f(slice);
            let sent = unsafe {
                libc::send(
                    self.fd,
                    slice.as_ptr() as *const libc::c_void,
                    slice.len(),
                    0,
                )
            };
            if sent < 0 {
                tracing::debug!("TX {len} bytes failed: sent={sent}");
            }
            result
        } else {
            let mut buffer = vec![0u8; len];
            let result = f(&mut buffer);
            let sent = unsafe {
                libc::send(
                    self.fd,
                    buffer.as_ptr() as *const libc::c_void,
                    buffer.len(),
                    0,
                )
            };
            if sent < 0 {
                tracing::debug!("TX {len} bytes failed: sent={sent}");
            }
            result
        }
    }
}

impl Device for VZDevice {
    type RxToken<'a> = VZRxToken;
    type TxToken<'a> = VZTxToken;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // Only deliver the batch filtered by drain_recv and inspected by
        // NetworkStack. A SYN arriving during poll needs a listener first.
        // Leaving it on the socket also keeps the next poll readable.
        let buffer = self.pending_rx.pop_front()?;
        Some((VZRxToken { buffer }, VZTxToken { fd: self.fd }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(VZTxToken { fd: self.fd })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        // The guest VirtIO NIC offloads checksum calculation, so incoming
        // frames may have partial/invalid checksums. Tell smoltcp to only
        // generate checksums on TX (for the guest to verify), not verify on RX.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal Ethernet + IPv4 frame with the given IP protocol number.
    /// Ethernet: dst(6) + src(6) + ethertype(2) = 14 bytes
    /// IPv4: version/IHL(1) + DSCP(1) + length(2) + id(2) + flags(2) + TTL(1) + proto(1) + ...
    fn make_frame(ip_proto: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 34]; // 14 (eth) + 20 (ip min)
                                       // EtherType = IPv4
        frame[12] = 0x08;
        frame[13] = 0x00;
        // IPv4 version + IHL
        frame[14] = 0x45;
        // Protocol field at IPv4 offset 9 = frame offset 23
        frame[23] = ip_proto;
        frame
    }

    #[test]
    fn late_frames_wait_for_the_next_inspection_batch() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;

        let (guest, host) = UnixDatagram::pair().unwrap();
        let mut device = VZDevice::new(host.as_raw_fd());
        let first = make_frame(17);
        let late = make_frame(6);
        guest.send(&first).unwrap();
        device.drain_recv();
        assert!(device.pending_frames().eq([first.as_slice()]));

        // Simulate a guest opening a connection between the stack's
        // listener pass and smoltcp polling this batch.
        guest.send(&make_frame(1)).unwrap();
        guest.send(&late).unwrap();
        let now = Instant::from_millis(1);
        assert_eq!(device.receive(now).unwrap().0.buffer, first);
        assert!(
            device.receive(now).is_none(),
            "uninspected frame reached smoltcp"
        );
        assert!(!device.has_pending());

        device.drain_recv();
        assert!(device.pending_frames().eq([late.as_slice()]));
        assert_eq!(device.receive(now).unwrap().0.buffer, late);
        assert!(device.receive(now).is_none());
    }

    #[test]
    fn is_icmp_detects_icmp() {
        assert!(VZDevice::is_icmp(&make_frame(1))); // ICMP
    }

    #[test]
    fn is_icmp_ignores_tcp() {
        assert!(!VZDevice::is_icmp(&make_frame(6))); // TCP
    }

    #[test]
    fn is_icmp_ignores_udp() {
        assert!(!VZDevice::is_icmp(&make_frame(17))); // UDP
    }

    #[test]
    fn is_icmp_ignores_arp() {
        let mut frame = vec![0u8; 42]; // ARP is 28 bytes + 14 eth
                                       // EtherType = ARP (0x0806), not IPv4
        frame[12] = 0x08;
        frame[13] = 0x06;
        assert!(!VZDevice::is_icmp(&frame));
    }

    #[test]
    fn is_icmp_ignores_short_frames() {
        assert!(!VZDevice::is_icmp(&[]));
        assert!(!VZDevice::is_icmp(&[0u8; 23])); // too short to read proto field
    }

    #[test]
    fn wait_readable_wakes_immediately_on_incoming_frame() {
        let (vm_fd, host_fd) = crate::create_socketpair().unwrap();
        let device = VZDevice::new(host_fd);
        let payload = [0u8; 64];
        let sent = unsafe {
            libc::send(
                vm_fd,
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
            )
        };
        assert_eq!(sent, payload.len() as isize);

        let t0 = std::time::Instant::now();
        assert!(device.wait_readable(50));
        assert!(t0.elapsed() < std::time::Duration::from_millis(20));

        unsafe {
            libc::close(vm_fd);
            libc::close(host_fd);
        }
    }
}
