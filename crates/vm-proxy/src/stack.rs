use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::io::RawFd;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::socket::udp::{self, Socket as UdpSocket};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, HardwareAddress, IpAddress, IpCidr, IpEndpoint,
    IpListenEndpoint, Ipv4Address, Ipv4Packet, TcpPacket,
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::config::GuestCidr;
use crate::device::VZDevice;

/// Gateway MAC address (locally administered).
const GATEWAY_MAC: EthernetAddress = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);

const TCP_RX_BUF_SIZE: usize = 262144;
const TCP_TX_BUF_SIZE: usize = 262144;

/// A new TCP connection from the guest, ready to be proxied.
pub struct TcpConnection {
    pub id: ConnectionId,
    pub dst: SocketAddr,
}

/// Opaque handle to a guest-side TCP connection inside smoltcp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(SocketHandle);

#[cfg(test)]
impl ConnectionId {
    pub(crate) fn dummy() -> Self {
        let mut set = SocketSet::new(vec![]);
        let sock = TcpSocket::new(
            tcp::SocketBuffer::new(vec![]),
            tcp::SocketBuffer::new(vec![]),
        );
        Self(set.add(sock))
    }
}

/// Events from the network stack to the proxy engine.
pub enum StackEvent {
    /// A new TCP connection was established from the guest.
    NewConnection(TcpConnection),
    /// Data received from the guest on an established connection.
    Data { id: ConnectionId, payload: Vec<u8> },
    /// Guest closed the connection.
    Closed { id: ConnectionId },
    /// A DNS query arrived on UDP port 53.
    DnsQuery { src: IpEndpoint, payload: Vec<u8> },
}

/// Commands from the proxy engine back to the network stack.
pub enum StackCommand {
    /// Send data to the guest on an established connection.
    Send { id: ConnectionId, payload: Vec<u8> },
    /// Close a connection from the host side.
    Close { id: ConnectionId },
    /// Send a DNS response back to the guest.
    DnsResponse { dst: IpEndpoint, payload: Vec<u8> },
}

/// The smoltcp-based network stack.
///
/// Runs on a dedicated thread, polling the VZDevice and smoltcp interface.
/// Communicates with the async proxy engine via channels.
pub struct NetworkStack {
    device: VZDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    dns_handle: SocketHandle,
    connections: HashMap<SocketHandle, SocketAddr>,
    /// Listening sockets per destination. Multiple sockets support concurrent
    /// connections to the same IP:port (e.g. parallel npm downloads).
    listening: HashMap<(Ipv4Address, u16), Vec<SocketHandle>>,
    pending_send: HashMap<SocketHandle, VecDeque<u8>>,
    /// Sockets waiting for pending_send to drain before closing.
    closing: HashSet<SocketHandle>,
    /// Reusable buffer for poll_tcp_sockets recv_slice.
    recv_buf: Vec<u8>,
    /// Reusable scratch map for inspect_pending_frames.
    syn_scratch: HashMap<(Ipv4Address, u16), usize>,
    event_tx: mpsc::UnboundedSender<StackEvent>,
    cmd_rx: mpsc::UnboundedReceiver<StackCommand>,
}

impl NetworkStack {
    pub fn new(
        host_fd: RawFd,
        guest_cidr: GuestCidr,
        event_tx: mpsc::UnboundedSender<StackEvent>,
        cmd_rx: mpsc::UnboundedReceiver<StackCommand>,
    ) -> Self {
        let mut device = VZDevice::new(host_fd);
        let gateway_ip = guest_cidr.gateway_ip();
        let prefix_len = guest_cidr.prefix_len();

        let config = Config::new(HardwareAddress::Ethernet(GATEWAY_MAC));
        let mut iface = Interface::new(config, &mut device, Self::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(gateway_ip), prefix_len))
                .unwrap();
        });
        iface.set_any_ip(true);
        iface
            .routes_mut()
            .add_default_ipv4_route(gateway_ip)
            .unwrap();

        let mut sockets = SocketSet::new(vec![]);

        // DNS socket: listen on gateway IP, port 53
        let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 4096]);
        let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0u8; 4096]);
        let mut dns_socket = UdpSocket::new(udp_rx, udp_tx);
        dns_socket
            .bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(gateway_ip)),
                port: 53,
            })
            .expect("bind DNS socket");
        let dns_handle = sockets.add(dns_socket);

        NetworkStack {
            device,
            iface,
            sockets,
            dns_handle,
            connections: HashMap::new(),
            listening: HashMap::new(),
            pending_send: HashMap::new(),
            closing: HashSet::new(),
            recv_buf: vec![0u8; TCP_RX_BUF_SIZE],
            syn_scratch: HashMap::new(),
            event_tx,
            cmd_rx,
        }
    }

    /// Run the poll loop. Blocks the current thread.
    pub fn run(&mut self) {
        loop {
            if !self.process_commands() {
                break;
            }
            self.drain_pending_sends();

            self.device.drain_recv();
            self.inspect_pending_frames();

            self.iface
                .poll(Self::now(), &mut self.device, &mut self.sockets);

            self.poll_tcp_sockets();
            if self.drain_pending_sends() {
                self.iface
                    .poll(Self::now(), &mut self.device, &mut self.sockets);
            }
            self.poll_dns_socket();

            if self.device.has_pending() {
                continue;
            }

            let Some(timeout_ms) = next_wait_ms(self.iface.poll_delay(Self::now(), &self.sockets))
            else {
                continue;
            };

            if !self.device.wait_readable(timeout_ms) {
                break;
            }
        }
    }

    fn process_commands(&mut self) -> bool {
        loop {
            let cmd = match self.cmd_rx.try_recv() {
                Ok(cmd) => cmd,
                Err(mpsc::error::TryRecvError::Empty) => return true,
                Err(mpsc::error::TryRecvError::Disconnected) => return false,
            };
            match cmd {
                StackCommand::Send { id, payload } => {
                    if !self.connections.contains_key(&id.0) {
                        continue;
                    }
                    self.pending_send.entry(id.0).or_default().extend(&payload);
                }
                StackCommand::Close { id } => {
                    if !self.connections.contains_key(&id.0) {
                        self.pending_send.remove(&id.0);
                        self.closing.remove(&id.0);
                        continue;
                    }
                    if self.pending_send.get(&id.0).is_none_or(|p| p.is_empty()) {
                        let socket = self.sockets.get_mut::<TcpSocket>(id.0);
                        socket.close();
                        self.connections.remove(&id.0);
                        self.pending_send.remove(&id.0);
                    } else {
                        self.closing.insert(id.0);
                    }
                }
                StackCommand::DnsResponse { dst, payload } => {
                    let socket = self.sockets.get_mut::<UdpSocket>(self.dns_handle);
                    if let Err(e) = socket.send_slice(&payload, dst) {
                        warn!("failed to send DNS response: {e}");
                    }
                }
            }
        }
    }

    fn inspect_pending_frames(&mut self) {
        // Count SYNs per destination. Multiple SYNs to the same IP:port
        // need separate listening sockets (one per connection).
        self.syn_scratch.clear();
        for frame in self.device.pending_frames() {
            if let Some((dst_ip, dst_port)) = Self::parse_syn_dst(frame) {
                *self.syn_scratch.entry((dst_ip, dst_port)).or_default() += 1;
            }
        }

        // Drain into a local vec to release &mut self borrow on syn_scratch
        let syn_entries: Vec<_> = self.syn_scratch.drain().collect();
        for ((dst_ip, dst_port), syn_count) in syn_entries {
            let existing = self
                .listening
                .get(&(dst_ip, dst_port))
                .map_or(0, |v| v.len());
            let needed = syn_count.saturating_sub(existing);

            for _ in 0..needed {
                debug!("SYN → {}:{}, adding listener", dst_ip, dst_port);

                let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
                let mut socket = TcpSocket::new(rx_buf, tx_buf);
                if socket
                    .listen(IpListenEndpoint {
                        addr: Some(IpAddress::Ipv4(dst_ip)),
                        port: dst_port,
                    })
                    .is_err()
                {
                    warn!("failed to listen on {}:{}", dst_ip, dst_port);
                    continue;
                }
                let handle = self.sockets.add(socket);
                self.listening
                    .entry((dst_ip, dst_port))
                    .or_default()
                    .push(handle);
            }
        }
    }

    /// Parse a TCP SYN's destination from a raw Ethernet frame.
    /// Returns None if the frame is not a TCP SYN (without ACK).
    fn parse_syn_dst(frame: &[u8]) -> Option<(Ipv4Address, u16)> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != smoltcp::wire::EthernetProtocol::Ipv4 {
            return None;
        }
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
        if ipv4.next_header() != smoltcp::wire::IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(ipv4.payload()).ok()?;
        if !tcp.syn() || tcp.ack() {
            return None;
        }
        Some((ipv4.dst_addr(), tcp.dst_port()))
    }

    fn drain_pending_sends(&mut self) -> bool {
        let mut progressed = false;
        let handles: Vec<SocketHandle> = self.pending_send.keys().copied().collect();
        for handle in handles {
            if !self.connections.contains_key(&handle) && !self.closing.contains(&handle) {
                self.pending_send.remove(&handle);
                continue;
            }
            let socket = self.sockets.get_mut::<TcpSocket>(handle);
            let mut drained_empty = false;
            if let Some(pending) = self.pending_send.get_mut(&handle) {
                while !pending.is_empty() && socket.can_send() {
                    let (a, _) = pending.as_slices();
                    if a.is_empty() {
                        break;
                    }
                    match socket.send_slice(a) {
                        Ok(0) => break,
                        Ok(n) => {
                            pending.drain(..n);
                            progressed = true;
                        }
                        Err(e) => {
                            warn!("failed to send to guest: {e}");
                            pending.clear();
                            break;
                        }
                    }
                }
                drained_empty = pending.is_empty();
            }
            if drained_empty && self.closing.remove(&handle) {
                let socket = self.sockets.get_mut::<TcpSocket>(handle);
                socket.close();
                self.connections.remove(&handle);
                self.pending_send.remove(&handle);
                progressed = true;
            }
        }
        progressed
    }

    fn poll_tcp_sockets(&mut self) {
        let handles: Vec<SocketHandle> = self
            .listening
            .values()
            .flatten()
            .copied()
            .chain(self.connections.keys().copied())
            .collect();

        for handle in handles {
            let socket = self.sockets.get_mut::<TcpSocket>(handle);

            // LISTEN → ESTABLISHED transition
            if socket.is_active() && !self.connections.contains_key(&handle) {
                // local_endpoint() is the destination the guest was trying to reach
                // (because any_ip=true, smoltcp accepted it as local)
                if let Some(local) = socket.local_endpoint() {
                    let IpAddress::Ipv4(ipv4) = local.addr;
                    // Remove this specific handle from the listener vec
                    if let Some(handles) = self.listening.get_mut(&(ipv4, local.port)) {
                        handles.retain(|h| *h != handle);
                        if handles.is_empty() {
                            self.listening.remove(&(ipv4, local.port));
                        }
                    }

                    let actual_dst =
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ipv4.octets())), local.port);

                    self.connections.insert(handle, actual_dst);
                    let _ = self.event_tx.send(StackEvent::NewConnection(TcpConnection {
                        id: ConnectionId(handle),
                        dst: actual_dst,
                    }));
                }
            }

            // Read data from established connections
            if self.connections.contains_key(&handle) && socket.can_recv() {
                match socket.recv_slice(&mut self.recv_buf) {
                    Ok(n) if n > 0 => {
                        let _ = self.event_tx.send(StackEvent::Data {
                            id: ConnectionId(handle),
                            payload: self.recv_buf[..n].to_vec(),
                        });
                    }
                    _ => {}
                }
            }

            // Detect closed connections
            if self.connections.contains_key(&handle)
                && !socket.is_open()
                && !socket.may_recv()
                && !socket.may_send()
            {
                self.connections.remove(&handle);
                self.pending_send.remove(&handle);
                let _ = self.event_tx.send(StackEvent::Closed {
                    id: ConnectionId(handle),
                });
                self.sockets.remove(handle);
            }
        }
    }

    fn poll_dns_socket(&mut self) {
        let socket = self.sockets.get_mut::<UdpSocket>(self.dns_handle);
        let mut buf = [0u8; 4096];
        while socket.can_recv() {
            match socket.recv_slice(&mut buf) {
                Ok((n, meta)) => {
                    let _ = self.event_tx.send(StackEvent::DnsQuery {
                        src: meta.endpoint,
                        payload: buf[..n].to_vec(),
                    });
                }
                Err(_) => break,
            }
        }
    }

    fn now() -> Instant {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        Instant::from_micros(ts.as_micros() as i64)
    }
}

fn next_wait_ms(delay: Option<smoltcp::time::Duration>) -> Option<i32> {
    match delay {
        Some(d) if d.total_micros() == 0 => None,
        _ => Some(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_wait_ms_skips_wait_when_zero_and_caps_active_timer() {
        assert_eq!(next_wait_ms(Some(smoltcp::time::Duration::ZERO)), None);
        assert_eq!(
            next_wait_ms(Some(smoltcp::time::Duration::from_millis(200))),
            Some(1)
        );
        assert_eq!(next_wait_ms(None), Some(1));
    }

    #[test]
    fn stack_streams_multi_window_download_without_timer_stalls() {
        let (guest_fd, host_fd) = crate::create_socketpair().unwrap();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cidr = GuestCidr::default();
        let stack_cidr = cidr.clone();

        let stack_thread = std::thread::spawn(move || {
            let mut stack = NetworkStack::new(host_fd, stack_cidr, event_tx, cmd_rx);
            stack.run();
        });

        let mut guest_dev = VZDevice::new(guest_fd);
        let guest_mac = EthernetAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let guest_ip = cidr.guest_ip();
        let remote_ip = Ipv4Address::new(93, 184, 216, 34);
        let mut guest_iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(guest_mac)),
            &mut guest_dev,
            NetworkStack::now(),
        );
        guest_iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(guest_ip), cidr.prefix_len()))
                .unwrap();
        });
        guest_iface
            .routes_mut()
            .add_default_ipv4_route(cidr.gateway_ip())
            .unwrap();

        let mut guest_sockets = SocketSet::new(vec![]);
        let mut client = TcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]),
            tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]),
        );
        client
            .connect(
                guest_iface.context(),
                (IpAddress::Ipv4(remote_ip), 80),
                49152,
            )
            .unwrap();
        let client_handle = guest_sockets.add(client);

        const TOTAL: usize = 2 * 1024 * 1024;
        let payload = vec![0x42u8; TOTAL];
        let mut sent = false;
        let mut received = 0usize;
        let mut recv_buf = vec![0u8; 65536];
        let start = std::time::Instant::now();

        while received < TOTAL && start.elapsed() < std::time::Duration::from_secs(5) {
            guest_dev.drain_recv();
            guest_iface.poll(NetworkStack::now(), &mut guest_dev, &mut guest_sockets);

            if !sent {
                while let Ok(ev) = event_rx.try_recv() {
                    if let StackEvent::NewConnection(conn) = ev {
                        for chunk in payload.chunks(65536) {
                            cmd_tx
                                .send(StackCommand::Send {
                                    id: conn.id,
                                    payload: chunk.to_vec(),
                                })
                                .unwrap();
                        }
                        sent = true;
                    }
                }
            }

            let sock = guest_sockets.get_mut::<TcpSocket>(client_handle);
            while sock.can_recv() {
                match sock.recv_slice(&mut recv_buf) {
                    Ok(n) if n > 0 => received += n,
                    _ => break,
                }
            }

            guest_iface.poll(NetworkStack::now(), &mut guest_dev, &mut guest_sockets);
            if !guest_dev.has_pending() {
                let _ = guest_dev.wait_readable(1);
            }
        }

        let elapsed = start.elapsed();
        assert_eq!(received, TOTAL, "did not receive full payload in {:?}", elapsed);
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "2 MiB download took {:?} — proxy poll loop is still stalling",
            elapsed
        );

        unsafe {
            libc::close(guest_fd);
        }
        drop(cmd_tx);
        let _ = stack_thread.join();
        unsafe {
            libc::close(host_fd);
        }
    }
}
