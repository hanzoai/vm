use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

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

/// Write side of the non-blocking wakeup pipe shared by [`StackSender`] clones.
/// Closing the last clone delivers `POLLHUP` to [`WakeReader`] so the stack thread exits cleanly.
struct WakeWriter {
    fd: RawFd,
    armed: Arc<AtomicBool>,
}

impl WakeWriter {
    #[inline]
    fn wake(&self) {
        if !self.armed.swap(true, Ordering::AcqRel) {
            let byte = [1u8; 1];
            unsafe {
                let _ = libc::write(self.fd, byte.as_ptr() as *const libc::c_void, 1);
            }
        }
    }
}

impl Drop for WakeWriter {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Read side of the non-blocking wakeup pipe owned by [`NetworkStack`].
pub struct WakeReader {
    fd: RawFd,
    armed: Arc<AtomicBool>,
}

impl WakeReader {
    fn fd(&self) -> RawFd {
        self.fd
    }

    #[inline]
    fn clear(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

impl Drop for WakeReader {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Event-driven sender for [`StackCommand`] that immediately wakes [`NetworkStack`]'s `poll()` loop.
#[derive(Clone)]
pub struct StackSender {
    tx: mpsc::UnboundedSender<StackCommand>,
    wake: Option<Arc<WakeWriter>>,
}

impl StackSender {
    /// Create a `(StackSender, Receiver, Option<WakeReader>)` channel with an OS wakeup pipe
    /// so `NetworkStack` sleeps in kernel `poll()` with ~0% idle CPU and wakes in microseconds.
    pub fn channel_with_waker() -> (Self, mpsc::UnboundedReceiver<StackCommand>, Option<WakeReader>)
    {
        let (tx, rx) = mpsc::unbounded_channel();
        match create_wake_pipe() {
            Ok((reader, writer)) => (
                Self {
                    tx,
                    wake: Some(Arc::new(writer)),
                },
                rx,
                Some(reader),
            ),
            Err(_) => (Self { tx, wake: None }, rx, None),
        }
    }

    #[inline]
    pub fn send(
        &self,
        cmd: StackCommand,
    ) -> Result<(), mpsc::error::SendError<StackCommand>> {
        self.tx.send(cmd)?;
        if let Some(ref w) = self.wake {
            w.wake();
        }
        Ok(())
    }
}

impl From<mpsc::UnboundedSender<StackCommand>> for StackSender {
    fn from(tx: mpsc::UnboundedSender<StackCommand>) -> Self {
        Self { tx, wake: None }
    }
}

fn create_wake_pipe() -> std::io::Result<(WakeReader, WakeWriter)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for fd in fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
    }
    let armed = Arc::new(AtomicBool::new(false));
    Ok((
        WakeReader {
            fd: fds[0],
            armed: Arc::clone(&armed),
        },
        WakeWriter {
            fd: fds[1],
            armed,
        },
    ))
}

/// The smoltcp-based network stack.
///
/// Runs on a dedicated thread, polling the VZDevice and smoltcp interface.
/// Communicates with the async proxy engine via channels.
pub struct NetworkStack {
    device: VZDevice,
    wake: Option<WakeReader>,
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
    /// Reusable scratch list of socket handles to avoid per-tick heap allocations.
    scratch_handles: Vec<SocketHandle>,
    event_tx: mpsc::UnboundedSender<StackEvent>,
    cmd_rx: mpsc::UnboundedReceiver<StackCommand>,
}

impl NetworkStack {
    #[cfg(test)]
    pub fn new(
        host_fd: RawFd,
        guest_cidr: GuestCidr,
        event_tx: mpsc::UnboundedSender<StackEvent>,
        cmd_rx: mpsc::UnboundedReceiver<StackCommand>,
    ) -> Self {
        Self::with_waker(host_fd, guest_cidr, event_tx, cmd_rx, None)
    }

    pub fn with_waker(
        host_fd: RawFd,
        guest_cidr: GuestCidr,
        event_tx: mpsc::UnboundedSender<StackEvent>,
        cmd_rx: mpsc::UnboundedReceiver<StackCommand>,
        wake: Option<WakeReader>,
    ) -> Self {
        let mut device = VZDevice::with_wake_fd(host_fd, wake.as_ref().map(WakeReader::fd));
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
            wake,
            iface,
            sockets,
            dns_handle,
            connections: HashMap::new(),
            listening: HashMap::new(),
            pending_send: HashMap::new(),
            closing: HashSet::new(),
            recv_buf: vec![0u8; TCP_RX_BUF_SIZE],
            syn_scratch: HashMap::new(),
            scratch_handles: Vec::with_capacity(64),
            event_tx,
            cmd_rx,
        }
    }

    /// Run the poll loop. Blocks the current thread.
    pub fn run(&mut self) {
        loop {
            // Clear armed flag BEFORE draining commands so any concurrent send
            // arriving after `try_recv()` sees `armed == false` and writes the wake pipe.
            if let Some(ref w) = self.wake {
                w.clear();
            }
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

            let delay = self.iface.poll_delay(Self::now(), &self.sockets);
            let timeout_ms = if self.wake.is_some() {
                next_wait_ms_event_driven(delay)
            } else {
                next_wait_ms(delay)
            };
            let Some(timeout_ms) = timeout_ms else {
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
        if !self.device.has_pending() {
            return;
        }
        // Count SYNs per destination. Multiple SYNs to the same IP:port
        // need separate listening sockets (one per connection).
        self.syn_scratch.clear();
        for frame in self.device.pending_frames() {
            if let Some((dst_ip, dst_port)) = Self::parse_syn_dst(frame) {
                *self.syn_scratch.entry((dst_ip, dst_port)).or_default() += 1;
            }
        }
        if self.syn_scratch.is_empty() {
            return;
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
        if self.pending_send.is_empty() {
            return false;
        }
        let mut progressed = false;
        self.scratch_handles.clear();
        self.scratch_handles
            .extend(self.pending_send.keys().copied());
        for i in 0..self.scratch_handles.len() {
            let handle = self.scratch_handles[i];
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
        if self.listening.is_empty() && self.connections.is_empty() {
            return;
        }
        self.scratch_handles.clear();
        self.scratch_handles.extend(
            self.listening
                .values()
                .flatten()
                .copied()
                .chain(self.connections.keys().copied()),
        );

        for i in 0..self.scratch_handles.len() {
            let handle = self.scratch_handles[i];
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

fn next_wait_ms_event_driven(delay: Option<smoltcp::time::Duration>) -> Option<i32> {
    match delay {
        Some(d) if d.total_micros() == 0 => None,
        Some(d) => Some((d.total_millis().min(i32::MAX as u64) as i32).max(1)),
        None => Some(-1),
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

        assert_eq!(
            next_wait_ms_event_driven(Some(smoltcp::time::Duration::ZERO)),
            None
        );
        assert_eq!(
            next_wait_ms_event_driven(Some(smoltcp::time::Duration::from_millis(200))),
            Some(200)
        );
        assert_eq!(next_wait_ms_event_driven(None), Some(-1));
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

    #[test]
    fn event_driven_wake_pipe_streams_without_polling() {
        let (guest_fd, host_fd) = crate::create_socketpair().unwrap();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx, wake_reader) = StackSender::channel_with_waker();
        assert!(wake_reader.is_some());
        let cidr = GuestCidr::default();
        let stack_cidr = cidr.clone();

        let stack_thread = std::thread::spawn(move || {
            let mut stack =
                NetworkStack::with_waker(host_fd, stack_cidr, event_tx, cmd_rx, wake_reader);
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
                49153,
            )
            .unwrap();
        let client_handle = guest_sockets.add(client);

        const TOTAL: usize = 512 * 1024;
        let payload = vec![0x77u8; TOTAL];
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

        assert_eq!(received, TOTAL);

        // Dropping cmd_tx closes the wake pipe write end, waking the blocking poll loop immediately.
        drop(cmd_tx);
        let t_join = std::time::Instant::now();
        stack_thread.join().unwrap();
        assert!(
            t_join.elapsed() < std::time::Duration::from_millis(250),
            "event-driven stack thread took {:?} to exit after cmd_tx drop",
            t_join.elapsed()
        );
        unsafe {
            libc::close(guest_fd);
            libc::close(host_fd);
        }
    }
}
