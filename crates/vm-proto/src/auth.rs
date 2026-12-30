//! Who may talk to a guest.
//!
//! The control port (1024) and the forward port (1025) answer any process on
//! the host that can open an AF_VSOCK socket, and on Linux that is every user.
//! So each run has a random 256-bit token. The host hands it to the guest on
//! the kernel command line, which only the VMM process sees, and the guest
//! serves a connection only after the first frame on it carries the token.
//! The guest answers with `AUTH_RESP`; a guest that never does is one that
//! does not check, and the host refuses to talk to it. A snapshot carries the
//! token it was taken under, so the host replaces it ([`rekey`]) as soon as a
//! guest is restored.
//!
//! Two limits keep the check itself from being the way in. Only the host
//! (CID 2) is served, so a process inside the guest, which also knows the
//! token from `/proc/cmdline`, is dropped at accept. And the peers that have
//! not yet proved anything hold a few places for one short, fixed time; when
//! the places are taken the oldest of them is cut loose for the newest, so a
//! flood of silent connections cannot exhaust the guest's threads, and cannot
//! keep the host's own connection out either: the host retries a connection
//! the guest dropped.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::frame::{self, AUTH_REQ, AUTH_RESP, REKEY_REQ, REKEY_RESP};

pub const TOKEN_LEN: usize = 32;

/// The generation of guest authentication. The guest binary carries it and
/// logs it at boot; the image build looks for it in the binary and stamps the
/// image with it, and the host boots only disks carrying that stamp. Change it
/// when a guest from before the change must stop being booted.
///
/// Generation 3 requires ZAP1 binary framing (`frame::ZAP_MAGIC`) on vsock
/// connections so pre-ZAP1 (`hanzo-vm-guest-auth/2`) images are refused before
/// boot instead of failing with a generic connection-closed auth error.
pub const GUEST_AUTH: &str = "hanzo-vm-guest-auth/3";

/// The CID the host has on a guest's vsock (`VMADDR_CID_HOST`). Every
/// connection from the host arrives from it, whoever opened it.
pub const HOST_CID: u32 = 2;

/// Pre-auth connections allowed at once on one port.
pub const MAX_PENDING: usize = 64;

/// Whether a connection from `cid` may be served. A peer inside the guest
/// arrives from the guest's own CID or from the loopback CID, never from 2.
pub fn peer_is_host(cid: u32) -> bool {
    cid == HOST_CID
}

pub type Token = [u8; TOKEN_LEN];

/// The kernel passes a parameter containing a dot to nobody (it is taken for a
/// module parameter), so the token never reaches the guest's init environment
/// or its children.
const PARAM: &str = "hanzo.token";

/// The command line parameter that carries `token` into the guest.
pub fn cmdline_arg(token: &Token) -> String {
    let hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    format!("{PARAM}={hex}")
}

/// Host side, on a connection that has authenticated: have the guest accept
/// `fresh` as the run token from now on, in place of the one this connection
/// presented. The guest keeps nothing of the old one.
pub fn rekey(stream: &mut (impl Read + Write), fresh: &Token) -> io::Result<()> {
    frame::write_frame(stream, REKEY_REQ, fresh)?;
    match frame::read_frame(stream)? {
        Some((REKEY_RESP, payload)) if payload.is_empty() => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "guest did not accept a new run token (is it from before token rotation?)",
        )),
    }
}

/// Guest side: the token a `REKEY_REQ` payload carries, if it carries one.
pub fn rekeyed(payload: &[u8]) -> Option<Token> {
    payload.try_into().ok()
}

/// `cmdline` with its token argument replaced by `token`'s, or with it added
/// when there was none.
pub fn with_token(cmdline: &str, token: &Token) -> String {
    let mut args: Vec<String> = cmdline
        .split_whitespace()
        .filter(|arg| cmdline_arg_name(arg) != Some(PARAM))
        .map(str::to_owned)
        .collect();
    args.push(cmdline_arg(token));
    args.join(" ")
}

fn cmdline_arg_name(arg: &str) -> Option<&str> {
    arg.split_once('=').map(|(name, _)| name)
}

/// `text` with the token hidden wherever it appears as a command line
/// argument, for anything that echoes a kernel's boot messages to a person.
pub fn redact(text: &[u8]) -> Vec<u8> {
    let arg = format!("{PARAM}=");
    let arg = arg.as_bytes();
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.windows(arg.len()).position(|w| w == arg) {
        let (head, tail) = rest.split_at(at + arg.len());
        out.extend_from_slice(head);
        out.extend_from_slice(b"<hidden>");
        rest = &tail[tail.iter().take_while(|b| b.is_ascii_hexdigit()).count()..];
    }
    out.extend_from_slice(rest);
    out
}

/// The token a kernel command line carries, if it carries one.
pub fn from_cmdline(cmdline: &str) -> Option<Token> {
    let hex = cmdline
        .split_whitespace()
        .find_map(|word| word.strip_prefix(PARAM)?.strip_prefix('='))?
        .as_bytes();
    if hex.len() != TOKEN_LEN * 2 {
        return None;
    }
    let mut token = [0u8; TOKEN_LEN];
    for (byte, pair) in token.iter_mut().zip(hex.chunks(2)) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        *byte = ((high << 4) | low) as u8;
    }
    Some(token)
}

/// Host side: present `token` as the first frame and wait for the guest to
/// accept it. Any other answer, including none, is an error. A guest that cuts
/// the connection off before answering is [`dropped`]: it may have evicted this
/// peer to make room for a newer one, so the caller may try again.
pub fn authenticate(stream: &mut (impl Read + Write), token: &Token) -> io::Result<()> {
    if let Err(e) = frame::write_frame(stream, AUTH_REQ, token) {
        return Err(cut_off(e));
    }
    match frame::read_frame(stream) {
        Ok(Some((AUTH_RESP, payload))) if payload.is_empty() => Ok(()),
        Ok(None) => Err(cut_off(io::ErrorKind::UnexpectedEof.into())),
        // A guest image that predates authentication skips the frame it does
        // not know and never answers.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "guest did not answer the run token (does its image predate guest authentication?)",
            ))
        }
        Err(e) => Err(cut_off(e)),
        Ok(Some(_)) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "guest answered the run token with something else",
        )),
    }
}

/// The connection was closed before the guest answered. A guest does this
/// both to a peer with the wrong token and to the oldest of the peers it has
/// not yet heard from when a newer one arrives, and says nothing either way.
fn cut_off(cause: io::Error) -> io::Error {
    match cause.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::UnexpectedEof => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!(
                "guest closed the connection before acknowledging the run token: other peers on \
                 this host are holding its authentication places, it does not hold this run's \
                 token, or its /usr/bin/vm-guest (in rootfs or --initrd) speaks a mismatched wire \
                 framing protocol (expected ZAP1 / {GUEST_AUTH})"
            ),
        ),
        _ => cause,
    }
}

/// Whether `err` is a connection the guest closed before answering, which
/// is worth another try.
pub fn dropped(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::ConnectionAborted
}

/// Guest side: consume the first frame and say whether it carried `token`.
/// Nothing but an `AUTH_REQ` frame of exactly the token's size is read, so a
/// stranger cannot make the guest buffer more than that, and a guest that was
/// booted without a token admits nobody. `claim` runs once the token has
/// matched and before the acknowledgement is sent; when it says no the peer
/// is not admitted.
pub fn serve(
    stream: &mut (impl Read + Write),
    token: Option<&Token>,
    claim: impl FnOnce() -> bool,
) -> bool {
    let mut hdr = [0u8; frame::ZAP_HEADER_SIZE];
    if stream.read_exact(&mut hdr).is_err() {
        return false;
    }
    let Ok((msg_type, flags, plen, req_id, want_crc)) = frame::parse_header(&hdr, TOKEN_LEN)
    else {
        return false;
    };
    if msg_type != AUTH_REQ || flags != 0 || plen != TOKEN_LEN || req_id != 0 {
        return false;
    }
    let mut offered = [0u8; TOKEN_LEN];
    if stream.read_exact(&mut offered).is_err() {
        return false;
    }
    if frame::compute_frame_crc(&hdr, &offered) != want_crc {
        return false;
    }
    match token {
        Some(token) if same(&offered, token) => {
            claim() && frame::write_frame(stream, AUTH_RESP, &[]).is_ok()
        }
        _ => false,
    }
}

/// `serve` with one deadline for the whole exchange. Each read gets only the
/// time that is left, so a peer that sends a byte at a time is dropped when
/// `wait` is over, not when it stops. The stream's timeouts are cleared again
/// before it returns.
pub fn serve_within(
    stream: &mut TcpStream,
    token: Option<&Token>,
    wait: Duration,
    claim: impl FnOnce() -> bool,
) -> bool {
    let mut bounded = Bounded {
        stream,
        until: Instant::now() + wait,
    };
    let admitted = serve(&mut bounded, token, claim);
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    admitted
}

struct Bounded<'a> {
    stream: &'a mut TcpStream,
    until: Instant,
}

impl Bounded<'_> {
    fn left(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The peers on one port that have connected and not yet proved the token,
/// oldest first.
pub struct Pending {
    open: Mutex<VecDeque<Entry>>,
    next: AtomicU64,
    limit: usize,
}

struct Entry {
    id: u64,
    peer: TcpStream,
    settled: Arc<AtomicBool>,
}

/// One place among the pending ones. Dropping it gives the place back.
pub struct Slot {
    pending: &'static Pending,
    id: u64,
    settled: Arc<AtomicBool>,
}

impl Slot {
    /// Settle this peer as proven. False when it was cut loose first, in
    /// which case its connection is already shut down. Exactly one of this
    /// and the eviction wins, so a peer that was acknowledged is never cut.
    pub fn claim(&self) -> bool {
        settle(&self.settled)
    }
}

fn settle(settled: &AtomicBool) -> bool {
    settled
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

impl Pending {
    pub const fn new(limit: usize) -> Self {
        Self {
            open: Mutex::new(VecDeque::new()),
            next: AtomicU64::new(0),
            limit,
        }
    }

    /// A place for `peer`, the newest unproven connection. When the places
    /// are all taken the oldest peer is shut down to make room, so the
    /// newest is never the one refused. `None` only when `peer` cannot be
    /// watched (no file descriptor to spare).
    pub fn take(&'static self, peer: &TcpStream) -> Option<Slot> {
        let watch = peer.try_clone().ok()?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        while open.len() >= self.limit {
            let Some(oldest) = open.pop_front() else {
                break;
            };
            // Wakes the thread reading from it; its own place is already
            // gone. A peer that has just proven itself is left alone.
            if settle(&oldest.settled) {
                let _ = oldest.peer.shutdown(Shutdown::Both);
            }
        }
        let settled = Arc::new(AtomicBool::new(false));
        open.push_back(Entry {
            id,
            peer: watch,
            settled: Arc::clone(&settled),
        });
        Some(Slot {
            pending: self,
            id,
            settled,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self
            .pending
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        open.retain(|entry| entry.id != self.id);
    }
}

/// Compare without stopping at the first difference.
fn same(a: &Token, b: &Token) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    const TOKEN: Token = [7; TOKEN_LEN];

    /// A guest holding `guest_token` serves one connection from a client that
    /// runs `client`, and says whether it admitted the client.
    fn exchange(
        guest_token: Option<Token>,
        client: impl FnOnce(&mut UnixStream) -> io::Result<()>,
    ) -> (bool, io::Result<()>) {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        guest
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        std::thread::scope(|s| {
            let served = s.spawn(move || serve(&mut guest, guest_token.as_ref(), || true));
            let outcome = client(&mut host);
            drop(host);
            (served.join().unwrap(), outcome)
        })
    }

    #[test]
    fn right_token_is_admitted_and_acknowledged() {
        let (admitted, outcome) = exchange(Some(TOKEN), |s| authenticate(s, &TOKEN));
        assert!(admitted);
        outcome.unwrap();
    }

    #[test]
    fn wrong_token_is_refused() {
        let mut wrong = TOKEN;
        wrong[TOKEN_LEN - 1] ^= 1;
        let (admitted, outcome) = exchange(Some(TOKEN), |s| authenticate(s, &wrong));
        assert!(!admitted);
        let err = outcome.unwrap_err();
        assert!(dropped(&err), "{err}");
        assert!(err.to_string().contains("closed the connection"), "{err}");
    }

    #[test]
    fn pre_zap1_guest_closing_connection_surfaces_framing_mismatch_hint() {
        // Simulates a pre-ZAP1 guest (hanzo-vm-guest-auth/2) that reads the
        // legacy 5-byte [u32 BE len][u8 type] header, rejects "ZAP1\x01", and
        // immediately closes the vsock stream.
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        guest
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        std::thread::scope(|s| {
            let legacy = s.spawn(move || {
                let mut head = [0u8; 5];
                guest.read_exact(&mut head).unwrap();
                assert_ne!(head, [0, 0, 0, TOKEN_LEN as u8 + 1, AUTH_REQ]);
                assert_eq!(&head[..4], b"ZAP1");
                drop(guest);
            });
            let err = authenticate(&mut host, &TOKEN).unwrap_err();
            assert!(dropped(&err), "{err}");
            let msg = err.to_string();
            assert!(msg.contains("ZAP1"), "{msg}");
            assert!(msg.contains(GUEST_AUTH), "{msg}");
            assert!(msg.contains("vm-guest"), "{msg}");
            legacy.join().unwrap();
        });
    }

    #[test]
    fn missing_token_is_refused() {
        // A client that skips authentication and goes straight to a request.
        let (admitted, outcome) = exchange(Some(TOKEN), |s| {
            let req = crate::ExecRequest {
                argv: vec!["id".into()],
                env: std::collections::HashMap::new(),
                tty: None,
                rows: None,
                cols: None,
                cwd: None,
                uid: None,
                gid: None,
                additional_gids: Vec::new(),
                no_new_privileges: false,
                rlimits: Vec::new(),
            };
            frame::send_bin(s, frame::EXEC_REQ, &req)?;
            match frame::read_frame(s) {
                Ok(Some(_)) => Err(io::Error::other(
                    "the guest answered an unauthenticated request",
                )),
                _ => Ok(()),
            }
        });
        assert!(!admitted);
        outcome.unwrap();
    }

    #[test]
    fn token_frame_of_the_wrong_size_is_refused() {
        let (admitted, _) = exchange(Some(TOKEN), |s| {
            frame::write_frame(s, AUTH_REQ, &TOKEN[..TOKEN_LEN - 1])
        });
        assert!(!admitted);
    }

    #[test]
    fn silent_peer_is_refused() {
        let (admitted, _) = exchange(Some(TOKEN), |_| Ok(()));
        assert!(!admitted);
    }

    #[test]
    fn guest_without_a_token_admits_nobody() {
        let (admitted, outcome) = exchange(None, |s| authenticate(s, &TOKEN));
        assert!(!admitted);
        assert!(outcome.is_err());
    }

    #[test]
    fn guest_that_never_answers_is_an_error_for_the_host() {
        // A guest that predates authentication skips the frame it does not know.
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        std::thread::scope(|s| {
            s.spawn(
                move || {
                    while let Ok(Some(_)) = frame::read_frame(&mut guest) {}
                },
            );
            let err = authenticate(&mut host, &TOKEN).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            drop(host);
        });
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (client, listener.accept().unwrap().0)
    }

    #[test]
    fn serve_within_admits_the_right_token() {
        let (mut host, mut guest) = tcp_pair();
        let served = std::thread::spawn(move || {
            serve_within(&mut guest, Some(&TOKEN), Duration::from_secs(5), || true)
        });
        authenticate(&mut host, &TOKEN).unwrap();
        assert!(served.join().unwrap());
    }

    #[test]
    fn a_peer_that_trickles_bytes_is_dropped_at_the_deadline() {
        // One byte every 40 ms would keep a per-read timeout alive for ever.
        let (mut peer, mut guest) = tcp_pair();
        let wait = Duration::from_millis(300);
        let trickle = std::thread::spawn(move || {
            let frame = frame::encode_frame(AUTH_REQ, 0, 0, &TOKEN).unwrap();
            for byte in frame.iter() {
                if peer.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let start = Instant::now();
        assert!(!serve_within(&mut guest, Some(&TOKEN), wait, || true));
        assert!(start.elapsed() < wait + Duration::from_millis(500));
        trickle.join().unwrap();
    }

    #[test]
    fn a_silent_peer_is_dropped_at_the_deadline() {
        let (_peer, mut guest) = tcp_pair();
        let start = Instant::now();
        assert!(!serve_within(
            &mut guest,
            Some(&TOKEN),
            Duration::from_millis(200),
            || true
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn only_the_host_is_served() {
        assert!(peer_is_host(2));
        assert!(!peer_is_host(1), "the loopback CID");
        assert!(!peer_is_host(0), "the hypervisor");
        assert!(!peer_is_host(3), "a guest's own CID");
        assert!(!peer_is_host(u32::MAX), "any CID");
    }

    #[test]
    fn a_full_pending_set_cuts_loose_the_oldest_and_never_refuses_the_newest() {
        static PORT: Pending = Pending::new(2);
        let (mut first, first_guest) = tcp_pair();
        let (_second, second_guest) = tcp_pair();
        let (_third, third_guest) = tcp_pair();
        let a = PORT.take(&first_guest).unwrap();
        let _b = PORT.take(&second_guest).unwrap();
        let _c = PORT
            .take(&third_guest)
            .expect("the newest is never refused");
        // The oldest sees its connection closed, without sending anything.
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0u8; 1];
        assert!(matches!(first.read(&mut byte), Ok(0) | Err(_)));
        assert_eq!(PORT.open.lock().unwrap().len(), 2);
        // Its place was already given up; dropping the handle changes nothing.
        drop(a);
        assert_eq!(PORT.open.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_peer_cut_loose_cannot_then_be_admitted_and_a_proven_one_is_not_cut() {
        static PORT: Pending = Pending::new(1);
        let (mut first, first_guest) = tcp_pair();
        let (mut second, second_guest) = tcp_pair();
        let (_third, third_guest) = tcp_pair();
        let a = PORT.take(&first_guest).unwrap();
        let b = PORT.take(&second_guest).unwrap();
        assert!(!a.claim(), "the oldest was cut loose");
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(matches!(first.read(&mut [0u8; 1]), Ok(0) | Err(_)));
        assert!(b.claim(), "the newest proves itself");
        let _c = PORT.take(&third_guest).unwrap();
        // The proven peer lost its place but not its connection.
        second
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let err = second.read(&mut [0u8; 1]).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{err}"
        );
    }

    #[test]
    fn dropping_a_place_gives_it_back() {
        static PORT: Pending = Pending::new(2);
        let (_x, x_guest) = tcp_pair();
        let (_y, y_guest) = tcp_pair();
        let a = PORT.take(&x_guest).unwrap();
        let _b = PORT.take(&y_guest).unwrap();
        drop(a);
        assert_eq!(PORT.open.lock().unwrap().len(), 1);
    }

    #[test]
    fn pending_limit_holds_across_threads() {
        static PORT: Pending = Pending::new(MAX_PENDING);
        let peers: Vec<(TcpStream, TcpStream)> = (0..8 * MAX_PENDING).map(|_| tcp_pair()).collect();
        let taken: Vec<Option<Slot>> = std::thread::scope(|s| {
            let handles: Vec<_> = peers
                .chunks(MAX_PENDING)
                .map(|chunk| {
                    s.spawn(|| {
                        chunk
                            .iter()
                            .map(|(_, guest)| PORT.take(guest))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
        assert!(taken.iter().all(Option::is_some));
        assert_eq!(PORT.open.lock().unwrap().len(), MAX_PENDING);
    }

    #[test]
    fn command_line_round_trips_the_token() {
        let mut token = TOKEN;
        token[0] = 0xab;
        token[TOKEN_LEN - 1] = 0x0f;
        let cmdline = format!("root=/dev/vda rw {} quiet", cmdline_arg(&token));
        assert_eq!(from_cmdline(&cmdline), Some(token));
    }

    #[test]
    fn rekey_hands_the_guest_a_new_token_and_waits_for_its_word() {
        let fresh = [9u8; TOKEN_LEN];
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let guest = std::thread::spawn(move || {
            let (kind, payload) = frame::read_frame(&mut guest).unwrap().unwrap();
            assert_eq!(kind, frame::REKEY_REQ);
            let token = rekeyed(&payload).expect("a token");
            frame::write_frame(&mut guest, frame::REKEY_RESP, &[]).unwrap();
            token
        });
        rekey(&mut host, &fresh).unwrap();
        assert_eq!(guest.join().unwrap(), fresh);
    }

    #[test]
    fn rekey_fails_when_the_guest_does_not_know_the_frame() {
        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let guest = std::thread::spawn(move || {
            let _ = frame::read_frame(&mut guest).unwrap();
            frame::write_frame(&mut guest, frame::ERROR, b"unknown message type").unwrap();
        });
        let err = rekey(&mut host, &[9u8; TOKEN_LEN]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        guest.join().unwrap();
    }

    #[test]
    fn only_a_token_sized_payload_rekeys() {
        assert_eq!(rekeyed(&[1u8; TOKEN_LEN]), Some([1u8; TOKEN_LEN]));
        assert_eq!(rekeyed(&[1u8; TOKEN_LEN - 1]), None);
        assert_eq!(rekeyed(&[1u8; TOKEN_LEN + 1]), None);
        assert_eq!(rekeyed(&[]), None);
    }

    #[test]
    fn a_command_line_takes_the_new_token_in_place_of_the_old() {
        let fresh = [0xee; TOKEN_LEN];
        let old = format!("root=/dev/vda {} quiet", cmdline_arg(&TOKEN));
        let new = with_token(&old, &fresh);
        assert_eq!(from_cmdline(&new), Some(fresh));
        assert_eq!(new.matches("hanzo.token").count(), 1);
        assert!(new.starts_with("root=/dev/vda ") && new.contains(" quiet"));
        assert_eq!(
            from_cmdline(&with_token("root=/dev/vda", &fresh)),
            Some(fresh)
        );
    }

    #[test]
    fn redaction_hides_the_token_wherever_a_line_carries_it() {
        let arg = cmdline_arg(&TOKEN);
        let line = format!("[    0.000000] Kernel command line: root=/dev/vda {arg} quiet\n");
        let shown = String::from_utf8(redact(line.as_bytes())).unwrap();
        assert_eq!(
            shown,
            "[    0.000000] Kernel command line: root=/dev/vda hanzo.token=<hidden> quiet\n"
        );
        let twice = format!("{arg} {arg}");
        assert_eq!(
            redact(twice.as_bytes()),
            b"hanzo.token=<hidden> hanzo.token=<hidden>"
        );
        assert_eq!(redact(b"nothing to hide"), b"nothing to hide");
        assert_eq!(redact(b"hanzo.token="), b"hanzo.token=<hidden>");
    }

    #[test]
    fn command_line_without_a_valid_token_yields_none() {
        assert_eq!(from_cmdline("root=/dev/vda rw quiet"), None);
        assert_eq!(from_cmdline("hanzo.token="), None);
        assert_eq!(from_cmdline("hanzo.token=abcd"), None);
        assert_eq!(
            from_cmdline(&format!("hanzo.token={}", "zz".repeat(TOKEN_LEN))),
            None
        );
        assert_eq!(
            from_cmdline(&format!("x.hanzo.token={}", "00".repeat(TOKEN_LEN))),
            None
        );
    }

    #[test]
    fn comparison_sees_every_byte() {
        for i in 0..TOKEN_LEN {
            let mut other = TOKEN;
            other[i] ^= 0x80;
            assert!(!same(&TOKEN, &other));
        }
        assert!(same(&TOKEN, &TOKEN));
    }
}
