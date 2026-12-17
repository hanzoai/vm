//! Who may talk to a guest.
//!
//! The control port (1024) and the forward port (1025) answer any process on
//! the host that can open an AF_VSOCK socket, and on Linux that is every user.
//! So each run has a random 256-bit token. The host hands it to the guest on
//! the kernel command line, which only the VMM process sees, and the guest
//! serves a connection only after the first frame on it carries the token.
//! The guest answers with `AUTH_RESP`; a guest that never does is one that
//! does not check, and the host refuses to talk to it.
//!
//! Two limits keep the check itself from being the way in. Only the host
//! (CID 2) is served, so a process inside the guest, which also knows the
//! token from `/proc/cmdline`, is dropped at accept. And a peer that has not
//! yet proved anything holds one of a few slots for one fixed time, so a
//! flood of silent connections cannot exhaust the guest's threads.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::frame::{self, AUTH_REQ, AUTH_RESP};

pub const TOKEN_LEN: usize = 32;

/// The generation of guest authentication. The guest binary carries it and
/// logs it at boot; the image build looks for it in the binary and stamps the
/// image with it, and the host boots only disks carrying that stamp. Change it
/// when a guest from before the change must stop being booted.
pub const GUEST_AUTH: &str = "hanzo-vm-guest-auth/1";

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
/// accept it. Any other answer, including none, is an error.
pub fn authenticate(stream: &mut (impl Read + Write), token: &Token) -> io::Result<()> {
    frame::write_frame(stream, AUTH_REQ, token)?;
    match frame::read_frame(stream) {
        Ok(Some((AUTH_RESP, payload))) if payload.is_empty() => Ok(()),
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
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "guest refused the run token",
        )),
    }
}

/// Guest side: consume the first frame and say whether it carried `token`.
/// Nothing but an `AUTH_REQ` frame of exactly the token's size is read, so a
/// stranger cannot make the guest buffer more than that, and a guest that was
/// booted without a token admits nobody.
pub fn serve(stream: &mut (impl Read + Write), token: Option<&Token>) -> bool {
    let mut head = [0u8; 5];
    if stream.read_exact(&mut head).is_err() || head != [0, 0, 0, TOKEN_LEN as u8 + 1, AUTH_REQ] {
        return false;
    }
    let mut offered = [0u8; TOKEN_LEN];
    if stream.read_exact(&mut offered).is_err() {
        return false;
    }
    match token {
        Some(token) if same(&offered, token) => frame::write_frame(stream, AUTH_RESP, &[]).is_ok(),
        _ => false,
    }
}

/// `serve` with one deadline for the whole exchange. Each read gets only the
/// time that is left, so a peer that sends a byte at a time is dropped when
/// `wait` is over, not when it stops. The stream's timeouts are cleared again
/// before it returns.
pub fn serve_within(stream: &mut TcpStream, token: Option<&Token>, wait: Duration) -> bool {
    let mut bounded = Bounded {
        stream,
        until: Instant::now() + wait,
    };
    let admitted = serve(&mut bounded, token);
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

/// How many peers on one port have connected and not yet proved the token.
pub struct Pending {
    open: AtomicUsize,
    limit: usize,
}

/// One place among the pending ones. Dropping it gives the place back.
pub struct Slot(&'static AtomicUsize);

impl Pending {
    pub const fn new(limit: usize) -> Self {
        Self {
            open: AtomicUsize::new(0),
            limit,
        }
    }

    /// A place for one more unproven peer, or `None` when they are all taken.
    pub fn take(&'static self) -> Option<Slot> {
        #[allow(deprecated)]
        self.open
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.limit).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(&self.open))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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
            let served = s.spawn(move || serve(&mut guest, guest_token.as_ref()));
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
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn missing_token_is_refused() {
        // A client that skips authentication and goes straight to a request.
        let (admitted, outcome) = exchange(Some(TOKEN), |s| {
            frame::write_frame(s, frame::EXEC_REQ, br#"{"argv":["id"]}"#)?;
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
            serve_within(&mut guest, Some(&TOKEN), Duration::from_secs(5))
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
            let frame = [0, 0, 0, TOKEN_LEN as u8 + 1, AUTH_REQ];
            for byte in frame.iter().chain(&TOKEN) {
                if peer.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
        let start = Instant::now();
        assert!(!serve_within(&mut guest, Some(&TOKEN), wait));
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
            Duration::from_millis(200)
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
    fn pending_places_run_out_and_come_back() {
        static PORT: Pending = Pending::new(2);
        let a = PORT.take().unwrap();
        let _b = PORT.take().unwrap();
        assert!(PORT.take().is_none());
        drop(a);
        let _c = PORT.take().expect("a place was given back");
        assert!(PORT.take().is_none());
    }

    #[test]
    fn pending_limit_holds_across_threads() {
        static PORT: Pending = Pending::new(MAX_PENDING);
        let taken: Vec<Slot> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        (0..MAX_PENDING)
                            .filter_map(|_| PORT.take())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect()
        });
        assert_eq!(taken.len(), MAX_PENDING);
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
