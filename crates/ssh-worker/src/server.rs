//! Ephemeral idle-timeout server loop and startup credential-environment scrubbing.
//!
//! Ensures `ssh-worker` microVMs retain zero host/KMS/DB credentials in process
//! environment and exit cleanly after `--idle-timeout` (default 30s) with zero
//! persistent disk state.

#![forbid(unsafe_code)]

use std::io;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ssh::{serve_ssh_connection, SshWorkerConfig};

/// Default idle timeout before an on-demand `ssh-worker` exits cleanly.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum concurrent SSH connections per `ssh-worker` microVM.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Remove all inherited environment variables after CLI configuration has been loaded
/// so zero host, KMS, database, or IAM private-key credentials remain in process env.
pub fn scrub_process_env() {
    let keys: Vec<std::ffi::OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for k in keys {
        std::env::remove_var(k);
    }
}

/// Tracks active sessions and last activity timestamp for deterministic idle shutdown.
pub struct IdleTracker {
    origin: Instant,
    idle_timeout: Duration,
    active: AtomicUsize,
    last_activity_ms: AtomicU64,
}

impl IdleTracker {
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            origin: Instant::now(),
            idle_timeout,
            active: AtomicUsize::new(0),
            last_activity_ms: AtomicU64::new(0),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub fn touch(&self) {
        let elapsed_ms = self.origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        self.last_activity_ms.store(elapsed_ms, Ordering::Release);
    }

    pub fn try_acquire(&self, max_connections: usize) -> Option<SessionGuard<'_>> {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= max_connections {
                return None;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.touch();
                    return Some(SessionGuard { tracker: self });
                }
                Err(next) => cur = next,
            }
        }
    }

    pub fn is_idle_expired(&self) -> bool {
        if self.active.load(Ordering::Acquire) > 0 {
            return false;
        }
        let now_ms = self.origin.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms)) >= self.idle_timeout
    }
}

pub struct SessionGuard<'a> {
    tracker: &'a IdleTracker,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.tracker.touch();
        self.tracker.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serve SSH connections on a TCP listener until `idle_timeout` elapses with zero
/// active sessions, `single_shot` completes, or `stop` is signaled.
pub fn serve_tcp_with_idle_timeout(
    listener: TcpListener,
    cfg: Arc<SshWorkerConfig>,
    idle_timeout: Duration,
    max_connections: usize,
    single_shot: bool,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let tracker = Arc::new(IdleTracker::new(idle_timeout));
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let poll_interval = Duration::from_millis(25).min(idle_timeout.max(Duration::from_millis(1)));

    loop {
        if stop.load(Ordering::Acquire) || tracker.is_idle_expired() {
            break;
        }

        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                if tracker.active_count() >= max_connections {
                    drop(stream);
                    continue;
                }
                if single_shot {
                    let _guard = tracker.try_acquire(max_connections);
                    if let Ok(reader) = stream.try_clone() {
                        let _ = serve_ssh_connection(reader, stream, &cfg);
                    }
                    break;
                }

                let cfg_clone = Arc::clone(&cfg);
                let tracker_clone = Arc::clone(&tracker);
                let handle = std::thread::Builder::new()
                    .name("ssh-worker-conn".into())
                    .spawn(move || {
                        let Some(_guard) = tracker_clone.try_acquire(max_connections) else {
                            return;
                        };
                        if let Ok(reader) = stream.try_clone() {
                            let _ = serve_ssh_connection(reader, stream, &cfg_clone);
                        }
                    })?;
                handles.push(handle);
                handles.retain(|h| !h.is_finished());
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(poll_interval);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Serve SSH connections on a Unix domain socket listener with idle shutdown.
#[cfg(unix)]
pub fn serve_unix_with_idle_timeout(
    listener: std::os::unix::net::UnixListener,
    cfg: Arc<SshWorkerConfig>,
    idle_timeout: Duration,
    max_connections: usize,
    single_shot: bool,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let tracker = Arc::new(IdleTracker::new(idle_timeout));
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let poll_interval = Duration::from_millis(25).min(idle_timeout.max(Duration::from_millis(1)));

    loop {
        if stop.load(Ordering::Acquire) || tracker.is_idle_expired() {
            break;
        }

        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                if tracker.active_count() >= max_connections {
                    drop(stream);
                    continue;
                }
                if single_shot {
                    let _guard = tracker.try_acquire(max_connections);
                    if let Ok(reader) = stream.try_clone() {
                        let _ = serve_ssh_connection(reader, stream, &cfg);
                    }
                    break;
                }

                let cfg_clone = Arc::clone(&cfg);
                let tracker_clone = Arc::clone(&tracker);
                let handle = std::thread::Builder::new()
                    .name("ssh-worker-unix-conn".into())
                    .spawn(move || {
                        let Some(_guard) = tracker_clone.try_acquire(max_connections) else {
                            return;
                        };
                        if let Ok(reader) = stream.try_clone() {
                            let _ = serve_ssh_connection(reader, stream, &cfg_clone);
                        }
                    })?;
                handles.push(handle);
                handles.retain(|h| !h.is_finished());
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(poll_interval);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Serve SSH connections on a Linux `AF_VSOCK` listener with idle shutdown and concurrency cap.
#[cfg(target_os = "linux")]
pub fn serve_vsock_with_idle_timeout(
    listener: git_worker::vsock::linux_vsock::VsockListener,
    cfg: Arc<SshWorkerConfig>,
    idle_timeout: Duration,
    max_connections: usize,
    single_shot: bool,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let tracker = Arc::new(IdleTracker::new(idle_timeout));
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let poll_interval = Duration::from_millis(25).min(idle_timeout.max(Duration::from_millis(1)));

    loop {
        if stop.load(Ordering::Acquire) || tracker.is_idle_expired() {
            break;
        }

        match listener.accept() {
            Ok((stream, _peer_cid)) => {
                let _ = stream.set_nonblocking(false);
                if tracker.active_count() >= max_connections {
                    drop(stream);
                    continue;
                }
                if single_shot {
                    let _guard = tracker.try_acquire(max_connections);
                    if let Ok(reader) = stream.try_clone() {
                        let _ = serve_ssh_connection(reader, stream, &cfg);
                    }
                    break;
                }

                let cfg_clone = Arc::clone(&cfg);
                let tracker_clone = Arc::clone(&tracker);
                let handle = std::thread::Builder::new()
                    .name("ssh-worker-vsock".into())
                    .spawn(move || {
                        let Some(_guard) = tracker_clone.try_acquire(max_connections) else {
                            return;
                        };
                        if let Ok(reader) = stream.try_clone() {
                            let _ = serve_ssh_connection(reader, stream, &cfg_clone);
                        }
                    })?;
                handles.push(handle);
                handles.retain(|h| !h.is_finished());
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(poll_interval);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{IamCertVerifier, VerifiedIdentity};
    use crate::command::ParsedGitCommand;
    use crate::ssh::HostKey;
    use crate::zap::{AuthGrant, Authorizer, PackDispatcher};
    use std::io::{Read, Write};

    struct DenyAuthorizer;
    impl Authorizer for DenyAuthorizer {
        fn authorize(
            &self,
            _: &VerifiedIdentity,
            _: &ParsedGitCommand,
        ) -> Result<AuthGrant, String> {
            Err("denied".to_string())
        }
    }

    struct NoopDispatcher;
    impl PackDispatcher for NoopDispatcher {
        fn dispatch(
            &self,
            _: &ParsedGitCommand,
            _: &AuthGrant,
            _: &str,
            _: Box<dyn Read + Send>,
            _: &mut dyn Write,
            _: &mut dyn Write,
        ) -> io::Result<i32> {
            Ok(0)
        }
    }

    #[test]
    fn tcp_server_exits_cleanly_on_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
        let cfg = Arc::new(SshWorkerConfig {
            host_key: Arc::new(HostKey::generate_ed25519().unwrap()),
            cert_verifier: Arc::new(IamCertVerifier::new(Vec::new())),
            authorizer: Arc::new(DenyAuthorizer),
            dispatcher: Arc::new(NoopDispatcher),
            clock: SshWorkerConfig::system_clock(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        serve_tcp_with_idle_timeout(
            listener,
            cfg,
            Duration::from_millis(60),
            DEFAULT_MAX_CONNECTIONS,
            false,
            stop,
        )
        .expect("idle shutdown ok");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(55),
            "exited too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "idle timeout stalled: {elapsed:?}"
        );
    }

    #[test]
    fn idle_tracker_blocks_expiry_while_session_active() {
        let tracker = IdleTracker::new(Duration::from_millis(20));
        let guard = tracker.try_acquire(1).expect("acquire");
        assert!(tracker.try_acquire(1).is_none());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!tracker.is_idle_expired());
        drop(guard);
        assert!(!tracker.is_idle_expired());
        std::thread::sleep(Duration::from_millis(30));
        assert!(tracker.is_idle_expired());
    }
}
