//! One control stream per operation. Once any request bytes may have reached
//! the guest, only read-only operations may retry an ambiguous disconnect.
use super::*;
use std::sync::OnceLock;

#[derive(Default)]
pub(super) struct Mounts {
    requests: Vec<MountRequest>,
    outcome: OnceLock<Result<(), String>>,
}

impl Mounts {
    pub(super) fn new(requests: Vec<MountRequest>) -> Self {
        Self {
            requests,
            outcome: OnceLock::new(),
        }
    }

    pub(super) fn ready(&self) -> bool {
        self.requests.is_empty() || matches!(self.outcome.get(), Some(Ok(())))
    }

    pub(super) fn prepare(&self, stream: &TcpStream) -> Result<()> {
        self.initialize(|requests| {
            // Bound blocked I/O while concurrent operations wait for the one
            // initialization result. A failed stream is never recycled.
            let timeout = Some(Sandbox::REACHABLE);
            stream.set_read_timeout(timeout)?;
            stream.set_write_timeout(timeout)?;
            send_mounts(requests, &mut &*stream, &mut &*stream)?;
            stream.set_write_timeout(None)?;
            stream.set_read_timeout(None)?;
            Ok(())
        })
    }

    fn initialize(&self, submit: impl FnOnce(&[MountRequest]) -> Result<()>) -> Result<()> {
        if self.ready() {
            return Ok(());
        }
        // A partial batch or lost acknowledgement has unknown guest state.
        // Never apply a second overlay, nor treat a drained queue as success.
        let result = self
            .outcome
            .get_or_init(|| submit(&self.requests).map_err(|err| format!("{err:#}")));
        if let Err(reason) = result {
            bail!("guest mount initialization failed; recreate sandbox: {reason}");
        }
        Ok(())
    }
}

fn send_mounts(
    requests: &[MountRequest],
    writer: &mut impl Write,
    reader: &mut impl Read,
) -> Result<()> {
    for req in requests {
        frame::send_bin(writer, frame::MOUNT_REQ, req).context("sending mount request")?;
        let (kind, payload) = frame::read_frame(reader)
            .context("reading mount response")?
            .context("guest closed connection during mount init")?;
        if kind != frame::MOUNT_RESP {
            bail!("unexpected mount response type 0x{kind:02x}");
        }
        let resp = MountResponse::from_bin_bytes(&payload).context("parsing mount response")?;
        if resp.tag != req.tag {
            bail!("guest mount acknowledgement tag mismatch");
        }
        if !resp.ok {
            bail!(
                "mount failed: {} -> {}: {}",
                req.tag,
                req.guest_path,
                resp.error.unwrap_or_else(|| "unknown error".into())
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Retry {
    ReadOnly,
    Never,
}

pub(super) fn request<S, T>(
    stream: S,
    pooled: bool,
    retry: Retry,
    fresh: impl FnOnce() -> Result<S>,
    mut op: impl FnMut(&S) -> Result<T>,
) -> Result<(S, T)> {
    match op(&stream) {
        Ok(value) => Ok((stream, value)),
        Err(err) if pooled && retry == Retry::ReadOnly && is_stale_vsock_io(&err) => {
            drop(stream);
            let stream = fresh()?;
            let value = op(&stream)?;
            Ok((stream, value))
        }
        Err(err) => Err(err),
    }
}

pub(super) fn exec_once(
    request: &[u8],
    writer: &mut impl Write,
    reader: impl Read,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(i32, bool)> {
    writer
        .write_all(request)
        .and_then(|()| writer.flush())
        .context("sending exec request")?;
    let mut reader = BufReader::with_capacity(64 * 1024, reader);
    let mut payload = Vec::with_capacity(8192);
    loop {
        match frame::read_zap_frame_into(&mut reader, frame::MAX_FRAME, &mut payload)
            .context("reading vsock response")?
        {
            Some((frame::STDOUT, _, _)) => stdout.write_all(&payload)?,
            Some((frame::STDERR, _, _)) => stderr.write_all(&payload)?,
            Some((frame::EXIT, flags, _)) => {
                if payload.len() != 4 {
                    bail!("invalid guest exit payload");
                }
                let code = frame::parse_exit_code(&payload).context("missing guest exit code")?;
                return Ok((
                    code,
                    flags & frame::EXIT_FLAG_KEEPALIVE != 0 && reader.buffer().is_empty(),
                ));
            }
            Some((frame::ERROR, _, _)) => {
                write!(stderr, "guest error: {}", String::from_utf8_lossy(&payload))?;
                return Ok((1, false));
            }
            Some((other, _, _)) => bail!("unexpected exec response type 0x{other:02x}"),
            None => bail!("guest disconnected before EXIT; command outcome unknown"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};
    use std::sync::mpsc;

    fn pair() -> Mounts {
        Mounts::new(
            ["a", "b"]
                .into_iter()
                .map(|tag| MountRequest {
                    tag: tag.into(),
                    guest_path: format!("/{tag}"),
                    read_only: true,
                })
                .collect(),
        )
    }

    fn ack(kind: u8, tag: &str, ok: bool) -> Vec<u8> {
        let mut bytes = vec![];
        frame::send_bin(
            &mut bytes,
            kind,
            &MountResponse {
                tag: tag.into(),
                ok,
                error: None,
            },
        )
        .unwrap();
        bytes
    }

    #[test]
    fn concurrent_callers_share_the_whole_mount_outcome() {
        for success in [true, false] {
            let mounts = pair();
            let (started, entered) = mpsc::sync_channel(0);
            let (release, wait) = mpsc::sync_channel(0);
            let (attempt, attempted) = mpsc::sync_channel(0);
            let (finished, done) = mpsc::sync_channel(1);
            std::thread::scope(|scope| {
                let mount_ref = &mounts;
                let first = scope.spawn(move || {
                    mount_ref.initialize(|requests| {
                        assert_eq!(requests.len(), 2);
                        started.send(()).unwrap();
                        wait.recv_timeout(Duration::from_secs(3)).unwrap();
                        if !success {
                            bail!("lost final acknowledgement")
                        }
                        Ok(())
                    })
                });
                entered.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(!mounts.ready());
                let second = scope.spawn(|| {
                    attempt.send(()).unwrap();
                    let outcome = mounts.initialize(|_| panic!("second caller repeated the batch"));
                    finished.send(outcome.is_ok()).unwrap();
                });
                attempted.recv_timeout(Duration::from_secs(3)).unwrap();
                let early = done.recv_timeout(Duration::from_millis(40));
                release.send(()).unwrap();
                assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
                assert_eq!(first.join().unwrap().is_ok(), success);
                second.join().unwrap();
                assert_eq!(done.recv().unwrap(), success);
            });
            assert_eq!(mounts.ready(), success);
            assert_eq!(
                mounts.initialize(|_| panic!("replayed batch")).is_ok(),
                success
            );
        }
    }

    #[test]
    fn validate_every_ack_and_latch_ambiguous_partial_mounts() {
        for last in [
            vec![],
            ack(frame::MOUNT_RESP, "a", true),
            ack(frame::FS_OK_RESP, "b", true),
            ack(frame::MOUNT_RESP, "b", false),
            ack(frame::MOUNT_RESP, "b", true),
        ] {
            let good = last == ack(frame::MOUNT_RESP, "b", true);
            let batch = pair();
            let responses = [ack(frame::MOUNT_RESP, "a", true), last].concat();
            let mut sent = vec![];
            let result =
                batch.initialize(|reqs| send_mounts(reqs, &mut sent, &mut responses.as_slice()));
            assert_eq!(result.is_ok(), good);
            let mut wire = sent.as_slice();
            for expected in ["a", "b"] {
                let (kind, payload) = frame::read_frame(&mut wire).unwrap().unwrap();
                assert_eq!(kind, frame::MOUNT_REQ);
                assert_eq!(
                    MountRequest::from_bin_bytes(&payload).unwrap().tag,
                    expected
                );
            }
            assert!(wire.is_empty());
            assert_eq!(
                batch.initialize(|_| panic!("ambiguous replay")).is_ok(),
                good
            );
        }
    }

    #[test]
    fn one_fresh_retry_only_for_stale_pooled_reads() {
        for (pooled, retry, error, reconnect) in [
            (true, Retry::Never, ErrorKind::UnexpectedEof, false),
            (true, Retry::Never, ErrorKind::BrokenPipe, false),
            (false, Retry::ReadOnly, ErrorKind::ConnectionReset, false),
            (true, Retry::ReadOnly, ErrorKind::InvalidData, false),
            (true, Retry::ReadOnly, ErrorKind::ConnectionReset, true),
        ] {
            let mut calls = vec![];
            let result = request(
                1,
                pooled,
                retry,
                || Ok(2),
                |&stream| {
                    calls.push(stream);
                    if stream == 1 {
                        return Err(Error::from(error).into());
                    }
                    Ok(42)
                },
            );
            assert_eq!(result.is_ok(), reconnect);
            assert_eq!(calls, if reconnect { vec![1, 2] } else { vec![1] });
        }
        let mut calls = 0;
        let failed: Result<_> = request(
            1,
            true,
            Retry::ReadOnly,
            || Ok(2),
            |_| {
                calls += 1;
                Err::<(), _>(Error::from(ErrorKind::UnexpectedEof).into())
            },
        );
        assert!(failed.is_err());
        assert_eq!(calls, 2);
    }

    #[test]
    fn exec_never_replays_and_requires_a_valid_terminal_frame() {
        let mut req = vec![];
        frame::write_frame(&mut req, frame::EXEC_REQ, b"request").unwrap();
        for code in [0, 1, i32::MIN] {
            let mut reply = vec![];
            frame::write_frame(&mut reply, frame::STDOUT, b"stdout").unwrap();
            frame::write_frame(&mut reply, frame::STDERR, b"stderr").unwrap();
            frame::write_zap_frame(
                &mut reply,
                frame::EXIT,
                frame::EXIT_FLAG_KEEPALIVE,
                0,
                &frame::exit_payload(code),
            )
            .unwrap();
            let mut sent = vec![];
            let mut out = vec![];
            let mut err = vec![];
            assert_eq!(
                exec_once(&req, &mut sent, reply.as_slice(), &mut out, &mut err).unwrap(),
                (code, true)
            );
            assert_eq!(sent, req);
            assert_eq!(out, b"stdout");
            assert_eq!(err, b"stderr");
        }
        for frame_kind in [
            None,
            Some(frame::EXIT),
            Some(frame::STDOUT),
            Some(frame::FS_OK_RESP),
        ] {
            let mut reply = vec![];
            if let Some(kind) = frame_kind {
                frame::write_frame(&mut reply, kind, b"bad").unwrap();
            }
            let mut sent = vec![];
            assert!(
                exec_once(&req, &mut sent, reply.as_slice(), &mut vec![], &mut vec![]).is_err()
            );
            assert_eq!(sent, req);
        }
    }
}
