//! Stopping on a signal.
//!
//! SIGTERM or SIGINT asks the guest's command to finish, gives it
//! `--stop-timeout` seconds, and then lets the VM be stopped cleanly with its
//! disks flushed. [`step`] is that policy as a pure function of what has
//! happened; [`drive`] runs it against real events; [`Watch`] turns the
//! signals into events.
//!
//! The exit status is the supervisor's answer to "did it stop by itself": 0
//! when the command ended within the timeout after being asked to, 143
//! (128 + SIGTERM) when it had to be left behind, and the command's own
//! status when nobody asked.

use std::io::{ErrorKind, Read};
use std::os::unix::io::{IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// The status of a run whose command was asked to stop and did not.
pub(crate) const STATUS: i32 = 128 + libc::SIGTERM;

/// The signals that ask a run to stop.
const SIGNALS: [libc::c_int; 2] = [libc::SIGTERM, libc::SIGINT];

/// What the VM's teardown is given past the command's own timeout, in each of
/// its two parts: the guest's `sync`, and then the VM's stop and the host's
/// flush of the disks it leaves.
pub(crate) const GRACE: Duration = Duration::from_secs(30);

/// A stop request, as an event for whoever supervises the command.
pub(crate) struct Signal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Nobody has asked for a stop.
    Live,
    /// The command was told to terminate and has until the instant.
    Draining(Instant),
    /// The command ended. `signalled` says whether it was asked to.
    Exited { signalled: bool },
    /// The deadline passed, or a second request cut the wait short: the
    /// command is left behind.
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Signal,
    Exited,
    /// The time the phase asked to wait for has passed.
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Nothing,
    /// Ask the command to finish.
    Terminate,
    /// Stop waiting for it.
    Abandon,
}

impl Phase {
    /// Nothing more will happen: the command is gone or given up on.
    pub(crate) fn over(self) -> bool {
        matches!(self, Phase::Exited { .. } | Phase::Abandoned)
    }

    /// How long the next event can be waited for; `None` is as long as it takes.
    pub(crate) fn wait(self, now: Instant) -> Option<Duration> {
        match self {
            Phase::Draining(deadline) => Some(deadline.saturating_duration_since(now)),
            _ => None,
        }
    }

    /// The status to exit with, given the command's own when it has one.
    ///
    /// A command asked to stop that ends the way a stopped command does, with
    /// success or SIGTERM's own 143, stopped as asked: 0. One that ends with
    /// any other status, a command killed outright (137) among them, went
    /// wrong on its way out, and says so.
    pub(crate) fn status(self, code: i32) -> i32 {
        match self {
            Phase::Live | Phase::Exited { signalled: false } => code,
            Phase::Exited { signalled: true } if matches!(code, 0 | STATUS) => 0,
            Phase::Exited { signalled: true } => code,
            Phase::Draining(_) | Phase::Abandoned => STATUS,
        }
    }
}

/// `timeout` from `now`; one the clock cannot hold is as good as none.
fn deadline(now: Instant, timeout: Duration) -> Instant {
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(u32::MAX.into()))
}

/// What happens to `phase` on `event`, and what to do about it.
///
/// A second request while draining means stop waiting. A command that ends
/// after the deadline but before anyone noticed still ended by itself.
pub(crate) fn step(phase: Phase, event: Event, now: Instant, timeout: Duration) -> (Phase, Action) {
    match (phase, event) {
        (Phase::Live, Event::Signal) => {
            (Phase::Draining(deadline(now, timeout)), Action::Terminate)
        }
        (Phase::Live, Event::Exited) => (Phase::Exited { signalled: false }, Action::Nothing),
        (Phase::Draining(_), Event::Exited) => (Phase::Exited { signalled: true }, Action::Nothing),
        (Phase::Draining(_), Event::Signal) => (Phase::Abandoned, Action::Abandon),
        (Phase::Draining(deadline), Event::Tick) if now >= deadline => {
            (Phase::Abandoned, Action::Abandon)
        }
        (phase, _) => (phase, Action::Nothing),
    }
}

/// Run `step` on the events `next` yields until the phase is over, handing
/// each action to `act`. `next` is told how long it may wait and returns
/// [`Event::Tick`] when that time passes with nothing to report.
pub(crate) fn drive(
    mut phase: Phase,
    timeout: Duration,
    mut next: impl FnMut(Option<Duration>) -> Event,
    mut act: impl FnMut(Action),
) -> Phase {
    while !phase.over() {
        let event = next(phase.wait(Instant::now()));
        let (to, action) = step(phase, event, Instant::now(), timeout);
        phase = to;
        if action != Action::Nothing {
            act(action);
        }
    }
    phase
}

type Sink = Box<dyn Fn() -> bool + Send>;
type Undo = Box<dyn Fn() + Send>;

#[derive(Default)]
struct Shared {
    /// Where stop requests go once a run is supervising.
    sink: Mutex<Option<Sink>>,
    /// What to undo if a stop request ends the process before that.
    early: Mutex<Vec<Undo>>,
}

/// The signals that stop a run, taken by handlers that only write a byte.
///
/// A handler does the one thing a signal handler may: write the signal's
/// number to a pipe, which a thread of its own reads. Nothing is blocked, so
/// no thread's mask is passed on to the VMM, the file servers and every other
/// process this one starts, and handlers do not survive `exec`. A vCPU in
/// `KVM_RUN` that happens to take the signal sees `EINTR` and goes round
/// again, as it does for the signal that stops it. Install it before the VM
/// starts. Until a run is [forwarded](Self::forward) a signal ends the
/// process as it always did, after the [`early`](Self::early) undoes have
/// run; once it is, a run that has not finished `--stop-timeout` plus two
/// [`GRACE`]s after the first request is ended the same way; and once the run
/// is over, while the VM is stopped and its disks flushed, further requests
/// are taken and ignored.
pub(crate) struct Watch {
    timeout: Duration,
    shared: Arc<Shared>,
}

impl Watch {
    pub(crate) fn install(timeout: Duration) -> Result<Watch> {
        let (reader, writer) = UnixStream::pair().context("open the stop signal pipe")?;
        writer
            .set_nonblocking(true)
            .context("open the stop signal pipe")?;
        take(&SIGNALS, writer.into_raw_fd()).context("take the stop signals")?;
        let shared: Arc<Shared> = Arc::default();
        let waiting = shared.clone();
        let window = timeout.saturating_add(GRACE * 2);
        std::thread::Builder::new()
            .name("hanzo-vm-signals".into())
            .spawn(move || serve(reader, &waiting, window, |signal| die(signal)))
            .context("start the stop signal thread")?;
        Ok(Watch { timeout, shared })
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Run `undo` if a stop request arrives before the run is forwarded: the
    /// instance directory and the VM that were started are not left behind
    /// by the process ending. Undoes run newest first.
    pub(crate) fn early(&self, undo: impl Fn() + Send + 'static) {
        self.shared.early.lock().unwrap().push(Box::new(undo));
    }

    /// Deliver every stop request from now on to `tx`, as `T::from(Signal)`.
    /// The run now answers for its own cleanup, so the early undoes are dropped.
    pub(crate) fn forward<T: From<Signal> + Send + 'static>(&self, tx: Sender<T>) {
        *self.shared.sink.lock().unwrap() =
            Some(Box::new(move || tx.send(T::from(Signal)).is_ok()));
        self.shared.early.lock().unwrap().clear();
    }
}

/// The write end of the pipe the handlers report to; -1 before [`take`].
static PIPE: AtomicI32 = AtomicI32::new(-1);

#[cfg(any(target_os = "linux", target_os = "android"))]
use libc::__errno_location as errno;
#[cfg(target_os = "macos")]
use libc::__error as errno;

/// The handler: one byte, the signal's number, into the pipe. A full pipe
/// already holds a request, so a failed write loses nothing. `errno` is put
/// back, since the handler may have interrupted code that is about to read it.
extern "C" fn report(signal: libc::c_int) {
    // SAFETY: an atomic load, `write` and this thread's own `errno` are all
    // that is touched, and all of them are safe in a signal handler.
    unsafe {
        let saved = *errno();
        let pipe = PIPE.load(Ordering::Relaxed);
        if pipe >= 0 {
            let byte = signal as u8;
            libc::write(pipe, (&byte as *const u8).cast(), 1);
        }
        *errno() = saved;
    }
}

/// Handle each of `signals` by [`report`]ing it to `pipe`. The handler restarts
/// the system calls it interrupts and is reset by `exec`.
fn take(signals: &[libc::c_int], pipe: RawFd) -> std::io::Result<()> {
    PIPE.store(pipe, Ordering::SeqCst);
    for &signal in signals {
        // SAFETY: the action is zeroed and then given a handler, flags and an
        // empty mask before `sigaction` reads it.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = report as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Read the requests `report` writes and hand each to the sink. With no sink
/// yet, run the early undoes and then `end` the process. A request that the
/// sink took starts a clock of `window`; a run still going when it runs out is
/// ended the same way, once.
fn serve(mut pipe: UnixStream, shared: &Shared, window: Duration, end: impl Fn(libc::c_int)) {
    let mut due: Option<Instant> = None;
    loop {
        let wait = due.map(|at| {
            at.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        });
        if pipe.set_read_timeout(wait).is_err() {
            return;
        }
        let mut byte = [0u8; 1];
        match pipe.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => match &*shared.sink.lock().unwrap() {
                Some(send) => {
                    send();
                    due.get_or_insert_with(|| deadline(Instant::now(), window));
                }
                None => {
                    for undo in shared.early.lock().unwrap().iter().rev() {
                        undo();
                    }
                    end(libc::c_int::from(byte[0]));
                }
            },
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                due = None;
                end(libc::SIGTERM);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// End the process as `signal` would have if nothing had taken it.
fn die(signal: libc::c_int) -> ! {
    // SAFETY: restoring the default action and raising the signal is how a
    // process takes a signal's default effect (nothing is blocked); `_exit` is
    // only reached if that somehow did not end it.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
        libc::_exit(128 + signal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const SECS: Duration = Duration::from_secs(60);

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn a_signal_starts_the_clock_and_asks_the_command_to_finish() {
        let now = Instant::now();
        let (phase, action) = step(Phase::Live, Event::Signal, now, SECS);
        assert_eq!(phase, Phase::Draining(at(now, 60)));
        assert_eq!(action, Action::Terminate);
        assert_eq!(phase.wait(at(now, 10)), Some(Duration::from_secs(50)));
    }

    #[test]
    fn nothing_but_a_signal_disturbs_a_live_run() {
        let now = Instant::now();
        assert_eq!(
            step(Phase::Live, Event::Tick, now, SECS),
            (Phase::Live, Action::Nothing)
        );
        assert_eq!(
            step(Phase::Live, Event::Exited, now, SECS),
            (Phase::Exited { signalled: false }, Action::Nothing)
        );
        assert_eq!(Phase::Live.wait(now), None);
    }

    #[test]
    fn a_command_that_ends_inside_the_timeout_ended_by_itself() {
        let now = Instant::now();
        let draining = Phase::Draining(at(now, 60));
        let (phase, action) = step(draining, Event::Exited, at(now, 5), SECS);
        assert_eq!(phase, Phase::Exited { signalled: true });
        assert_eq!(action, Action::Nothing);
        assert!(phase.over());
        // Even one that ended while the deadline was passing.
        let (phase, _) = step(draining, Event::Exited, at(now, 61), SECS);
        assert_eq!(phase, Phase::Exited { signalled: true });
    }

    #[test]
    fn a_command_still_running_at_the_deadline_is_left_behind() {
        let now = Instant::now();
        let draining = Phase::Draining(at(now, 60));
        assert_eq!(
            step(draining, Event::Tick, at(now, 59), SECS),
            (draining, Action::Nothing)
        );
        assert_eq!(
            step(draining, Event::Tick, at(now, 60), SECS),
            (Phase::Abandoned, Action::Abandon)
        );
        assert!(Phase::Abandoned.over());
    }

    #[test]
    fn a_second_request_cuts_the_wait_short() {
        let now = Instant::now();
        let draining = Phase::Draining(at(now, 60));
        assert_eq!(
            step(draining, Event::Signal, at(now, 1), SECS),
            (Phase::Abandoned, Action::Abandon)
        );
    }

    #[test]
    fn a_zero_timeout_abandons_at_the_first_tick() {
        let now = Instant::now();
        let (draining, _) = step(Phase::Live, Event::Signal, now, Duration::ZERO);
        assert_eq!(draining.wait(now), Some(Duration::ZERO));
        assert_eq!(
            step(draining, Event::Tick, now, Duration::ZERO),
            (Phase::Abandoned, Action::Abandon)
        );
    }

    #[test]
    fn a_timeout_too_large_for_the_clock_is_no_timeout_at_all() {
        // Instant arithmetic that would overflow must not panic, nor abandon.
        let now = Instant::now();
        let (phase, action) = step(Phase::Live, Event::Signal, now, Duration::MAX);
        assert_eq!(action, Action::Terminate);
        let wait = phase.wait(now).unwrap();
        assert!(wait > Duration::from_secs(365 * 24 * 3600), "{wait:?}");
    }

    #[test]
    fn a_finished_run_ignores_whatever_comes_after() {
        let now = Instant::now();
        for over in [Phase::Exited { signalled: true }, Phase::Abandoned] {
            for event in [Event::Signal, Event::Exited, Event::Tick] {
                assert_eq!(step(over, event, now, SECS), (over, Action::Nothing));
            }
        }
    }

    #[test]
    fn the_status_says_whether_it_stopped_by_itself() {
        let now = Instant::now();
        // Nobody asked: the command's own status, whatever it is.
        assert_eq!(Phase::Exited { signalled: false }.status(0), 0);
        assert_eq!(Phase::Exited { signalled: false }.status(7), 7);
        assert_eq!(Phase::Live.status(0), 0);
        // Asked, and it stopped inside the timeout: success, however a
        // stopped command reports it: 0 or SIGTERM's 143.
        for stopped in [0, 143] {
            assert_eq!(Phase::Exited { signalled: true }.status(stopped), 0);
        }
        // Asked, and it ended any other way: its own status, which says it
        // went wrong on the way out. One killed outright is 137, not a stop.
        for failed in [1, 2, 7, 137, 255] {
            assert_eq!(Phase::Exited { signalled: true }.status(failed), failed);
        }
        // Asked, and it did not.
        assert_eq!(Phase::Abandoned.status(0), 143);
        assert_eq!(Phase::Draining(now).status(0), 143);
        assert_eq!(STATUS, 143);
    }

    /// Events from a script, with the clock the script says it is.
    fn scripted(events: Vec<(Duration, Event)>) -> impl FnMut(Option<Duration>) -> Event {
        let mut events = events.into_iter();
        move |wait| match events.next() {
            Some((after, event)) if wait.is_none_or(|w| after <= w) => event,
            _ => Event::Tick,
        }
    }

    #[test]
    fn drive_ends_a_command_that_finishes_after_the_request() {
        let mut seen = Vec::new();
        let phase = drive(
            Phase::Live,
            SECS,
            scripted(vec![
                (Duration::ZERO, Event::Signal),
                (Duration::from_secs(3), Event::Exited),
            ]),
            |a| seen.push(a),
        );
        assert_eq!(phase, Phase::Exited { signalled: true });
        assert_eq!(seen, [Action::Terminate]);
    }

    #[test]
    fn drive_gives_up_on_a_command_that_never_finishes() {
        let mut seen = Vec::new();
        let phase = drive(
            Phase::Live,
            Duration::ZERO,
            scripted(vec![(Duration::ZERO, Event::Signal)]),
            |a| seen.push(a),
        );
        assert_eq!(phase, Phase::Abandoned);
        assert_eq!(seen, [Action::Terminate, Action::Abandon]);
        assert_eq!(phase.status(0), STATUS);
    }

    #[test]
    fn drive_does_not_wait_when_nobody_asked() {
        let mut waits = Vec::new();
        let phase = drive(
            Phase::Live,
            SECS,
            |wait| {
                waits.push(wait);
                Event::Exited
            },
            |_| panic!("nothing to do"),
        );
        assert_eq!(phase, Phase::Exited { signalled: false });
        assert_eq!(waits, [None]);
    }

    /// The ends of a stop pipe, as `Watch::install` makes them.
    fn pipe() -> (UnixStream, UnixStream) {
        let (reader, writer) = UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        (reader, writer)
    }

    /// `serve` on its own thread, with `end` where the process would end.
    fn waiter(
        reader: UnixStream,
        shared: &Arc<Shared>,
        window: Duration,
        end: impl Fn(libc::c_int) + Send + 'static,
    ) {
        let waiting = shared.clone();
        std::thread::spawn(move || serve(reader, &waiting, window, end));
    }

    struct Note;

    impl From<Signal> for Note {
        fn from(_: Signal) -> Note {
            Note
        }
    }

    fn watched() -> (Watch, Arc<Shared>) {
        let shared: Arc<Shared> = Arc::default();
        let watch = Watch {
            timeout: SECS,
            shared: shared.clone(),
        };
        (watch, shared)
    }

    /// A request on the pipe reaches the run as an event, and neither undoes
    /// what was started nor ends the process.
    #[test]
    fn a_request_reaches_the_run_through_the_pipe() {
        use std::io::Write;
        let (watch, shared) = watched();
        let (note_tx, note_rx) = mpsc::channel::<Note>();
        let (log_tx, log_rx) = mpsc::channel::<&'static str>();
        let undo_tx = log_tx.clone();
        watch.early(move || undo_tx.send("undo").unwrap());
        watch.forward(note_tx);
        let (reader, mut writer) = pipe();
        waiter(reader, &shared, SECS, move |_| log_tx.send("end").unwrap());
        writer.write_all(&[libc::SIGTERM as u8]).unwrap();
        note_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the request became an event");
        assert!(log_rx.try_recv().is_err(), "nothing was undone or ended");
    }

    /// Before a run is forwarded, a request undoes what the run had started,
    /// newest first, and then ends the process as it always did.
    #[test]
    fn a_request_before_a_run_undoes_what_was_started_and_then_ends() {
        use std::io::Write;
        let (watch, shared) = watched();
        let (log_tx, log_rx) = mpsc::channel::<String>();
        for name in ["instance", "vm"] {
            let tx = log_tx.clone();
            watch.early(move || tx.send(name.to_string()).unwrap());
        }
        let (reader, mut writer) = pipe();
        waiter(reader, &shared, SECS, move |signal| {
            log_tx.send(format!("end {signal}")).unwrap()
        });
        writer.write_all(&[libc::SIGINT as u8]).unwrap();
        let order: Vec<_> = (0..3)
            .map(|_| log_rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .collect();
        let ended = format!("end {}", libc::SIGINT);
        assert_eq!(order, ["vm", "instance", ended.as_str()]);
    }

    /// A run that was asked to stop and has not finished when the window ends
    /// is ended by the thread that heard the request, once.
    #[test]
    fn a_run_that_outlasts_its_window_is_ended() {
        use std::io::Write;
        let (watch, shared) = watched();
        let (note_tx, note_rx) = mpsc::channel::<Note>();
        let (end_tx, end_rx) = mpsc::channel::<libc::c_int>();
        watch.forward(note_tx);
        let (reader, mut writer) = pipe();
        waiter(reader, &shared, Duration::from_millis(100), move |signal| {
            end_tx.send(signal).unwrap()
        });
        writer.write_all(&[libc::SIGTERM as u8]).unwrap();
        note_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the run heard the request");
        assert_eq!(
            end_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            libc::SIGTERM
        );
        assert!(
            end_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "it ends once, not again and again"
        );
    }

    /// A run that finishes inside its window is not touched by the clock.
    #[test]
    fn a_run_that_has_not_been_asked_has_no_window() {
        let (watch, shared) = watched();
        let (note_tx, _note_rx) = mpsc::channel::<Note>();
        let (end_tx, end_rx) = mpsc::channel::<libc::c_int>();
        watch.forward(note_tx);
        let (reader, _writer) = pipe();
        waiter(reader, &shared, Duration::from_millis(50), move |signal| {
            end_tx.send(signal).unwrap()
        });
        assert!(end_rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    /// The mask of signals named by `key` (`SigBlk`, `SigCgt`) in the text of a
    /// `/proc/.../status`.
    #[cfg(target_os = "linux")]
    fn signals(status: &str, key: &str) -> u64 {
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_else(|| panic!("{key} is not in {status}"));
        u64::from_str_radix(line.trim(), 16).unwrap()
    }

    /// The handler reports through the pipe, blocks nothing, and is not
    /// inherited: a process this one starts has every signal unblocked and no
    /// handler of ours, so the VMM and the file servers take SIGTERM as they
    /// always did.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_handled_signal_reaches_the_pipe_and_a_child_inherits_nothing() {
        use std::process::{Command, Stdio};
        let (mut reader, writer) = pipe();
        take(&[libc::SIGUSR2], writer.into_raw_fd()).unwrap();
        // SAFETY: SIGUSR2 has a handler now; raising it runs `report` here.
        assert_eq!(unsafe { libc::raise(libc::SIGUSR2) }, 0);
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(libc::c_int::from(byte[0]), libc::SIGUSR2);

        let bit = 1u64 << (libc::SIGUSR2 - 1);
        let own = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        assert_eq!(signals(&own, "SigBlk:"), 0, "nothing is blocked here");
        assert_ne!(signals(&own, "SigCgt:") & bit, 0, "the handler is here");

        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let theirs = std::fs::read_to_string(format!("/proc/{}/status", child.id()));
        drop(child.stdin.take());
        child.wait().unwrap();
        let theirs = theirs.unwrap();
        assert_eq!(signals(&theirs, "SigBlk:"), 0, "{theirs}");
        assert_eq!(signals(&theirs, "SigCgt:") & bit, 0, "{theirs}");
    }
}
