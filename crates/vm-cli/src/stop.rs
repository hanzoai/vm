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

use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// The status of a run whose command was asked to stop and did not.
pub(crate) const STATUS: i32 = 128 + libc::SIGTERM;

/// The signals that ask a run to stop.
const SIGNALS: [libc::c_int; 2] = [libc::SIGTERM, libc::SIGINT];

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
    /// success, SIGTERM's own 143, or by the signal itself (the guest reports
    /// that as -1), stopped as asked: 0. One that ends with any other status
    /// went wrong on its way out, and says so.
    pub(crate) fn status(self, code: i32) -> i32 {
        match self {
            Phase::Live | Phase::Exited { signalled: false } => code,
            Phase::Exited { signalled: true } if matches!(code, 0 | -1 | STATUS) => 0,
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

/// The signals that stop a run, taken out of the process's hands.
///
/// They are blocked in the installing thread, so every thread started after
/// inherits that and none is interrupted mid-syscall (a vCPU in `KVM_RUN`
/// would see `EINTR`); one thread waits for them. Install it before anything
/// else starts a thread. Until a run is [forwarded](Self::forward) a signal
/// ends the process as it always did, after the [`early`](Self::early) undoes
/// have run; once the run is over, while the VM is stopped and its disks
/// flushed, it is taken and ignored.
pub(crate) struct Watch {
    timeout: Duration,
    shared: Arc<Shared>,
}

impl Watch {
    pub(crate) fn install(timeout: Duration) -> Result<Watch> {
        let set = block(&SIGNALS).context("block stop signals")?;
        let shared: Arc<Shared> = Arc::default();
        let waiting = shared.clone();
        std::thread::Builder::new()
            .name("hanzo-vm-signals".into())
            .spawn(move || serve(set, &waiting, |signal| die(signal)))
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

/// Block `signals` in this thread (and so in every thread it starts) and
/// return them as the set to wait for.
fn block(signals: &[libc::c_int]) -> std::io::Result<libc::sigset_t> {
    // SAFETY: the set is initialised by `sigemptyset` before anything reads it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for &signal in signals {
            libc::sigaddset(&mut set, signal);
        }
        match libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
            0 => Ok(set),
            err => Err(std::io::Error::from_raw_os_error(err)),
        }
    }
}

/// Wait for the signals in `set` and hand each to the sink. With no sink yet,
/// run the early undoes and then `end` the process.
fn serve(set: libc::sigset_t, shared: &Shared, end: impl Fn(libc::c_int)) {
    loop {
        let mut signal = 0;
        // SAFETY: `set` was initialised by `block`; `signal` is a valid out-pointer.
        if unsafe { libc::sigwait(&set, &mut signal) } != 0 {
            return;
        }
        match &*shared.sink.lock().unwrap() {
            Some(send) => {
                send();
            }
            None => {
                for undo in shared.early.lock().unwrap().iter().rev() {
                    undo();
                }
                end(signal);
            }
        }
    }
}

/// End the process as `signal` would have if it had never been blocked.
fn die(signal: libc::c_int) -> ! {
    // SAFETY: restoring the default action, unblocking this one signal in this
    // thread and raising it is how a process takes a signal's default effect;
    // `_exit` is only reached if that somehow did not end it.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, signal);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(signal);
        libc::_exit(128 + signal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::thread::JoinHandleExt;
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
        // stopped command reports it: 0, SIGTERM's 143, or -1 for the signal.
        for stopped in [0, 143, -1] {
            assert_eq!(Phase::Exited { signalled: true }.status(stopped), 0);
        }
        // Asked, and it ended any other way: its own status, which says it
        // went wrong on the way out.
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

    struct Note;

    impl From<Signal> for Note {
        fn from(_: Signal) -> Note {
            Note
        }
    }

    /// A thread waiting on SIGUSR2 as `Watch::install` starts one waiting on
    /// SIGTERM and SIGINT, with `end` where the process would end. It has a
    /// thread of its own: the block applies to it and what it starts, not to
    /// the rest of the test process.
    fn waiter(
        shared: &Arc<Shared>,
        end: impl Fn(libc::c_int) + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        let (ready_tx, ready_rx) = mpsc::channel();
        let waiting = shared.clone();
        let handle = std::thread::spawn(move || {
            let set = block(&[libc::SIGUSR2]).unwrap();
            ready_tx.send(()).unwrap();
            serve(set, &waiting, end);
        });
        ready_rx.recv().unwrap();
        handle
    }

    /// SAFETY: the thread is running and SIGUSR2 is blocked in it, so the
    /// signal waits there for `sigwait` and is delivered to nothing else.
    fn signal(thread: &std::thread::JoinHandle<()>) {
        assert_eq!(
            unsafe { libc::pthread_kill(thread.as_pthread_t(), libc::SIGUSR2) },
            0
        );
    }

    /// A signal sent to the waiting thread reaches the run as an event, and
    /// neither undoes what was started nor ends the process.
    #[test]
    fn a_signal_reaches_the_run_through_the_waiting_thread() {
        let shared: Arc<Shared> = Arc::default();
        let watch = Watch {
            timeout: SECS,
            shared: shared.clone(),
        };
        let (note_tx, note_rx) = mpsc::channel::<Note>();
        let (log_tx, log_rx) = mpsc::channel::<&'static str>();
        let undo_tx = log_tx.clone();
        watch.early(move || undo_tx.send("undo").unwrap());
        watch.forward(note_tx);
        let thread = waiter(&shared, move |_| log_tx.send("end").unwrap());
        signal(&thread);
        note_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the signal became an event");
        assert!(log_rx.try_recv().is_err(), "nothing was undone or ended");
    }

    /// Before a run is forwarded, a signal undoes what the run had started,
    /// newest first, and then ends the process as it always did.
    #[test]
    fn a_signal_before_a_run_undoes_what_was_started_and_then_ends() {
        let shared: Arc<Shared> = Arc::default();
        let watch = Watch {
            timeout: SECS,
            shared: shared.clone(),
        };
        let (log_tx, log_rx) = mpsc::channel::<&'static str>();
        for name in ["instance", "vm"] {
            let tx = log_tx.clone();
            watch.early(move || tx.send(name).unwrap());
        }
        let thread = waiter(&shared, move |_| log_tx.send("end").unwrap());
        signal(&thread);
        let order: Vec<_> = (0..3)
            .map(|_| log_rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .collect();
        assert_eq!(order, ["vm", "instance", "end"]);
    }

    /// The VMM, the file servers and every helper are children of this
    /// process: they must not start with the stop signals blocked.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_child_does_not_inherit_the_blocked_signals() {
        let blocked = std::thread::spawn(|| {
            block(&SIGNALS).unwrap();
            let out = std::process::Command::new("grep")
                .args(["^SigBlk:", "/proc/self/status"])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        })
        .join()
        .unwrap();
        let mask = blocked.trim().trim_start_matches("SigBlk:").trim();
        assert_eq!(u64::from_str_radix(mask, 16).unwrap(), 0, "SigBlk: {mask}");
    }
}
