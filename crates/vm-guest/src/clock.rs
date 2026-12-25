//! Keeps a guest's `CLOCK_REALTIME` on its host's, read through the KVM PTP
//! clock. [`keep`] corrects by frequency only, at most [`LIMIT`] ppm, so the
//! clock never steps and never runs backwards under anything that reads it.
//! [`set_at_boot`] is the one step, for the guest's init before it starts
//! anything.

/// The most the kernel corrects a clock's rate, in parts per million.
const LIMIT: f64 = 500.0;
/// Seconds in which an offset is removed, once it is small enough not to be
/// held at [`LIMIT`].
const APPROACH: f64 = 60.0;
/// Seconds of samples the drift estimate averages over.
const MEMORY: f64 = 16.0;
/// Within this the clock is in step, in seconds.
#[cfg(any(target_os = "linux", test))]
const IN_STEP: f64 = 0.001;
/// Beyond this it is out of step again.
#[cfg(any(target_os = "linux", test))]
const OUT_OF_STEP: f64 = 0.005;
/// Beyond this it is read every second.
const CORRECTING: f64 = 0.0005;
/// Seconds between reads of a clock that needs no correcting.
const REST: u32 = 16;

/// Turns offsets (guest minus host, seconds) into the frequency correction to
/// run until the next one.
pub struct Servo {
    /// The correction the kernel is running, ppm.
    freq: f64,
    /// What the guest's clock gains on the host's uncorrected, ppm.
    drift: Option<f64>,
    last: Option<(f64, f64)>,
}

impl Servo {
    /// `freq` is the correction the kernel is running now, ppm.
    pub fn new(freq: f64) -> Self {
        Self {
            freq,
            drift: None,
            last: None,
        }
    }

    pub fn drift(&self) -> f64 {
        self.drift.unwrap_or(0.0)
    }

    /// Take the offset read at `at`, a time in seconds on a clock nothing
    /// corrects. Returns the correction to set and the seconds until the next
    /// read.
    pub fn sample(&mut self, at: f64, offset: f64) -> (f64, u32) {
        if let Some((then, before)) = self.last {
            let span = at - then;
            if span >= 0.5 {
                let drift = (offset - before) / span * 1e6 - self.freq;
                // No clock drifts this far: one of the two was stepped, or the
                // guest was paused. Neither says anything about the rate.
                if drift.abs() < LIMIT {
                    self.drift = Some(match self.drift {
                        Some(known) => known + (drift - known) * span / (span + MEMORY),
                        None => drift,
                    });
                }
            }
        }
        self.last = Some((at, offset));
        self.freq = (-self.drift() - offset / APPROACH * 1e6).clamp(-LIMIT, LIMIT);
        let wait = if offset.abs() > CORRECTING { 1 } else { REST };
        (self.freq, wait)
    }
}

/// Step the clock onto the host's, once per `done`. `offset` reads guest minus
/// host in seconds, `None` without a host clock; `step` moves the clock by the
/// seconds it is given. Returns what it moved by. A clock already in step is
/// left alone.
#[cfg(any(target_os = "linux", test))]
fn step_once(
    done: &std::sync::atomic::AtomicBool,
    offset: impl FnOnce() -> Option<f64>,
    step: impl FnOnce(f64) -> std::io::Result<()>,
) -> Option<std::io::Result<f64>> {
    if done.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    let by = -offset()?;
    (by.abs() > IN_STEP).then(|| step(by).map(|()| by))
}

#[cfg(target_os = "linux")]
pub use linux::{keep, set_at_boot};

#[cfg(target_os = "linux")]
mod linux {
    use super::{step_once, Servo, IN_STEP, OUT_OF_STEP, REST};
    use std::fs::File;
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// One line, in one write: the init logs to the same console.
    macro_rules! log {
        ($($arg:tt)*) => {{
            use std::io::Write;
            let line = format!("clock: {}\n", format_args!($($arg)*));
            let _ = std::io::stderr().write_all(line.as_bytes());
        }};
    }

    const DEVICE: &str = "/dev/ptp0";
    const NAME: &str = "/sys/class/ptp/ptp0/clock_name";
    /// `_IOWR('=', 8, struct ptp_sys_offset_precise)`, `linux/ptp_clock.h`.
    const PRECISE: u32 = 0xC040_3D08;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct PtpTime {
        sec: i64,
        nsec: u32,
        reserved: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct Precise {
        device: PtpTime,
        realtime: PtpTime,
        monoraw: PtpTime,
        reserved: [u32; 4],
    }
    const _: () = assert!(std::mem::size_of::<Precise>() == 64);

    /// Guest minus host, and how far off that may be, in seconds.
    struct Reading {
        offset: f64,
        error: f64,
    }

    fn now(clock: libc::clockid_t) -> Option<i128> {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        (unsafe { libc::clock_gettime(clock, &mut ts) } == 0)
            .then(|| ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128)
    }

    fn read(fd: RawFd) -> Option<Reading> {
        let mut p = Precise::default();
        if unsafe { libc::ioctl(fd, PRECISE as _, &mut p) } == 0 {
            let ns = |t: PtpTime| t.sec as i128 * 1_000_000_000 + t.nsec as i128;
            return Some(Reading {
                offset: (ns(p.realtime) - ns(p.device)) as f64 / 1e9,
                error: 1e-6,
            });
        }
        // The open device as a clock id, between two reads of ours; the
        // narrowest of five.
        let device = ((!fd) << 3) | 3;
        (0..5)
            .filter_map(|_| {
                let before = now(libc::CLOCK_REALTIME)?;
                let host = now(device)?;
                let after = now(libc::CLOCK_REALTIME)?;
                (after >= before).then_some((after - before, (before + after) / 2 - host))
            })
            .min_by_key(|&(width, _)| width)
            .map(|(width, offset)| Reading {
                offset: offset as f64 / 1e9,
                error: width as f64 / 2e9,
            })
    }

    /// The host's clock, if this machine is a KVM guest that has one. A
    /// network card's PTP clock keeps another timescale.
    fn host() -> Option<File> {
        std::fs::read_to_string(NAME)
            .is_ok_and(|n| n.starts_with("KVM"))
            .then(|| File::open(DEVICE).ok())
            .flatten()
    }

    fn step(by: f64) -> std::io::Result<()> {
        let ns = now(libc::CLOCK_REALTIME).ok_or_else(std::io::Error::last_os_error)?
            + (by * 1e9) as i128;
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        ts.tv_sec = (ns.div_euclid(1_000_000_000)) as _;
        ts.tv_nsec = (ns.rem_euclid(1_000_000_000)) as _;
        match unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    /// Set the clock to the host's by a step. Only for the guest's init, before
    /// anything that could see time move is running. Without a host clock it
    /// does nothing, and a second call does nothing.
    pub fn set_at_boot() {
        static DONE: AtomicBool = AtomicBool::new(false);
        let offset = || Some(read(host()?.as_raw_fd())?.offset);
        match step_once(&DONE, offset, step) {
            Some(Ok(by)) => log!("stepped {by:+.6} s to the host's at boot"),
            Some(Err(e)) => log!("cannot set at boot: {e}"),
            None => {}
        }
    }

    /// The correction the kernel is running, ppm, and its status bits.
    fn kernel() -> (f64, libc::c_int) {
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, &mut tx) };
        (tx.freq as f64 / 65536.0, tx.status)
    }

    /// Set the correction, and tell the kernel its clock is synchronized and
    /// within `error` seconds.
    fn correct(freq: f64, error: f64) -> std::io::Result<()> {
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        tx.modes = libc::ADJ_FREQUENCY | libc::ADJ_STATUS | libc::ADJ_MAXERROR | libc::ADJ_ESTERROR;
        tx.freq = (freq * 65536.0) as _;
        tx.status = kernel().1 & !libc::STA_UNSYNC;
        let us = (error * 1e6).clamp(1.0, 16e6);
        tx.maxerror = us as _;
        tx.esterror = us as _;
        if unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, &mut tx) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Keep the clock until `stop` is set, and leave the kernel correcting the
    /// drift alone. A guest with no host clock to read is left as it is.
    /// False when the clock may not be adjusted.
    pub fn keep(stop: &AtomicBool) -> bool {
        let Some(device) = host() else {
            log!("no KVM clock at {DEVICE}");
            return true;
        };
        let mut servo = Servo::new(kernel().0);
        let (mut started, mut in_step, mut far, mut blind) = (false, false, false, false);
        while !stop.load(Ordering::Relaxed) {
            let mut wait = REST;
            let at = now(libc::CLOCK_MONOTONIC_RAW).map(|ns| ns as f64 / 1e9);
            match (at, read(device.as_raw_fd())) {
                (Some(at), Some(r)) => {
                    let offset = r.offset;
                    let (freq, next) = servo.sample(at, offset);
                    wait = next;
                    if let Err(e) = correct(freq, offset.abs() + r.error) {
                        log!("cannot adjust: {e}");
                        return false;
                    }
                    if !started {
                        log!("keeping to {DEVICE}, offset {offset:+.6} s");
                        started = true;
                    }
                    blind = false;
                    if offset.abs() > 10.0 && !far {
                        log!("{offset:+.1} s off; slewing at {freq:+.0} ppm");
                        far = true;
                    }
                    if !in_step && offset.abs() < IN_STEP {
                        log!(
                            "in step, offset {:+.3} ms, drift {:+.1} ppm",
                            offset * 1e3,
                            servo.drift()
                        );
                        in_step = true;
                    } else if in_step && offset.abs() > OUT_OF_STEP {
                        log!("out of step, offset {:+.3} ms", offset * 1e3);
                        in_step = false;
                    }
                }
                _ if !blind => {
                    log!("cannot read {DEVICE}; no longer in step");
                    (blind, in_step) = (true, false);
                    // Do not leave a slew running unwatched.
                    let _ = correct(-servo.drift(), 16.0);
                }
                _ => {}
            }
            // A signal ends the sleep.
            if !stop.load(Ordering::Relaxed) {
                unsafe { libc::sleep(wait) };
            }
        }
        let _ = correct(-servo.drift(), OUT_OF_STEP);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest clock against its host's. The kernel runs the last correction
    /// whether or not anyone is watching.
    struct Guest {
        t: f64,
        offset: f64,
        drift: f64,
        freq: f64,
        servo: Servo,
        next: f64,
        seed: u64,
        slowest: f64,
    }

    impl Guest {
        fn new(offset: f64, drift: f64) -> Self {
            Guest {
                t: 0.0,
                offset,
                drift,
                freq: 0.0,
                servo: Servo::new(0.0),
                next: 0.0,
                seed: 1,
                slowest: f64::MAX,
            }
        }

        /// Run for `seconds`, watched or not, calling `see` with each second's
        /// time and offset.
        fn run(&mut self, seconds: u32, watched: bool, mut see: impl FnMut(f64, f64)) {
            for _ in 0..seconds {
                if watched && self.t >= self.next {
                    // A read is good to 2 us either way.
                    self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let noise = ((self.seed >> 33) % 4001) as f64 * 1e-9 - 2e-6;
                    let (freq, wait) = self.servo.sample(self.t, self.offset + noise);
                    self.freq = freq;
                    self.next = self.t + f64::from(wait);
                }
                let rate = 1.0 + (self.drift + self.freq) * 1e-6;
                self.slowest = self.slowest.min(rate);
                self.offset += (self.drift + self.freq) * 1e-6;
                self.t += 1.0;
                see(self.t, self.offset);
            }
        }

        /// Run watched and return the largest offset seen.
        fn worst(&mut self, seconds: u32) -> f64 {
            let mut worst = 0.0f64;
            self.run(seconds, true, |_, o| worst = worst.max(o.abs()));
            worst
        }
    }

    #[test]
    fn the_boot_step_is_taken_once_and_only_with_a_host_clock() {
        use std::sync::atomic::AtomicBool;
        let moved = std::cell::RefCell::new(Vec::new());
        let step = |by| {
            moved.borrow_mut().push(by);
            Ok(())
        };
        let ran = |done: &AtomicBool, offset: Option<f64>| {
            step_once(done, || offset, step).map(Result::unwrap)
        };
        // No KVM clock, and in step already: nothing moves.
        assert_eq!(ran(&AtomicBool::new(false), None), None);
        assert_eq!(ran(&AtomicBool::new(false), Some(0.0009)), None);
        assert!(moved.borrow().is_empty());
        // Ahead by 0.4 s: back by 0.4 s, and never again.
        let done = AtomicBool::new(false);
        assert_eq!(ran(&done, Some(0.4)), Some(-0.4));
        assert_eq!(ran(&done, Some(0.4)), None);
        assert_eq!(*moved.borrow(), [-0.4]);
    }

    #[test]
    fn an_offset_is_slewed_out_and_held() {
        for drift in [36.0, -22.0] {
            for start in [1.5, -1.5] {
                let mut g = Guest::new(start, drift);
                let (mut reached, mut over) = (None, 0.0f64);
                g.run(4 * 3600, true, |t, o| {
                    over = over.max(-o * start.signum());
                    if o.abs() < IN_STEP && reached.is_none() {
                        reached = Some(t);
                    }
                });
                let reached = reached.expect("reaches 1 ms");
                let held = g.worst(3600);
                println!(
                    "drift {drift:+} ppm from {start:+} s: 1 ms after {:.1} min, overshoot \
                     {:.3} ms, held within {:.4} ms, learned {:+.2} ppm",
                    reached / 60.0,
                    over * 1e3,
                    held * 1e3,
                    g.servo.drift()
                );
                assert!(reached < 62.0 * 60.0, "{reached}");
                assert!(over < 0.005, "{over}");
                assert!(held < IN_STEP, "{held}");
                assert!(g.slowest >= 1.0 - 600e-6, "{}", g.slowest);
            }
        }
    }

    #[test]
    fn a_keeper_stopped_for_five_minutes() {
        // In step: the kernel holds the drift meanwhile.
        let mut g = Guest::new(0.0, 36.0);
        g.run(3600, true, |_, _| {});
        let mut away = 0.0f64;
        g.run(300, false, |_, o| away = away.max(o.abs()));
        let back = g.worst(600);
        println!(
            "stopped 5 min in step: {:.4} ms away, {:.4} ms after",
            away * 1e3,
            back * 1e3
        );
        assert!(away < IN_STEP && back < IN_STEP);

        // Mid-correction the kernel keeps slewing, past zero if the offset was
        // small enough. The worst moment to stop bounds it.
        let mut most = 0.0f64;
        for stopped_at in (2400..3200).step_by(10) {
            let mut g = Guest::new(1.5, 36.0);
            g.run(stopped_at, true, |_, _| {});
            g.run(300, false, |_, o| most = most.max(-o));
            g.run(1200, true, |_, _| {});
            assert!(g.offset.abs() < IN_STEP, "{}", g.offset);
        }
        println!(
            "stopped 5 min while correcting: at most {:.0} ms past",
            most * 1e3
        );
        assert!(most < 0.150, "{most}");
    }

    #[test]
    fn a_host_that_slews_100_ppm_is_followed() {
        for slew in [100.0, -100.0] {
            let mut g = Guest::new(0.0, 36.0);
            g.run(3600, true, |_, _| {});
            // The host runs faster or slower: to the guest, its drift changed.
            g.drift -= slew;
            let during = g.worst(1800);
            let settled = g.worst(600);
            g.drift += slew;
            let after = g.worst(1800);
            let again = g.worst(600);
            println!(
                "host slews {slew:+} ppm: {:.2} ms at worst, {:.4} ms once learned; \
                 ends: {:.2} ms, then {:.4} ms",
                during * 1e3,
                settled * 1e3,
                after * 1e3,
                again * 1e3
            );
            assert!(during < OUT_OF_STEP && after < OUT_OF_STEP);
            assert!(settled < IN_STEP && again < IN_STEP);
        }
    }

    #[test]
    fn a_step_is_slewed_out_and_teaches_no_drift() {
        let mut g = Guest::new(0.0, -22.0);
        g.run(3600, true, |_, _| {});
        g.offset += 2.0;
        g.run(32, true, |_, _| {});
        assert!((g.servo.drift() + 22.0).abs() < 1.0, "{}", g.servo.drift());
        g.run(2 * 3600, true, |_, _| {});
        assert!(g.offset.abs() < IN_STEP, "{}", g.offset);
    }
}
