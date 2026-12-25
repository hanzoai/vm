//! The guest clock keeper as a program of its own, for a guest that is already
//! running: one static binary, run with `CAP_SYS_TIME` and `/dev/ptp0`.

#[cfg(target_os = "linux")]
fn main() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STOP: AtomicBool = AtomicBool::new(false);
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    // As PID 1 of a container a signal with no handler is dropped, and a
    // slew left in the kernel runs on for ever.
    for signal in [libc::SIGTERM, libc::SIGINT] {
        unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) };
    }
    if !vm_guest::clock::keep(&STOP) {
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("clock is a Linux program");
    std::process::exit(1);
}
