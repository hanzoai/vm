use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Saved terminal state for later restoration.
/// On Windows, console mode restoration will wrap `SetConsoleMode`.
pub struct TerminalState {
    _fd: i32,
}

impl TerminalState {
    pub fn enter_raw_mode(fd: i32) -> Option<Self> {
        Some(TerminalState { _fd: fd })
    }

    pub fn restore(&self) {}
}

impl Drop for TerminalState {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Fallback terminal dimensions `(rows, cols)` when console query is unavailable.
pub fn terminal_size(_fd: i32) -> (u16, u16) {
    (24, 80)
}

/// Read raw bytes from stdin when `fd == 0`.
pub fn read_raw(fd: i32, buf: &mut [u8]) -> usize {
    if fd == 0 {
        std::io::stdin().read(buf).unwrap_or(0)
    } else {
        0
    }
}

/// Events returned by `StdinRelay::wait()`.
pub enum StdinEvent {
    Ready,
    Resize,
    Shutdown,
}

/// Signals `StdinRelay::wait()` to exit.
pub struct ShutdownSignal {
    stopped: Arc<AtomicBool>,
}

impl ShutdownSignal {
    pub fn signal(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

/// Portable stdin relay matching `vm-linux` / `vm-darwin` surface.
pub struct StdinRelay {
    stopped: Arc<AtomicBool>,
}

impl StdinRelay {
    pub fn new(_stdin_fd: i32) -> Option<(StdinRelay, ShutdownSignal)> {
        let stopped = Arc::new(AtomicBool::new(false));
        Some((
            StdinRelay {
                stopped: stopped.clone(),
            },
            ShutdownSignal { stopped },
        ))
    }

    pub fn wait(&self) -> StdinEvent {
        if self.stopped.load(Ordering::Acquire) {
            StdinEvent::Shutdown
        } else {
            std::thread::sleep(std::time::Duration::from_millis(25));
            if self.stopped.load(Ordering::Acquire) {
                StdinEvent::Shutdown
            } else {
                StdinEvent::Shutdown
            }
        }
    }
}
