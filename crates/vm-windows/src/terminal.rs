use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
#[cfg(windows)]
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle, SetConsoleMode,
    CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForMultipleObjects,
};

pub struct TerminalState {
    #[cfg(windows)]
    in_handle: HANDLE,
    #[cfg(windows)]
    saved_in_mode: u32,
    #[cfg(windows)]
    out_handle: HANDLE,
    #[cfg(windows)]
    saved_out_mode: u32,
}

unsafe impl Send for TerminalState {}

impl TerminalState {
    #[cfg(windows)]
    pub fn enter_raw_mode(_fd: i32) -> Option<Self> {
        unsafe {
            let in_handle = GetStdHandle(STD_INPUT_HANDLE);
            if in_handle.is_null() || in_handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut saved_in_mode: u32 = 0;
            if GetConsoleMode(in_handle, &mut saved_in_mode) == 0 {
                return None;
            }
            let raw_in = (saved_in_mode
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            let _ = SetConsoleMode(in_handle, raw_in);

            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut saved_out_mode: u32 = 0;
            if !out_handle.is_null()
                && out_handle != INVALID_HANDLE_VALUE
                && GetConsoleMode(out_handle, &mut saved_out_mode) != 0
            {
                let _ = SetConsoleMode(
                    out_handle,
                    saved_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING,
                );
            }

            Some(TerminalState {
                in_handle,
                saved_in_mode,
                out_handle,
                saved_out_mode,
            })
        }
    }

    #[cfg(not(windows))]
    pub fn enter_raw_mode(_fd: i32) -> Option<Self> {
        None
    }

    pub fn restore(&self) {
        #[cfg(windows)]
        unsafe {
            let _ = SetConsoleMode(self.in_handle, self.saved_in_mode);
            if !self.out_handle.is_null() && self.out_handle != INVALID_HANDLE_VALUE && self.saved_out_mode != 0 {
                let _ = SetConsoleMode(self.out_handle, self.saved_out_mode);
            }
        }
    }
}

impl Drop for TerminalState {
    fn drop(&mut self) {
        self.restore();
    }
}

pub fn terminal_size(_fd: i32) -> (u16, u16) {
    #[cfg(windows)]
    unsafe {
        let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if !out_handle.is_null() && out_handle != INVALID_HANDLE_VALUE {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(out_handle, &mut info) != 0 {
                let cols = (info.srWindow.Right - info.srWindow.Left + 1).max(1) as u16;
                let rows = (info.srWindow.Bottom - info.srWindow.Top + 1).max(1) as u16;
                return (rows, cols);
            }
        }
    }
    (24, 80)
}

pub fn read_raw(_fd: i32, buf: &mut [u8]) -> usize {
    std::io::stdin().read(buf).unwrap_or(0)
}

pub enum StdinEvent {
    Ready,
    Resize,
    Shutdown,
}

pub struct ShutdownSignal {
    shutdown: Arc<AtomicBool>,
    #[cfg(windows)]
    event: HANDLE,
}

unsafe impl Send for ShutdownSignal {}
unsafe impl Sync for ShutdownSignal {}

impl ShutdownSignal {
    pub fn signal(&self) {
        self.shutdown.store(true, Ordering::Release);
        #[cfg(windows)]
        unsafe {
            if !self.event.is_null() {
                let _ = SetEvent(self.event);
            }
        }
    }
}

pub struct StdinRelay {
    shutdown: Arc<AtomicBool>,
    #[cfg(windows)]
    in_handle: HANDLE,
    #[cfg(windows)]
    event: HANDLE,
    last_size: std::cell::Cell<(u16, u16)>,
}

unsafe impl Send for StdinRelay {}

impl StdinRelay {
    pub fn new(stdin_fd: i32) -> Option<(StdinRelay, ShutdownSignal)> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let size = terminal_size(stdin_fd);
        #[cfg(windows)]
        unsafe {
            let in_handle = GetStdHandle(STD_INPUT_HANDLE);
            let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if event.is_null() {
                return None;
            }
            Some((
                StdinRelay {
                    shutdown: shutdown.clone(),
                    in_handle,
                    event,
                    last_size: std::cell::Cell::new(size),
                },
                ShutdownSignal { shutdown, event },
            ))
        }
        #[cfg(not(windows))]
        {
            Some((
                StdinRelay {
                    shutdown: shutdown.clone(),
                    last_size: std::cell::Cell::new(size),
                },
                ShutdownSignal { shutdown },
            ))
        }
    }

    pub fn wait(&self) -> StdinEvent {
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return StdinEvent::Shutdown;
            }
            let current_size = terminal_size(0);
            if current_size != self.last_size.get() {
                self.last_size.set(current_size);
                return StdinEvent::Resize;
            }
            #[cfg(windows)]
            unsafe {
                if self.in_handle.is_null() || self.in_handle == INVALID_HANDLE_VALUE {
                    let _ = WaitForMultipleObjects(1, &self.event, 0, 200);
                    continue;
                }
                let handles = [self.in_handle, self.event];
                let rc = WaitForMultipleObjects(2, handles.as_ptr(), 0, 250);
                if rc == WAIT_OBJECT_0 {
                    return StdinEvent::Ready;
                } else if rc == WAIT_OBJECT_0 + 1 {
                    return StdinEvent::Shutdown;
                }
            }
            #[cfg(not(windows))]
            {
                return StdinEvent::Ready;
            }
        }
    }
}

#[cfg(windows)]
impl Drop for StdinRelay {
    fn drop(&mut self) {
        unsafe {
            if !self.event.is_null() {
                let _ = CloseHandle(self.event);
            }
        }
    }
}
