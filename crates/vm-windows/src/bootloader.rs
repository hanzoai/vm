use std::cell::RefCell;

/// Stores the kernel, initrd, and command-line paths for booting a Linux guest
/// on Windows Hypervisor Platform (WHPX).
///
/// Uses `RefCell` for interior mutability to match Darwin/Linux `&self` setters.
pub struct LinuxBootLoader {
    pub(crate) kernel_path: String,
    pub(crate) initrd_path: RefCell<Option<String>>,
    pub(crate) command_line: RefCell<Option<String>>,
}

impl LinuxBootLoader {
    pub fn new(kernel_path: &str, initrd_path: &str, command_line: &str) -> Self {
        let bl = Self::new_with_kernel(kernel_path);
        bl.set_initrd(initrd_path);
        bl.set_command_line(command_line);
        bl
    }

    pub fn new_with_kernel(kernel_path: &str) -> Self {
        LinuxBootLoader {
            kernel_path: kernel_path.to_string(),
            initrd_path: RefCell::new(None),
            command_line: RefCell::new(None),
        }
    }

    pub fn set_initrd(&self, initrd_path: &str) {
        *self.initrd_path.borrow_mut() = Some(initrd_path.to_string());
    }

    pub fn set_command_line(&self, command_line: &str) {
        *self.command_line.borrow_mut() = Some(guest_command_line(command_line));
    }
}

/// Adapt the command line for the WHPX x86_64 COM1 serial console (`ttyS0`).
/// Preserves `quiet` and pins `loglevel=4` so sensitive parameters are not
/// echoed to the console.
fn guest_command_line(command_line: &str) -> String {
    let console = format!("console={}", crate::CONSOLE_DEVICE);
    let line = command_line.replace("console=hvc0", &console);
    let quiet = line.split_whitespace().any(|word| word == "quiet");
    let loglevel = if quiet { " loglevel=4" } else { "" };
    let has_console = line.split_whitespace().any(|w| w == console);
    let earlycon = if has_console {
        " earlycon=uart,io,0x3f8"
    } else {
        ""
    };
    format!("{line}{loglevel}{earlycon}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_console_and_preserves_quiet_loglevel() {
        let line = guest_command_line("console=hvc0 root=/dev/vda quiet hanzo.token=ab");
        let words: Vec<&str> = line.split_whitespace().collect();
        assert!(words.contains(&"quiet"));
        assert!(words.contains(&"loglevel=4"));
        assert!(words.contains(&"console=ttyS0"));
        assert!(words.contains(&"earlycon=uart,io,0x3f8"));

        let headless = guest_command_line("root=/dev/vda quiet");
        assert!(!headless.contains("earlycon="));
    }

    #[test]
    fn verbose_guest_keeps_default_loglevel() {
        let line = guest_command_line("console=hvc0 root=/dev/vda");
        assert!(line.contains("console=ttyS0"));
        assert!(!line.contains("quiet"));
        assert!(!line.contains("loglevel"));
    }
}
