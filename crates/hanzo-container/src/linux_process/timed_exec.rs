//! CRI exec deadlines for the Linux namespace backend only. The single
//! reaper owns the unreaped group leader, so the group ID cannot be reused
//! before signalling. Never enumerate or signal ambient host PIDs.
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{kill_process_group, pidfd_open, Pid, PidfdFlags, Signal};

pub(super) struct OwnedChild {
    pub(super) process: Child,
    deadline: Option<Instant>,
}

impl OwnedChild {
    pub(super) fn spawn(cmd: &mut Command, deadline: Option<Instant>) -> io::Result<Self> {
        if let Some(end) = deadline {
            if Instant::now() >= end {
                return Err(io::ErrorKind::TimedOut.into());
            }
            cmd.process_group(0);
        }
        Ok(Self {
            process: cmd.spawn()?,
            deadline,
        })
    }

    pub(super) fn enforce_deadline(&mut self) {
        let Some(end) = self.deadline else { return };
        // Prefer an event-driven wait. Older kernels may lack pidfds.
        if let Ok(fd) = pidfd_open(Pid::from_child(&self.process), PidfdFlags::empty()) {
            let mut events = [PollFd::new(&fd, PollFlags::IN)];
            loop {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let Ok(timeout) = Timespec::try_from(remaining) else {
                    break;
                };
                match poll(&mut events, Some(&timeout)) {
                    Ok(1) if events[0].revents().contains(PollFlags::IN) => return,
                    Err(Errno::INTR) => continue,
                    _ => break,
                }
            }
        }
        loop {
            if !matches!(self.process.try_wait(), Ok(None)) {
                return;
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        self.terminate();
    }

    fn terminate(&mut self) {
        if matches!(self.process.try_wait(), Ok(None)) {
            let leader = Pid::from_child(&self.process);
            if kill_process_group(leader, Signal::KILL).is_err() {
                // The direct Child remains ours, and unshare's --kill-child
                // terminates namespace init if the launcher exits early.
                let _ = self.process.kill();
            }
        }
    }

    pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.process.wait()?;
        self.deadline = None;
        Ok(status)
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.deadline.is_some() {
            // A pump or reaper thread may have failed to start.
            self.terminate();
            let _ = self.process.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;

    #[test]
    fn completed_exec_preserves_exit_and_streams() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf complete; exit 42"])
            .stdout(Stdio::piped());
        let mut child =
            OwnedChild::spawn(&mut cmd, Some(Instant::now() + Duration::from_secs(4))).unwrap();
        child.enforce_deadline();
        let mut output = String::new();
        std::io::Read::read_to_string(&mut child.process.stdout.take().unwrap(), &mut output)
            .unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(42));
        assert_eq!(output, "complete");
    }

    #[test]
    fn deadline_stops_own_exec_and_reaps_it_while_another_runs() {
        let mut other = OwnedChild::spawn(
            Command::new("sleep").arg("20"),
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .unwrap();
        let start = Instant::now();
        let mut cmd = Command::new("sleep");
        cmd.arg("20").stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child =
            OwnedChild::spawn(&mut cmd, Some(start + Duration::from_millis(100))).unwrap();
        let pid = child.process.id();
        // A second, independently reapable process models the launcher's
        // namespace init. Killing just the direct Child would leak this one.
        let mut member = Command::new("sleep")
            .arg("5")
            .process_group(pid.try_into().unwrap())
            .spawn()
            .unwrap();
        child.enforce_deadline();
        let elapsed = start.elapsed();
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        assert_eq!(member.wait().unwrap().signal(), Some(9));
        assert!(elapsed >= Duration::from_millis(100) && elapsed < Duration::from_secs(3));
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(other.process.try_wait().unwrap().is_none());
        drop(other);
    }

    #[test]
    fn expired_deadline_never_launches_and_startup_failure_reaps() {
        assert_eq!(
            OwnedChild::spawn(&mut Command::new("/absent"), Some(Instant::now()))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::TimedOut
        );
        let child = OwnedChild::spawn(
            Command::new("sleep").arg("20"),
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .unwrap();
        let pid = child.process.id();
        drop(child);
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }
}
