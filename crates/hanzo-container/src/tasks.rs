//! Records of the Linux processes a runtime launched, so the next owner of its
//! socket can end them before it serves.
//!
//! Each record is the `/proc/<pid>/stat` line of a task's PID-namespace init,
//! written by that process before it runs anything. Its pid, start time and the
//! boot id name one process, never a later one.

use std::fs;
use std::path::Path;

use anyhow::Result;

#[cfg(target_os = "linux")]
use crate::process_memory::{birth, recorded};

/// Run ahead of a task's bootstrap: `$1` is the record directory, the rest is the
/// command, which keeps this process. The record is named after the launcher. A
/// directory renamed by a new owner fails the write, so the command never runs.
/// The command's environment is the caller's.
pub(crate) const RECORD_SH: &str = r#"
read -r __hanzo_stat < /proc/self/stat
__hanzo_rest=${__hanzo_stat##*') '}
__hanzo_rest=${__hanzo_rest#* }
__hanzo_file="$1/${__hanzo_rest%% *}"
shift
printf '%s\n' "$__hanzo_stat" > "$__hanzo_file.tmp"
PATH=/usr/bin:/bin mv "$__hanzo_file.tmp" "$__hanzo_file"
unset __hanzo_stat __hanzo_rest __hanzo_file
exec "$@"
"#;

/// Drop the record of a task whose process is gone.
#[cfg(target_os = "linux")]
pub(crate) fn forget(record: &Path) {
    let live = fs::read(record)
        .ok()
        .and_then(|stat| recorded(&stat))
        .is_some_and(|(pid, started)| birth(pid) == Some(started));
    if !live {
        let _ = fs::remove_file(record);
    }
}

/// Kill every recorded process under `tasks` and wait until each has exited. A
/// PID-namespace init exits only after every process in its namespace, its
/// mounts with them. Fails, keeping the records, if any cannot be confirmed.
#[cfg(target_os = "linux")]
pub(crate) fn reap(tasks: &Path, patience: std::time::Duration) -> Result<()> {
    use anyhow::{bail, Context};
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::io::Errno;
    use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
    use std::time::Instant;

    let boot = boot()?;
    let mut dead = Vec::new();
    let mut doomed = Vec::new();
    for entry in fs::read_dir(tasks)? {
        let mut dir = entry?.path();
        // Renamed before it is read: a launch still on its way can no longer record.
        if dir.extension().is_none() {
            let renamed = dir.with_extension("dead");
            fs::rename(&dir, &renamed)?;
            dir = renamed;
        }
        dead.push(dir.clone());
        // Nothing survives a reboot.
        let current = dir
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(&boot));
        if !current {
            continue;
        }
        for record in fs::read_dir(&dir)? {
            let path = record?.path();
            if path.extension().is_some() {
                continue;
            }
            let (pid, started) = recorded(&fs::read(&path)?)
                .with_context(|| format!("unreadable task record {}", path.display()))?;
            if birth(pid) != Some(started) {
                continue;
            }
            let target = i32::try_from(pid)
                .ok()
                .and_then(Pid::from_raw)
                .with_context(|| format!("invalid pid in {}", path.display()))?;
            let fd = match pidfd_open(target, PidfdFlags::empty()) {
                Ok(fd) => fd,
                Err(Errno::SRCH) => continue,
                Err(err) => return Err(err).with_context(|| format!("opening process {pid}")),
            };
            // The descriptor pins whatever holds the pid now.
            if birth(pid) != Some(started) {
                continue;
            }
            match pidfd_send_signal(&fd, Signal::KILL) {
                Ok(()) | Err(Errno::SRCH) => {}
                Err(err) => return Err(err).with_context(|| format!("killing process {pid}")),
            }
            doomed.push((pid, fd));
        }
    }

    let deadline = Instant::now() + patience;
    for (pid, fd) in &doomed {
        let mut events = [PollFd::new(fd, PollFlags::IN)];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let timeout = Timespec::try_from(left).context("kill deadline")?;
            match poll(&mut events, Some(&timeout)) {
                Ok(0) => bail!("workload process {pid} is still running after SIGKILL"),
                Ok(_) => break,
                Err(Errno::INTR) => continue,
                Err(err) => return Err(err).context("waiting for a killed workload"),
            }
        }
    }
    for dir in dead {
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

/// Only Linux launches processes that outlive the runtime.
#[cfg(not(target_os = "linux"))]
pub(crate) fn reap(_tasks: &Path, _patience: std::time::Duration) -> Result<()> {
    Ok(())
}

/// Names this boot; empty where the kernel does not say.
pub(crate) fn boot() -> Result<String> {
    if !cfg!(target_os = "linux") {
        return Ok(String::new());
    }
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
