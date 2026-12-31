//! Real Linux namespace + chroot container backend (`LinuxProcessHypervisor`) for `hanzo-container`.
//!
//! Used automatically on Linux hosts where `/dev/kvm` is unavailable (for example, when K3s
//! `--hanzo-vm` runs inside an outer hardware-isolated `hanzo-vm` KVM microVM node).
//!
//! Isolates every workload container and `ExecSync` process inside its
//! unpacked OCI bundle `rootfs` and its Pod Sandbox CNI network namespace using Linux
//! `nsenter` + `unshare --mount --pid --uts --ipc --fork --propagation private` +
//! `unshare --root=<rootfs> --wd=<cwd>`.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
mod timed_exec;

use crate::Held;
use anyhow::{bail, ensure, Context, Result};

use crate::oci::{ProcessPlan, SharedMount, VmAssets, VmPlan};
use crate::runtime::{
    GuestExit, GuestProcessHandle, MicroVmInstance, SandboxHypervisor, SandboxState,
    SharedExitState, StdioSpec,
};

type PauseState = Arc<(Mutex<Option<(u32, u64)>>, Condvar)>;
// Both stream pumps serialize whole records and rotation on the same lock.
// Keep the directory pinned so a later path substitution cannot redirect a
// reopen. The RPC supplies only a container ID, never a path.
#[cfg(target_os = "linux")]
pub(crate) struct LogRotation {
    parent: File,
    path: PathBuf,
    writer: std::sync::Weak<Mutex<File>>,
}

#[cfg(target_os = "linux")]
impl LogRotation {
    pub(crate) fn open(path: &Path) -> Result<(Self, Arc<Mutex<File>>)> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir = path.parent().context("missing CRI log directory")?;
        ensure!(path.is_absolute(), "CRI log path must be absolute");
        // Walk from a pinned directory. A symlink in any ancestor must not
        // redirect creation of a missing container log or its parent.
        let mut parent = File::open("/")?;
        for part in dir.components().skip(1) {
            let Component::Normal(name) = part else {
                bail!("invalid CRI log directory");
            };
            use rustix::fs::{mkdirat, openat, Mode, OFlags};
            let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = match openat(&parent, name, flags, Mode::empty()) {
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(&parent, name, Mode::from_raw_mode(0o750)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(err) => return Err(err.into()),
                    }
                    openat(&parent, name, flags, Mode::empty())?
                }
                other => other?,
            };
            parent = File::from(fd);
        }
        let mut rotation = Self {
            parent,
            path: path.to_owned(),
            writer: std::sync::Weak::new(),
        };
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o640)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(rotation.pinned_path()?)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file() && meta.nlink() == 1, "invalid CRI log file");
        let writer = Arc::new(Mutex::new(file));
        rotation.writer = Arc::downgrade(&writer);
        Ok((rotation, writer))
    }

    fn pinned_path(&self) -> Result<PathBuf> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let parent = self.parent.metadata()?;
        let current = fs::symlink_metadata(self.path.parent().context("no log parent")?)?;
        ensure!(
            (parent.dev(), parent.ino()) == (current.dev(), current.ino()),
            "CRI log directory changed"
        );
        let root = PathBuf::from(format!("/proc/self/fd/{}", self.parent.as_raw_fd()));
        Ok(root.join(self.path.file_name().context("missing CRI log name")?))
    }

    pub(crate) fn reopen(&self) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let writer = self.writer.upgrade().context("CRI log closed")?;
        let mut active = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("CRI log unavailable"))?;
        let path = self.pinned_path()?;
        match fs::symlink_metadata(&path) {
            Ok(found) => {
                // An already-completed reopen is idempotent. Never adopt a
                // replacement file, symlink, FIFO or device.
                let old = active.metadata()?;
                ensure!(
                    (found.dev(), found.ino()) == (old.dev(), old.ino()),
                    "unexpected file at CRI log path"
                );
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                *active = OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .mode(0o640)
                    .open(path)?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
}

const HOST_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const CONTAINER_BOOTSTRAP_SH: &str = r#"
set -eu
umask 0022
CTR_PATH="${PATH:-/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin}"
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ROOTFS="$1"
CWD="$2"
HOSTNAME_VAL="$3"
UID_VAL="$4"
GID_VAL="$5"
EXTRA_GIDS="$6"
HC_BIN="$7"
READONLY_ROOTFS="$8"
CHECKS=0
if [ "$READONLY_ROOTFS" = checks ]; then
  CHECKS=1
  READONLY_ROOTFS=1
  [ -x "$HC_BIN" ] || exit 1
fi
NMOUNTS="$9"
shift 9
IMAGE_HOME="$1"
shift

mkdir_0755() {
  _dir="$1"
  case "$_dir" in
    "$ROOTFS"/*) ;;
    *) mkdir -p -m 0755 "$_dir"; return ;;
  esac
  _rel="${_dir#"$ROOTFS"/}"
  _cur="$ROOTFS"
  _old_ifs="$IFS"
  IFS='/'
  for _seg in $_rel; do
    [ -n "$_seg" ] || continue
    if [ "$_seg" = ".." ]; then
      echo "hanzo-container: refusing parent traversal in target path: $_dir" >&2
      exit 1
    fi
    _cur="$_cur/$_seg"
    if [ -L "$_cur" ]; then
      echo "hanzo-container: refusing symlink component in target path: $_cur" >&2
      exit 1
    fi
    if [ ! -e "$_cur" ]; then
      mkdir -m 0755 "$_cur"
      chmod 0755 "$_cur" 2>/dev/null || true
    fi
  done
  IFS="$_old_ifs"
}

chmod 0755 "$ROOTFS" 2>/dev/null || true
mkdir -p -m 0755 "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/tmp" "$ROOTFS/etc"
chmod 0755 "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/dev" "$ROOTFS/etc" 2>/dev/null || true
chmod 1777 "$ROOTFS/tmp" 2>/dev/null || true
# Set ownership only on image directories, before attaching any volumes.
# A mount or its children belong to the volume owner, including writable PVCs.
own_image_dir() {
  _dir="$1"
  shift
  case "$_dir" in
    ""|/|/root|/bin|/sbin|/usr|/etc|/lib|/lib64|/proc|/sys|/dev|/boot|/tmp|/var|/run) return 0 ;;
  esac
  _left="$NMOUNTS"
  while [ "$_left" -gt 0 ]; do
    if [ "$2" = "/" ]; then return 0; fi
    case "$_dir" in "$2"|"$2"/*) return 0 ;; esac
    shift 3
    _left=$((_left - 1))
  done
  _target="$ROOTFS$_dir"
  if [ -d "$_target" ] && [ ! -L "$_target" ] && [ "$(stat -c '%u' "$_target" 2>/dev/null || echo 0)" != "${UID_VAL}" ]; then
    chown -h "${UID_VAL}:${GID_VAL}" "$_target" 2>/dev/null || chmod 0777 "$_target" 2>/dev/null || true
  fi
}

if [ -z "$CWD" ]; then
  CWD="/"
fi
if [ "$CWD" != "/" ] && [ ! -d "${ROOTFS}${CWD}" ]; then
  mkdir_0755 "${ROOTFS}${CWD}" 2>/dev/null || CWD="/"
fi

if [ "$READONLY_ROOTFS" != "1" ] && [ "$UID_VAL" != "0" ]; then
  own_image_dir "$CWD" "$@"
  if [ "$IMAGE_HOME" != "$CWD" ]; then
    own_image_dir "$IMAGE_HOME" "$@"
  fi
fi

if [ "$CHECKS" = 1 ]; then
  mount --bind "$ROOTFS" "$ROOTFS" || exit 1
fi
mount -t proc proc "$ROOTFS/proc" 2>/dev/null || [ "$CHECKS" != 1 ]
if [ "$CHECKS" = 1 ]; then
  mount -o remount,ro,nosuid,nodev,noexec "$ROOTFS/proc" || exit 1
else
  mount -t sysfs -o ro,nosuid,noexec,nodev sysfs "$ROOTFS/sys" 2>/dev/null || true
fi

for dev in null zero random urandom full tty; do
  if [ "$CHECKS" = 1 ] && [ "$dev" = tty ]; then continue; fi
  if [ -e "/dev/$dev" ]; then
    [ -e "$ROOTFS/dev/$dev" ] || : > "$ROOTFS/dev/$dev"
    mount --bind "/dev/$dev" "$ROOTFS/dev/$dev" 2>/dev/null || true
  fi
done
ln -sf /proc/self/fd "$ROOTFS/dev/fd" 2>/dev/null || true
ln -sf /proc/self/fd/0 "$ROOTFS/dev/stdin" 2>/dev/null || true
ln -sf /proc/self/fd/1 "$ROOTFS/dev/stdout" 2>/dev/null || true
ln -sf /proc/self/fd/2 "$ROOTFS/dev/stderr" 2>/dev/null || true

if [ "$CHECKS" != 1 ] && [ -f /etc/resolv.conf ] && [ ! -s "$ROOTFS/etc/resolv.conf" ]; then
  cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf" 2>/dev/null || true
  chmod 0644 "$ROOTFS/etc/resolv.conf" 2>/dev/null || true
fi

if [ -n "$HOSTNAME_VAL" ]; then
  hostname "$HOSTNAME_VAL" 2>/dev/null || true
fi
ip link set lo up 2>/dev/null || true

i=0
while [ "$i" -lt "$NMOUNTS" ]; do
  SRC="$1"
  DST="$2"
  RO="$3"
  shift 3
  TARGET="${ROOTFS}${DST}"
  _rootfs_real="$(cd "$ROOTFS" && pwd -P)"
  _cur="$ROOTFS"
  _old_ifs="$IFS"
  IFS='/'
  for _seg in ${DST#/}; do
    [ -n "$_seg" ] || continue
    if [ "$_seg" = ".." ]; then
      IFS="$_old_ifs"
      echo "hanzo-container: refusing '..' in bind mount target: $DST" >&2
      exit 1
    fi
    _cur="$_cur/$_seg"
    if [ "$_cur" != "$TARGET" ] && [ -L "$_cur" ]; then
      IFS="$_old_ifs"
      echo "hanzo-container: refusing bind mount through symlink parent: $_cur" >&2
      exit 1
    fi
  done
  IFS="$_old_ifs"
  if [ -d "$SRC" ]; then
    if [ -L "$TARGET" ]; then
      echo "hanzo-container: refusing directory bind mount onto symlink: $TARGET" >&2
      exit 1
    fi
    mkdir_0755 "$TARGET"
    if [ -d "$TARGET" ]; then
      _target_real="$(cd "$TARGET" && pwd -P)"
      case "$_target_real" in
        "$_rootfs_real"|"$_rootfs_real"/*) ;;
        *)
          echo "hanzo-container: bind mount target escapes rootfs: $_target_real" >&2
          exit 1
          ;;
      esac
    fi
    mount --bind "$SRC" "$TARGET"
  elif [ -e "$SRC" ]; then
    mkdir_0755 "$(dirname "$TARGET")"
    if [ -L "$TARGET" ] && [ ! -e "$TARGET" ]; then
      rm -f "$TARGET"
    fi
    if [ -L "$TARGET" ]; then
      echo "hanzo-container: refusing file bind mount onto symlink: $TARGET" >&2
      exit 1
    fi
    if [ -d "$(dirname "$TARGET")" ]; then
      _parent_real="$(cd "$(dirname "$TARGET")" && pwd -P)"
      case "$_parent_real" in
        "$_rootfs_real"|"$_rootfs_real"/*) ;;
        *)
          echo "hanzo-container: bind mount target parent escapes rootfs: $_parent_real" >&2
          exit 1
          ;;
      esac
    fi
    if [ ! -e "$TARGET" ]; then
      : > "$TARGET"
      chmod 0644 "$TARGET" 2>/dev/null || true
    fi
    mount --bind "$SRC" "$TARGET"
  else
    echo "hanzo-container: bind mount source missing: $SRC -> $DST" >&2
    exit 1
  fi
  if [ "$CHECKS" = 1 ] && [ "$RO" = "1" ]; then
    mount -o remount,bind,ro,nosuid,nodev "$TARGET" || exit 1
  elif [ "$CHECKS" = 1 ]; then
    mount -o remount,bind,rw,nosuid,nodev "$TARGET" || exit 1
  elif [ "$RO" = "1" ]; then
    mount -o remount,bind,ro "$TARGET" || {
      echo "hanzo-container: failed to remount bind target read-only: $TARGET" >&2
      exit 1
    }
  fi
  i=$((i + 1))
done

if [ "$CHECKS" = 1 ]; then
  mount -o remount,bind,ro,nosuid,nodev "$ROOTFS" || exit 1
  export PATH="$CTR_PATH"
  exec "$HC_BIN" __chroot-exec "$ROOTFS" "$CWD" "$UID_VAL" "$GID_VAL" "$EXTRA_GIDS" -- "$@"
fi
UNSHARE_BIN="$(command -v unshare)"
CHROOT_BIN="$(command -v chroot || true)"
export PATH="$CTR_PATH"
if [ -z "$HC_BIN" ] || [ ! -x "$HC_BIN" ]; then
  for _cand in "${HANZO_CONTAINER_BIN:-}" /run/hanzo-bin/hanzo-container /opt/hanzo-stage3/bin-zap/hanzo-container; do
    if [ -n "$_cand" ] && [ -x "$_cand" ]; then
      HC_BIN="$_cand"
      break
    fi
  done
fi
if [ -n "$HC_BIN" ] && [ -x "$HC_BIN" ]; then
  exec "$HC_BIN" __chroot-exec "$ROOTFS" "$CWD" "$UID_VAL" "$GID_VAL" "$EXTRA_GIDS" -- "$@"
fi
if [ "$UID_VAL" != "0" ] || [ "$GID_VAL" != "0" ]; then
  if [ -n "$CHROOT_BIN" ]; then
    if [ "$EXTRA_GIDS" != "-" ]; then
      exec "$CHROOT_BIN" --userspec="${UID_VAL}:${GID_VAL}" --groups="${EXTRA_GIDS}" "$ROOTFS" "$@"
    fi
    exec "$CHROOT_BIN" --userspec="${UID_VAL}:${GID_VAL}" "$ROOTFS" "$@"
  fi
fi
exec "$UNSHARE_BIN" --root="$ROOTFS" --wd="$CWD" -- "$@"
"#;

fn is_hanzo_container_exe(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("hanzo-container"))
}

fn resolve_hc_bin_from(current_exe: Option<PathBuf>, env_bin: Option<PathBuf>) -> PathBuf {
    if let Some(p) = current_exe {
        let s = p.to_string_lossy();
        let cand = match s.strip_suffix(" (deleted)") {
            Some(stripped) => PathBuf::from(stripped),
            None => p,
        };
        if is_hanzo_container_exe(&cand) && cand.is_file() {
            return cand;
        }
    }
    if let Some(cand) = env_bin {
        if is_hanzo_container_exe(&cand) && cand.is_file() {
            return cand;
        }
    }
    PathBuf::new()
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Format current UTC time as RFC3339Nano (e.g. `2026-12-23T10:50:01.123456789Z`)
/// as required by Kubernetes CRI container log format.
pub(crate) fn format_rfc3339_nano_utc(dur: Duration) -> String {
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{nanos:09}Z")
}

fn current_rfc3339_nano() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_rfc3339_nano_utc(dur)
}

fn find_host_binary(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn open_output_file(path: &str, append: bool) -> Option<File> {
    if path.is_empty() {
        return None;
    }
    let p = Path::new(path);
    if let Ok(meta) = fs::metadata(p) {
        if !meta.file_type().is_file() {
            // Containerd passes named FIFOs for stdout/stderr; open write-only without truncate.
            return OpenOptions::new().write(true).open(p).ok();
        }
    }
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(p)
        .ok()
}

// A guest frame can hold several lines or only part of one. Preserve the
// original bytes and serialize timestamps, tags and payloads with rotation.
pub(crate) fn write_cri_log(
    file: &Mutex<File>,
    stream: &str,
    bytes: &[u8],
    complete: bool,
) -> io::Result<()> {
    let mut file = file
        .lock()
        .map_err(|_| io::Error::other("CRI log unavailable"))?;
    for chunk in bytes.split_inclusive(|b| *b == b'\n') {
        let (line, flag) = match chunk.strip_suffix(b"\n") {
            Some(line) => (line.strip_suffix(b"\r").unwrap_or(line), 'F'),
            None => (chunk, if complete { 'F' } else { 'P' }),
        };
        write!(file, "{} {stream} {flag} ", current_rfc3339_nano())?;
        file.write_all(line)?;
        file.write_all(b"\n")?;
    }
    Ok(())
}

fn pipe_to_cri_log<R: Read>(reader: R, stream_name: &'static str, file: Arc<Mutex<File>>) {
    let mut br = BufReader::new(reader);
    let mut buf = Vec::with_capacity(1024);
    loop {
        buf.clear();
        match br.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                let _ = write_cri_log(&file, stream_name, &buf, true);
            }
            Err(_) => break,
        }
    }
}

fn pipe_raw<R: Read>(mut reader: R, mut file: Option<File>) {
    if let Some(ref mut f) = file {
        let _ = io::copy(&mut reader, f);
        let _ = f.flush();
    } else {
        let _ = io::copy(&mut reader, &mut io::sink());
    }
}

fn proc_direct_children(parent_pid: u32) -> Vec<u32> {
    // Fast path when CONFIG_PROC_CHILDREN is enabled.
    let children_path = format!("/proc/{parent_pid}/task/{parent_pid}/children");
    if let Ok(raw) = fs::read_to_string(&children_path) {
        let mut kids = Vec::new();
        for tok in raw.split_whitespace() {
            if let Ok(pid) = tok.parse::<u32>() {
                kids.push(pid);
            }
        }
        return kids;
    }
    // Universal fallback: scan `/proc/<pid>/stat` (4th field is PPID after `)`).
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut kids = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == parent_pid {
            continue;
        }
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // Format: `<pid> (<comm>) <state> <ppid> ...` — split on last `)` because comm may contain spaces/parens.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        if let Some(ppid) = rest
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u32>().ok())
        {
            if ppid == parent_pid {
                kids.push(pid);
            }
        }
    }
    kids
}

fn collect_descendant_pids(root_pid: u32, depth: usize, out: &mut Vec<u32>) {
    if depth == 0 {
        return;
    }
    for child_pid in proc_direct_children(root_pid) {
        collect_descendant_pids(child_pid, depth - 1, out);
        out.push(child_pid);
    }
}

pub(crate) fn send_posix_signal(pid: u32, signal: u32) {
    let Some(kill_bin) = find_host_binary("kill") else {
        return;
    };
    let mut targets = Vec::new();
    collect_descendant_pids(pid, 4, &mut targets);
    targets.push(pid);
    for target in targets {
        let _ = Command::new(&kill_bin)
            .arg(format!("-{signal}"))
            .arg(target.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Real Linux namespace + chroot container backend (zero `unsafe`, zero `containerd`).
#[derive(Debug, Default)]
pub struct LinuxProcessHypervisor {
    next_pid: AtomicU32,
    tasks: Option<PathBuf>,
}

impl LinuxProcessHypervisor {
    pub fn new() -> Self {
        Self::recording(None)
    }

    pub(crate) fn recording(tasks: Option<PathBuf>) -> Self {
        Self {
            next_pid: AtomicU32::new(2000),
            tasks,
        }
    }
}

struct LinuxSandboxInstance {
    #[cfg(target_os = "linux")]
    scopes: crate::linux_cgroup::Scopes,
    state: Mutex<SandboxState>,
    netns_path: Option<PathBuf>,
    hostname: Option<String>,
    next_pid: Arc<AtomicU32>,
    tasks: Option<PathBuf>,
}

/// Lightweight pause handle representing the Pod Sandbox itself when running inside a KVM guest.
struct SandboxPauseHandle {
    pid: u32,
    exit_state: PauseState,
}

impl GuestProcessHandle for SandboxPauseHandle {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn send_signal(&self, signal: u32) -> Result<()> {
        if matches!(signal, 2 | 9 | 15) {
            let (lock, cvar) = &*self.exit_state;
            let mut st = lock.held();
            if st.is_none() {
                *st = Some((128 + signal, now_unix_ns()));
                cvar.notify_all();
            }
        }
        Ok(())
    }

    fn resize_pty(&self, _rows: u16, _cols: u16) -> Result<()> {
        Ok(())
    }

    fn close_stdin(&self) -> Result<()> {
        Ok(())
    }

    fn try_exit_status(&self) -> Option<(u32, u64)> {
        *self.exit_state.0.held()
    }

    fn wait_exit(&self) -> Option<(u32, u64)> {
        let (lock, cvar) = &*self.exit_state;
        let guard = lock.held();
        if let Some(st) = *guard {
            return Some(st);
        }
        let (guard, _) = cvar
            .wait_timeout_while(guard, Duration::from_secs(60), |st| st.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    }
}

struct LinuxProcessHandle {
    #[cfg(target_os = "linux")]
    rotation: Option<LogRotation>,
    started: Option<u64>,
    exec_deadline: Option<std::time::Instant>,
    pid: u32,
    exit_state: SharedExitState,
}

impl GuestProcessHandle for LinuxProcessHandle {
    #[cfg(target_os = "linux")]
    fn reopen_container_log(&self) -> Result<()> {
        ensure!(
            matches!(*self.exit_state.0.held(), GuestExit::Running),
            "process not running"
        );
        self.rotation.as_ref().context("no CRI writer")?.reopen()
    }

    fn local_start_ticks(&self) -> Option<u64> {
        self.started
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn send_signal(&self, signal: u32) -> Result<()> {
        // Stop and Remove may both target a completed task. Its PID may
        // already belong to a different process.
        match *self.exit_state.0.held() {
            GuestExit::Exited(..) => return Ok(()),
            GuestExit::Lost => bail!("process exit unconfirmed"),
            GuestExit::Running => {}
        }
        // Only the reaper can safely cancel a timed-out exec. It owns
        // the unreaped child even if CRI's wait for cleanup expires.
        ensure!(
            self.exec_deadline.is_none_or(|end| std::time::Instant::now() < end),
            "timed exec cleanup already owned by reaper"
        );
        send_posix_signal(self.pid, signal);
        Ok(())
    }

    fn resize_pty(&self, _rows: u16, _cols: u16) -> Result<()> {
        Ok(())
    }

    fn close_stdin(&self) -> Result<()> {
        Ok(())
    }

    fn try_exit_status(&self) -> Option<(u32, u64)> {
        self.exit_state.0.held().status()
    }

    fn exit_lost(&self) -> bool {
        matches!(*self.exit_state.0.held(), GuestExit::Lost)
    }

    fn wait_exit(&self) -> Option<(u32, u64)> {
        // The command deadline is enforced by the reaper. Allow one
        // additional second to reap and confirm both pipes have drained.
        self.wait_exit_for(self.exec_deadline.map_or(Duration::from_secs(60), |end| {
            end.saturating_duration_since(std::time::Instant::now()) + Duration::from_secs(1)
        }))
    }

    fn wait_exit_for(&self, budget: Duration) -> Option<(u32, u64)> {
        let (lock, cvar) = &*self.exit_state;
        let guard = lock.held();
        let (guard, _) = cvar
            .wait_timeout_while(guard, budget, |st| matches!(st, GuestExit::Running))
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.status()
    }
}

impl MicroVmInstance for LinuxSandboxInstance {
    fn start(&self) -> Result<()> {
        let mut st = self.state.held();
        ensure!(
            matches!(*st, SandboxState::Created | SandboxState::Checkpointed),
            "cannot start sandbox from state {:?}",
            *st
        );
        *st = SandboxState::Running;
        Ok(())
    }

    fn wait_ready(&self) -> Result<()> {
        let st = *self.state.held();
        ensure!(
            st == SandboxState::Running,
            "sandbox is not running (state={:?})",
            st
        );
        Ok(())
    }

    fn pause(&self) -> Result<()> {
        let mut st = self.state.held();
        ensure!(
            *st == SandboxState::Running,
            "cannot pause sandbox from state {:?}",
            *st
        );
        *st = SandboxState::Paused;
        Ok(())
    }

    fn resume(&self) -> Result<()> {
        let mut st = self.state.held();
        ensure!(
            *st == SandboxState::Paused,
            "cannot resume sandbox from state {:?}",
            *st
        );
        *st = SandboxState::Running;
        Ok(())
    }

    fn snapshot(&self, _dir: &Path) -> Result<bool> {
        Ok(false)
    }

    fn stop(&self) -> Result<()> {
        *self.state.held() = SandboxState::Stopped;
        Ok(())
    }

    fn spawn_process(
        &self,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_task("", false, process, stdio)
    }

    fn spawn_task(
        &self,
        _id: &str,
        _exec: bool,
        process: &ProcessPlan,
        stdio: &StdioSpec,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_inner(_id, _exec, process, stdio, None)
    }

    #[cfg(target_os = "linux")]
    fn spawn_timed_exec(
        &self,
        id: &str,
        process: &ProcessPlan,
        stdio: &StdioSpec,
        deadline: std::time::Instant,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        self.spawn_inner(id, true, process, stdio, Some(deadline))
    }
}

// Reserve every worker before starting the process. The launch lock hands
// over all three handles together. On any error workers see empty slots,
// so a failed start cannot leave a writer outside the runtime inventory.
#[derive(Default)]
struct Launch {
    #[cfg(target_os = "linux")]
    child: Option<timed_exec::OwnedChild>,
    #[cfg(not(target_os = "linux"))]
    child: Option<std::process::Child>,
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    // The reaper owns the launch until wait completes. Both pipes can reach
    // EOF while the child is still running and kubelet may still rotate.
    log: Option<Arc<Mutex<File>>>,
}

impl Launch {
    fn spawn(
        cmd: &mut Command,
        _deadline: Option<std::time::Instant>,
        log: Option<Arc<Mutex<File>>>,
        reserve: impl FnOnce(Arc<Mutex<Self>>) -> io::Result<()>,
    ) -> io::Result<(u32, Option<u64>)> {
        let launch = Arc::new(Mutex::new(Self {
            log,
            ..Self::default()
        }));
        let mut slots = launch.held();
        reserve(Arc::clone(&launch))?;

        #[cfg(target_os = "linux")]
        let mut child = timed_exec::OwnedChild::spawn(cmd, _deadline)?;
        #[cfg(not(target_os = "linux"))]
        let mut child = cmd.spawn()?;
        #[cfg(target_os = "linux")]
        let process = &mut child.process;
        #[cfg(not(target_os = "linux"))]
        let process = &mut child;
        let pid = process.id();
        slots.stdout = process.stdout.take();
        slots.stderr = process.stderr.take();
        slots.child = Some(child);
        Ok((pid, crate::process_memory::birth(pid)))
    }

    fn pump<R: Read + 'static>(
        launch: Arc<Mutex<Self>>,
        take: fn(&mut Self) -> Option<R>,
        stream: &'static str,
        path: &str,
    ) -> io::Result<std::thread::JoinHandle<()>> {
        let path = path.to_owned();
        std::thread::Builder::new()
            .name(format!("hc-{stream}"))
            .spawn(move || {
                let (reader, log) = {
                    let mut slots = launch.held();
                    let Some(reader) = take(&mut slots) else {
                        return;
                    };
                    (reader, slots.log.clone())
                };
                if let Some(file) = log {
                    pipe_to_cri_log(reader, stream, file);
                } else {
                    pipe_raw(reader, open_output_file(&path, false));
                }
            })
    }
}

impl LinuxSandboxInstance {
    fn spawn_inner(
        &self,
        _id: &str,
        _exec: bool,
        process: &ProcessPlan,
        stdio: &StdioSpec,
        deadline: Option<std::time::Instant>,
    ) -> Result<Arc<dyn GuestProcessHandle>> {
        let st = *self.state.held();
        ensure!(
            st == SandboxState::Running,
            "cannot spawn process when sandbox is in state {:?}",
            st
        );

        // Sandbox pause process has no unpacked OCI workload rootfs.
        let Some(ref rootfs) = process.rootfs else {
            let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::new(SandboxPauseHandle {
                pid,
                exit_state: Arc::new((Mutex::new(None), Condvar::new())),
            }));
        };

        ensure!(
            !process.args.is_empty(),
            "container process args must not be empty"
        );
        ensure!(
            rootfs.is_dir(),
            "container rootfs directory does not exist: {}",
            rootfs.display()
        );

        let unshare_bin = find_host_binary("unshare")
            .ok_or_else(|| anyhow::anyhow!("unshare binary not found in {HOST_SAFE_PATH}"))?;
        let sh_bin = find_host_binary("sh")
            .ok_or_else(|| anyhow::anyhow!("sh binary not found in {HOST_SAFE_PATH}"))?;

        let use_netns = self.netns_path.as_ref().filter(|p| p.exists());
        let checks = crate::checks::requested(process);
        if checks {
            ensure!(!_exec && process.readonly_rootfs, "private checks require isolated bootstrap");
            #[cfg(target_os = "linux")]
            crate::checks::isolated_net(use_netns.map(PathBuf::as_path))?;
            #[cfg(not(target_os = "linux"))]
            bail!("private checks require Linux mount enforcement");
            for m in &process.mounts {
                let (_, resolved) = resolve_path_in_rootfs(rootfs, &m.guest_path)?;
                ensure!(resolved == m.guest_path && fs::canonicalize(&m.host_path)? == Path::new(&m.host_path),
                    "private checks mount path is not canonical");
            }
        }
        let mut cmd = if let Some(netns) = use_netns {
            let nsenter_bin = find_host_binary("nsenter")
                .ok_or_else(|| anyhow::anyhow!("nsenter binary not found in {HOST_SAFE_PATH}"))?;
            let mut c = Command::new(nsenter_bin);
            c.arg(format!("--net={}", netns.display()))
                .arg("--")
                .arg(&unshare_bin);
            c
        } else {
            Command::new(&unshare_bin)
        };

        let (uid_arg, gid_arg, groups_arg) = format_user_spec(&process.user);
        let hc_bin = resolve_hc_bin_from(
            std::env::current_exe().ok(),
            std::env::var_os("HANZO_CONTAINER_BIN").map(PathBuf::from),
        );
        if checks {
            ensure!(std::env::current_exe()? == hc_bin && hc_bin.is_file(),
                "private checks require the running hanzo-container helper");
        }
        let resolved_cwd = if process.cwd.is_empty() {
            "/".to_string()
        } else {
            resolve_path_in_rootfs(rootfs, &process.cwd)?.1
        };
        let home = process
            .env
            .get("HOME")
            .cloned()
            .unwrap_or_else(|| default_home_for_user(rootfs, process.user.uid));
        #[cfg(target_os = "linux")]
        if deadline.is_some() {
            // Keep namespace init tied to unshare even on launcher failure.
            cmd.arg("--kill-child=KILL");
        }
        if checks && crate::checks::offline(process)? {
            // The receiver alone joins Pod networking. The source worker and
            // key creator get a fresh network namespace with no interfaces but lo.
            cmd.arg("--net");
        }
        cmd.args([
            "--mount",
            "--pid",
            "--uts",
            "--ipc",
            "--fork",
            "--propagation",
            "private",
        ]);
        if let Some(tasks) = &self.tasks {
            cmd.arg(&sh_bin)
                .args(["-eu", "-c", crate::tasks::RECORD_SH, "--"])
                .arg(tasks);
        }
        cmd.arg(&sh_bin)
            .args(["-eu", "-c", CONTAINER_BOOTSTRAP_SH, "--"])
            .arg(rootfs)
            .arg(&resolved_cwd)
            .arg(self.hostname.as_deref().unwrap_or(""))
            .arg(uid_arg)
            .arg(gid_arg)
            .arg(groups_arg)
            .arg(&hc_bin)
            .arg(if checks {
                "checks"
            } else if process.readonly_rootfs {
                "1"
            } else {
                "0"
            })
            .arg(process.mounts.len().to_string())
            .arg(image_home(rootfs, &home));

        for m in &process.mounts {
            append_mount_args(&mut cmd, rootfs, m)?;
        }
        cmd.args(&process.args);

        // Isolate container environment: clear host env and pass only container env.
        cmd.env_clear()
            .env("PATH", HOST_SAFE_PATH)
            .env("HOME", if checks { String::from("/tmp") } else { home });
        if checks {
            cmd.envs(crate::checks::environment(process)?);
        } else {
            cmd.envs(&process.env);
        }

        if !stdio.stdin.is_empty() {
            if let Ok(in_file) = OpenOptions::new().read(true).open(&stdio.stdin) {
                cmd.stdin(Stdio::from(in_file));
            } else {
                cmd.stdin(Stdio::null());
            }
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        #[cfg(target_os = "linux")]
        let (rotation, cri_log_file) = if stdio.cri_log_format && !stdio.stdout.is_empty() {
            let (rotation, writer) = LogRotation::open(Path::new(&stdio.stdout))?;
            (Some(rotation), Some(writer))
        } else {
            (None, None)
        };
        #[cfg(not(target_os = "linux"))]
        let cri_log_file = if stdio.cri_log_format && !stdio.stdout.is_empty() {
            open_output_file(&stdio.stdout, true).map(|f| Arc::new(Mutex::new(f)))
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        let scope = self.scopes.attach(_id, _exec, &mut cmd)?;
        let exit_state = Arc::new((Mutex::new(GuestExit::Running), Condvar::new()));
        let exit_state_bg = Arc::clone(&exit_state);
        #[cfg(target_os = "linux")]
        let tasks = self.tasks.clone();
        let (pid, started) = Launch::spawn(&mut cmd, deadline, cri_log_file, |launch| {
            let stdout = Launch::pump(
                Arc::clone(&launch),
                |s| s.stdout.take(),
                "stdout",
                &stdio.stdout,
            )?;
            let stderr = Launch::pump(
                Arc::clone(&launch),
                |s| s.stderr.take(),
                "stderr",
                &stdio.stderr,
            )?;
            std::thread::Builder::new()
                .name("hc-reap".into())
                .spawn(move || {
                    let Some(mut child) = launch.held().child.take() else {
                        return;
                    };
                    // Enforce the deadline before joining either drainer.
                    #[cfg(target_os = "linux")]
                    child.enforce_deadline();
                    let _ = stdout.join();
                    let _ = stderr.join();
                    let exit = match child.wait() {
                        Ok(status) => {
                            let code = status.code().map(|c| c as u32);
                            #[cfg(unix)]
                            let code = {
                                use std::os::unix::process::ExitStatusExt;
                                code.or_else(|| status.signal().map(|s| 128 + s as u32))
                            };
                            GuestExit::Exited(code.unwrap_or(1), now_unix_ns())
                        }
                        Err(_) => GuestExit::Lost,
                    };
                    #[cfg(target_os = "linux")]
                    drop(scope);
                    #[cfg(target_os = "linux")]
                    if let Some(tasks) = tasks {
                        crate::tasks::forget(&tasks.join(child.process.id().to_string()));
                    }
                    let (lock, cvar) = &*exit_state_bg;
                    *lock.held() = exit;
                    drop(launch);
                    cvar.notify_all();
                })?;
            Ok(())
        })
        .with_context(|| {
            format!(
                "spawning Linux namespace container {:?} in rootfs {}",
                process.args,
                rootfs.display()
            )
        })?;

        Ok(Arc::new(LinuxProcessHandle {
            #[cfg(target_os = "linux")]
            rotation,
            pid,
            started,
            exec_deadline: deadline,
            exit_state,
        }))
    }
}

// Pass HOME through to the process unchanged. Only a canonical absolute
// image path can be used for ownership changes during bootstrap.
fn image_home<'a>(rootfs: &Path, home: &'a str) -> &'a str {
    if home.starts_with('/') && resolve_path_in_rootfs(rootfs, home).is_ok_and(|(_, p)| p == home) {
        home
    } else {
        ""
    }
}

fn default_home_for_user(rootfs: &Path, uid: u32) -> String {
    if let Ok(passwd) = fs::read_to_string(rootfs.join("etc/passwd")) {
        for line in passwd.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split(':');
            let _name = fields.next();
            let _pw = fields.next();
            let entry_uid = fields.next();
            let _gid = fields.next();
            let _gecos = fields.next();
            let home = fields.next();
            if entry_uid.and_then(|s| s.parse::<u32>().ok()) == Some(uid) {
                if let Some(dir) = home.filter(|d| !d.is_empty()) {
                    return dir.to_string();
                }
                break;
            }
        }
    }
    if uid == 0 {
        "/root".to_string()
    } else {
        "/".to_string()
    }
}

fn format_user_spec(user: &crate::oci::OciUser) -> (String, String, String) {
    let groups = if user.additional_gids.is_empty() {
        "-".to_string()
    } else {
        user.additional_gids
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    (user.uid.to_string(), user.gid.to_string(), groups)
}

const MAX_SYMLINK_DEPTH: usize = 16;

#[derive(Debug, Clone)]
enum PendingComponent {
    Root,
    Parent,
    Normal(OsString),
}

fn push_path_components_front(queue: &mut VecDeque<PendingComponent>, path: &Path) {
    let mut items = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Prefix(_) => items.push(PendingComponent::Root),
            Component::CurDir => {}
            Component::ParentDir => items.push(PendingComponent::Parent),
            Component::Normal(seg) => items.push(PendingComponent::Normal(seg.to_os_string())),
        }
    }
    for item in items.into_iter().rev() {
        queue.push_front(item);
    }
}

/// Safely resolve `guest_path` strictly inside `rootfs`, evaluating both absolute
/// (e.g. `var/run -> /run`) and relative symlinks relative to `rootfs` while clamping
/// `..` traversal so resolution can never escape above `rootfs`.
///
/// Returns `(host_path, container_abs_path)` where `host_path` is strictly under `rootfs`
/// and `container_abs_path` is the symlink-free in-container path starting with `/`.
fn resolve_path_in_rootfs(rootfs: &Path, guest_path: &str) -> Result<(PathBuf, String)> {
    let mut resolved: Vec<OsString> = Vec::new();
    let mut pending: VecDeque<PendingComponent> = VecDeque::new();
    push_path_components_front(&mut pending, Path::new(guest_path));

    let mut symlinks_followed = 0usize;
    while let Some(comp) = pending.pop_front() {
        match comp {
            PendingComponent::Root => resolved.clear(),
            PendingComponent::Parent => {
                resolved.pop();
            }
            PendingComponent::Normal(seg) => {
                let mut candidate = rootfs.to_path_buf();
                for part in &resolved {
                    candidate.push(part);
                }
                candidate.push(&seg);

                if let Ok(meta) = fs::symlink_metadata(&candidate) {
                    if meta.file_type().is_symlink() {
                        symlinks_followed += 1;
                        ensure!(
                            symlinks_followed <= MAX_SYMLINK_DEPTH,
                            "symlink depth exceeded while resolving '{guest_path}' inside rootfs {}",
                            rootfs.display()
                        );
                        let target = fs::read_link(&candidate).with_context(|| {
                            format!("reading symlink {}", candidate.display())
                        })?;
                        push_path_components_front(&mut pending, &target);
                        continue;
                    }
                }
                resolved.push(seg);
            }
        }
    }

    let mut host_path = rootfs.to_path_buf();
    let mut container_path = String::new();
    for seg in &resolved {
        host_path.push(seg);
        container_path.push('/');
        container_path.push_str(&seg.to_string_lossy());
    }
    if container_path.is_empty() {
        container_path.push('/');
    }
    Ok((host_path, container_path))
}

#[cfg(test)]
pub(crate) fn resolve_in_rootfs(rootfs: &Path, guest_path: &str) -> Result<PathBuf> {
    Ok(resolve_path_in_rootfs(rootfs, guest_path)?.0)
}

fn append_mount_args(cmd: &mut Command, rootfs: &Path, m: &SharedMount) -> Result<()> {
    let (_, resolved_dst) = resolve_path_in_rootfs(rootfs, &m.guest_path)?;
    cmd.arg(&m.host_path)
        .arg(resolved_dst)
        .arg(if m.read_only { "1" } else { "0" });
    Ok(())
}

impl SandboxHypervisor for LinuxProcessHypervisor {
    fn create_vm(
        &self,
        plan: &VmPlan,
        assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        self.create_vm_for_pod(plan, assets, restore_snapshot_dir, None)
    }

    fn create_vm_for_pod(
        &self,
        plan: &VmPlan,
        _assets: &VmAssets,
        restore_snapshot_dir: Option<&Path>,
        _pod: Option<(&str, &str)>,
    ) -> Result<Arc<dyn MicroVmInstance>> {
        ensure!(
            !plan.own_kernel(),
            "sandbox '{}' asked for its own kernel; this node runs pods on a shared one",
            plan.sandbox_id
        );
        if let Some(dir) = restore_snapshot_dir {
            bail!(
                "memory snapshot restore ({}) requires KVM hardware virtualization",
                dir.display()
            );
        }
        let netns_path = plan.network.as_ref().and_then(|n| n.netns_path.clone());
        let base = self.next_pid.fetch_add(100, Ordering::Relaxed);
        Ok(Arc::new(LinuxSandboxInstance {
            #[cfg(target_os = "linux")]
            scopes: crate::linux_cgroup::Scopes::configured(_pod)?,
            state: Mutex::new(SandboxState::Created),
            netns_path,
            hostname: plan.hostname.clone(),
            next_pid: Arc::new(AtomicU32::new(base + 1)),
            tasks: self.tasks.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_failure_precedes_process_creation() {
        let tmp = tempfile::tempdir().unwrap();
        for ready in 0..=2 {
            // Attempting the executable before reserving every thread would
            // return NotFound instead of the injected reservation failure.
            let mut cmd = Command::new(tmp.path().join("missing"));
            let mut workers = Vec::new();
            let result = Launch::spawn(&mut cmd, None, None, |launch| {
                if ready >= 1 {
                    workers.push(Launch::pump(
                        Arc::clone(&launch),
                        |s| s.stdout.take(),
                        "stdout",
                        "",
                    )?);
                }
                if ready == 2 {
                    workers.push(Launch::pump(launch, |s| s.stderr.take(), "stderr", "")?);
                }
                Err(io::ErrorKind::WouldBlock.into())
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            for worker in workers {
                worker.join().unwrap();
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn launch_hands_off_child_and_streams_together_or_none() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        let err = tmp.path().join("err");
        for success in [false, true] {
            let mut cmd = if success {
                Command::new("sh")
            } else {
                Command::new(tmp.path().join("missing"))
            };
            cmd.args(["-c", "printf out; printf err >&2; exit 17"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut workers = Vec::new();
            let mut reaper = None;
            let result = Launch::spawn(&mut cmd, None, None, |launch| {
                workers.push(Launch::pump(
                    Arc::clone(&launch),
                    |s| s.stdout.take(),
                    "stdout",
                    out.to_str().unwrap(),
                )?);
                workers.push(Launch::pump(
                    Arc::clone(&launch),
                    |s| s.stderr.take(),
                    "stderr",
                    err.to_str().unwrap(),
                )?);
                reaper = Some(std::thread::spawn(move || {
                    let child = launch.lock().unwrap().child.take();
                    child.map(|mut child| child.wait().unwrap().code().unwrap())
                }));
                Ok(())
            });
            let exit = reaper.unwrap().join().unwrap();
            for worker in workers {
                worker.join().unwrap();
            }
            if success {
                result.unwrap();
                assert_eq!(exit, Some(17));
                assert_eq!(fs::read(&out).unwrap(), b"out");
                assert_eq!(fs::read(&err).unwrap(), b"err");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
                assert_eq!(exit, None);
                assert!(!out.exists() && !err.exists());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cri_reopen_swaps_both_streams_without_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("app/0.log");
        let (rotation, writer) = LogRotation::open(&path).unwrap();
        let process = LinuxProcessHandle {
            started: None,
            exec_deadline: None,
            pid: 0,
            exit_state: Arc::new((Mutex::new(GuestExit::Running), Condvar::new())),
            rotation: Some(rotation),
        };
        for i in 0..3 {
            let old = path.with_extension(format!("log.{i}"));
            pipe_to_cri_log(&b"before\n"[..], "stdout", writer.clone());
            fs::rename(&path, &old).unwrap();
            process.reopen_container_log().unwrap();
            assert!(path.is_file());
            pipe_to_cri_log(&b"after\n"[..], "stderr", writer.clone());
            process.reopen_container_log().unwrap();
            pipe_to_cri_log(&b"again\n"[..], "stdout", writer.clone());
            let contents = fs::read_to_string(&path).unwrap();
            assert_eq!(contents.lines().count(), 2);
            assert!(contents.contains(" stderr F after\n"));
            assert!(contents.ends_with(" stdout F again\n"));
            assert!(fs::read_to_string(old).unwrap().ends_with(" stdout F before\n"));
        }
        // Both drainers have reached EOF. Only the reaper still holds the launch.
        let weak = Arc::downgrade(&writer);
        let launch = Arc::new(Mutex::new(Launch {
            log: Some(writer),
            ..Launch::default()
        }));
        for stream in ["stdout", "stderr"] {
            Launch::pump(Arc::clone(&launch), |_| Some(io::empty()), stream, "")
                .unwrap()
                .join()
                .unwrap();
        }
        fs::remove_file(&path).unwrap();
        process.reopen_container_log().unwrap();
        assert!(path.is_file());
        *process.exit_state.0.lock().unwrap() = GuestExit::Lost;
        assert!(process.exit_lost());
        assert!(process.reopen_container_log().is_err());
        drop(launch);
        assert!(weak.upgrade().is_none());
        assert_eq!(process.wait_exit(), None);
        *process.exit_state.0.lock().unwrap() = GuestExit::Exited(0, 1);
        assert!(process.reopen_container_log().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cri_reopen_refuses_replacements_and_keeps_writer_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("app/0.log");
        let old = tmp.path().join("app/0.log.old");
        let other = tmp.path().join("other");
        fs::write(&other, b"untouched").unwrap();
        let (rotation, writer) = LogRotation::open(&path).unwrap();
        fs::rename(&path, &old).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(rotation.reopen().is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(rotation.reopen().is_err());
        fs::remove_file(&path).unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"untouched");
        fs::rename(&old, &path).unwrap(); // kubelet rolls back on RPC failure
        pipe_to_cri_log(&b"retained\n"[..], "stdout", writer.clone());
        assert!(fs::read_to_string(&path).unwrap().ends_with(" stdout F retained\n"));
        fs::rename(tmp.path().join("app"), tmp.path().join("moved")).unwrap();
        fs::create_dir(tmp.path().join("app")).unwrap();
        assert!(rotation.reopen().is_err());
        assert!(!path.exists());
    }

    #[test]
    fn formats_user_spec_for_root_and_non_root() {
        let root = crate::oci::OciUser::default();
        assert_eq!(
            format_user_spec(&root),
            ("0".into(), "0".into(), "-".into())
        );
        let non_root = crate::oci::OciUser {
            uid: 1000,
            gid: 1000,
            additional_gids: vec![995, 44],
        };
        assert_eq!(
            format_user_spec(&non_root),
            ("1000".into(), "1000".into(), "995,44".into())
        );
    }

    #[test]
    fn resolves_default_home_from_passwd_and_uid_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(default_home_for_user(tmp.path(), 0), "/root");
        assert_eq!(default_home_for_user(tmp.path(), 1000), "/");

        let etc = tmp.path().join("etc");
        fs::create_dir_all(&etc).unwrap();
        fs::write(
            etc.join("passwd"),
            "# comment\nroot:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\nempty:x:2000:2000:::/bin/false\n",
        )
        .unwrap();

        assert_eq!(default_home_for_user(tmp.path(), 0), "/root");
        assert_eq!(default_home_for_user(tmp.path(), 1000), "/home/app");
        assert_eq!(default_home_for_user(tmp.path(), 2000), "/");
        assert_eq!(default_home_for_user(tmp.path(), 65532), "/");
    }

    #[test]
    fn formats_rfc3339_nano_utc_accurately() {
        assert_eq!(
            format_rfc3339_nano_utc(Duration::new(0, 0)),
            "1970-01-01T00:00:00.000000000Z"
        );
        assert_eq!(
            format_rfc3339_nano_utc(Duration::new(1_700_000_000, 123_456_789)),
            "2023-11-14T22:13:20.123456789Z"
        );
    }

    #[test]
    fn writes_cri_formatted_log_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("app/0.log");
        let file = open_output_file(log_path.to_str().unwrap(), true).unwrap();
        let shared = Arc::new(Mutex::new(file));
        pipe_to_cri_log(&b"hello world\nsecond line"[..], "stdout", Arc::clone(&shared));
        pipe_to_cri_log(&b"warn msg\n"[..], "stderr", shared);

        let content = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with(" stdout F hello world"), "{}", lines[0]);
        assert!(lines[1].ends_with(" stdout F second line"), "{}", lines[1]);
        assert!(lines[2].ends_with(" stderr F warn msg"), "{}", lines[2]);
    }

    #[test]
    fn bootstrap_script_fails_closed_on_missing_bind_mount() {
        assert!(CONTAINER_BOOTSTRAP_SH.contains("umask 0022"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("mkdir_0755()"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("mount -t sysfs -o ro,nosuid,noexec,nodev sysfs \"$ROOTFS/sys\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("chmod 0644 \"$ROOTFS/etc/resolv.conf\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("chmod 1777 \"$ROOTFS/tmp\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("ip link set lo up"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("mkdir_0755 \"$TARGET\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("mkdir_0755 \"$(dirname \"$TARGET\")\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("bind mount source missing"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("exit 1"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("__chroot-exec"));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("chmod 0755 \"$ROOTFS\""));
        assert!(CONTAINER_BOOTSTRAP_SH.contains("[ -L \"$TARGET\" ] && [ ! -e \"$TARGET\" ]"));
        assert!(
            !CONTAINER_BOOTSTRAP_SH.contains("remount,bind,ro \"$TARGET\" 2>/dev/null || true"),
            "RO remount must fail closed, never swallow errors"
        );
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_rejects_symlink_bind_targets_and_fails_closed_on_ro_remount() {
        let begin = CONTAINER_BOOTSTRAP_SH.find("i=0\nwhile").unwrap();
        let end = CONTAINER_BOOTSTRAP_SH.find("UNSHARE_BIN=").unwrap();
        let mount_loop = &CONTAINER_BOOTSTRAP_SH[begin..end];

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        let outside = tmp.path().join("outside");
        let src_dir = tmp.path().join("src_dir");
        let src_file = tmp.path().join("src_file");
        fs::create_dir_all(&rootfs).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(&src_file, b"secret").unwrap();
        fs::write(outside.join("existing"), b"untouched").unwrap();

        // Plant symlinks inside rootfs pointing outside.
        std::os::unix::fs::symlink(&outside, rootfs.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.join("existing"), rootfs.join("live_link")).unwrap();

        let run_loop = |src: &Path, dst: &str, ro: &str, fail_ro: bool| {
            let script = format!(
                r#"
                ROOTFS="$1"; shift
                CHECKS=0; NMOUNTS=1; HC_BIN=/bin/echo; CTR_PATH=/bin
                CWD=/; UID_VAL=0; GID_VAL=0; EXTRA_GIDS=-
                mkdir_0755() {{ mkdir -p "$1"; }}
                mount() {{
                    if [ "$1" = --bind ]; then
                        printf 'BIND:%s->%s\n' "$2" "$3"
                        return 0
                    fi
                    if [ "$2" = "remount,bind,ro" ]; then
                        printf 'REMOUNT_RO:%s\n' "$3"
                        {ro_rc}
                    fi
                    return 0
                }}
                {mount_loop}
                "#,
                ro_rc = if fail_ro { "return 1" } else { "return 0" }
            );
            Command::new("sh")
                .args(["-eu", "-c", &script, "--"])
                .arg(&rootfs)
                .arg(src)
                .arg(dst)
                .arg(ro)
                .output()
                .unwrap()
        };

        // 1. Directory bind mount through symlink parent fails closed before `mount --bind`.
        let out = run_loop(&src_dir, "/escape/sub", "0", false);
        assert!(!out.status.success(), "symlink parent dir mount must fail");
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("BIND:"),
            "must not invoke mount --bind through symlink parent"
        );
        assert!(!outside.join("sub").exists());

        // 2. Directory bind mount directly onto symlink target fails closed.
        let out = run_loop(&src_dir, "/escape", "0", false);
        assert!(!out.status.success(), "symlink target dir mount must fail");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("BIND:"));

        // 3. File bind mount onto live symlink pointing outside rootfs fails closed.
        let out = run_loop(&src_file, "/live_link", "0", false);
        assert!(!out.status.success(), "live symlink file mount must fail");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("BIND:"));

        // 4. File bind mount through symlink parent fails closed.
        let out = run_loop(&src_file, "/escape/existing", "0", false);
        assert!(!out.status.success(), "symlink parent file mount must fail");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("BIND:"));

        // 5. Read-only remount failure fails closed instead of silently remaining RW.
        let out = run_loop(&src_dir, "/safe_ro", "1", true);
        assert!(
            !out.status.success(),
            "failed RO remount must fail closed, stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("REMOUNT_RO:"));

        // 6. Valid non-symlink RO bind mount succeeds when remount succeeds.
        let out = run_loop(&src_dir, "/safe_ok", "1", false);
        assert!(
            out.status.success(),
            "valid RO mount failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("REMOUNT_RO:"));
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_owns_only_image_directories_before_mounts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for dir in ["var/lib/datastore", "run/keys/client", "work", "home/app"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let (setup, mounts) = CONTAINER_BOOTSTRAP_SH.split_once("mount -t proc").unwrap();
        assert!(!mounts.contains("chown"));
        let script = format!("stat() {{ echo 0; }}\nchown() {{ printf '%s\\n' \"$*\"; }}\n{setup}");
        let run = |cwd: &str, home: &str, uid: &str, readonly: &str| {
            let out = Command::new("sh")
                .args(["-eu", "-c", &script, "--"])
                .arg(root)
                .args([cwd, "", uid, "1000", "-", "", readonly, "2", home])
                .args([
                    "/pvc",
                    "/var/lib/datastore",
                    "0",
                    "/secret",
                    "/run/keys",
                    "1",
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(
            run("/run/keys/client", "/var/lib/datastore", "1000", "0"),
            ""
        );
        assert_eq!(run("/var/lib/datastore", "/run/keys", "1000", "0"), "");
        assert_eq!(run("/work", "/home/app", "0", "0"), "");
        assert_eq!(run("/work", "/home/app", "1000", "1"), "");
        let path = root.display();
        assert_eq!(
            run("/work", "/home/app", "1000", "0"),
            format!("-h 1000:1000 {path}/work\n-h 1000:1000 {path}/home/app\n"),
        );
        let virtiofs_script =
            format!("stat() {{ echo 996; }}\nchown() {{ printf '%s\\n' \"$*\"; }}\n{setup}");
        let virtiofs_out = Command::new("sh")
            .args(["-eu", "-c", &virtiofs_script, "--"])
            .arg(root)
            .args(["/work", "", "1001", "1001", "-", "", "0", "0", "/home/app"])
            .output()
            .unwrap();
        assert!(virtiofs_out.status.success());
        assert_eq!(
            String::from_utf8(virtiofs_out.stdout).unwrap(),
            format!("-h 1001:1001 {path}/work\n-h 1001:1001 {path}/home/app\n"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn image_home_ignores_aliases_and_relative_paths() {
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/var/lib", root.path().join("link")).unwrap();
        assert_eq!(image_home(root.path(), "/home/app"), "/home/app");
        for home in ["", "relative", "/link/data", "/home/../etc", "/../tmp"] {
            assert_eq!(image_home(root.path(), home), "");
        }
    }

    #[test]
    fn hc_bin_matcher_accepts_arch_suffixed_binaries_only() {
        assert!(is_hanzo_container_exe(Path::new("/opt/hanzo-stage3/hanzo-container")));
        assert!(is_hanzo_container_exe(Path::new("/opt/hanzo-stage3/bin-zap/hanzo-container-amd64")));
        assert!(is_hanzo_container_exe(Path::new("/opt/hanzo-stage3/bin-zap/hanzo-container-arm64")));
        assert!(!is_hanzo_container_exe(Path::new("/tmp/target/deps/hanzo_container-abc123")));
    }

    #[test]
    fn resolves_hc_bin_stripping_deleted_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("hanzo-container-amd64");
        fs::write(&bin, b"ok").unwrap();
        let deleted = PathBuf::from(format!("{} (deleted)", bin.display()));

        assert_eq!(resolve_hc_bin_from(Some(bin.clone()), None), bin);
        assert_eq!(resolve_hc_bin_from(Some(deleted), None), bin);
        assert_eq!(
            resolve_hc_bin_from(Some(PathBuf::from("/nonexistent/other")), Some(bin.clone())),
            bin
        );
        assert_eq!(
            resolve_hc_bin_from(Some(PathBuf::from("/nonexistent/other")), None),
            PathBuf::new()
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_symlinks_inside_rootfs_without_host_escape() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("var")).unwrap();
        fs::create_dir_all(rootfs.join("run")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::create_dir_all(rootfs.join("a")).unwrap();

        // Debian/Ubuntu absolute symlink `/var/run -> /run`.
        symlink("/run", rootfs.join("var/run")).unwrap();
        // Relative symlink `/var/lock -> ../run/lock`.
        symlink("../run/lock", rootfs.join("var/lock")).unwrap();
        // Escaping relative symlink `/a/escape -> ../../../../etc/shadow`.
        symlink("../../../../etc/shadow", rootfs.join("a/escape")).unwrap();
        // Dangling absolute symlink `/etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf`.
        symlink(
            "/run/systemd/resolve/stub-resolv.conf",
            rootfs.join("etc/resolv.conf"),
        )
        .unwrap();
        // Symlink loop `/loop -> /loop`.
        symlink("/loop", rootfs.join("loop")).unwrap();

        let (host_iam, ctr_iam) =
            resolve_path_in_rootfs(&rootfs, "/var/run/secrets/hanzo/iam").unwrap();
        assert_eq!(host_iam, rootfs.join("run/secrets/hanzo/iam"));
        assert_eq!(ctr_iam, "/run/secrets/hanzo/iam");
        assert!(host_iam.starts_with(&rootfs));

        assert_eq!(
            resolve_in_rootfs(&rootfs, "/var/run/secrets/kubernetes.io/serviceaccount").unwrap(),
            rootfs.join("run/secrets/kubernetes.io/serviceaccount")
        );
        assert_eq!(
            resolve_in_rootfs(&rootfs, "/var/lock/sub").unwrap(),
            rootfs.join("run/lock/sub")
        );
        assert_eq!(
            resolve_in_rootfs(&rootfs, "/a/escape").unwrap(),
            rootfs.join("etc/shadow")
        );
        assert_eq!(
            resolve_in_rootfs(&rootfs, "/../../etc/passwd").unwrap(),
            rootfs.join("etc/passwd")
        );
        assert_eq!(
            resolve_in_rootfs(&rootfs, "/etc/resolv.conf").unwrap(),
            rootfs.join("run/systemd/resolve/stub-resolv.conf")
        );
        assert!(resolve_in_rootfs(&rootfs, "/loop/file").is_err());
    }
}

#[cfg(all(test,target_os="linux"))]
#[test]
fn private_checks_no_exec_on_bind_or_remount_failure() {
    // Exercise the actual script with a shell function in place of mount.
    // The helper only prints its arguments. No privileges or real mounts.
    let begin = CONTAINER_BOOTSTRAP_SH.find("i=0\nwhile").unwrap();
    let end = CONTAINER_BOOTSTRAP_SH.find("UNSHARE_BIN=").unwrap();
    let script = format!(r#"
        ROOTFS="$1"; fail="$2"; shift 2
        CHECKS=1; NMOUNTS=1; HC_BIN=/bin/echo; CTR_PATH=/bin
        CWD=/; UID_VAL=1000; GID_VAL=1000; EXTRA_GIDS=-
        mkdir_0755() {{ :; }}
        mount() {{
            if [ "$1" = --bind ]; then [ "$fail" != bind ]
            elif [ "$2" != remount,bind,ro,nosuid,nodev ]; then return 1
            elif [ "$3" = "$ROOTFS" ]; then [ "$fail" != root ]
            else [ "$fail" != volume ]; fi
        }}
        {}
    "#, &CONTAINER_BOOTSTRAP_SH[begin..end]);
    let dir=tempfile::tempdir().unwrap();
    for failure in ["bind","volume","root","none"] {
        let out=Command::new("sh").args(["-eu","-c",&script,"--"])
            .arg(dir.path()).arg(failure).arg(dir.path())
            .args(["/run/hanzo-checks","1","worker"]).output().unwrap();
        assert_eq!(out.status.success(),failure=="none","{failure}");
        assert_eq!(out.stdout.starts_with(b"__chroot-exec"),failure=="none");
    }
}
