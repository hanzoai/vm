//! Optional cgroup-v2 accounting for Linux namespace workloads. Only create
//! new leaves under an operator-delegated root or a verified empty kubelet
//! pod parent. Never adopt workload leaves, set limits, or move supplied PIDs.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, Weak};

use crate::Held;
use anyhow::{ensure, Context, Result};

#[derive(Default)]
pub(crate) struct Scopes {
    root: Option<PathBuf>,
    active: Mutex<HashMap<String, Weak<Leaf>>>,
}

pub(crate) struct Leaf(PathBuf);

const LEAF_RMDIR_ATTEMPTS: usize = 10;
const LEAF_RMDIR_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

fn remove_leaf_dir_with<F>(
    attempts: usize,
    delay: std::time::Duration,
    mut rmdir: F,
) -> io::Result<()>
where
    F: FnMut() -> io::Result<()>,
{
    for attempt in 0..attempts {
        match rmdir() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) && attempt + 1 < attempts => {
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!("attempts must be non-zero")
}

impl Drop for Leaf {
    fn drop(&mut self) {
        // rmdir refuses a populated group. Retry briefly only on transient
        // kernel EBUSY while exiting PID-namespace tasks drain; never kill
        // or migrate unexpected remaining processes.
        if let Err(e) = remove_leaf_dir_with(LEAF_RMDIR_ATTEMPTS, LEAF_RMDIR_RETRY_DELAY, || {
            fs::remove_dir(&self.0)
        }) {
            tracing::warn!(path = %self.0.display(), error = %e, "failed to remove workload cgroup");
        }
    }
}

impl Scopes {
    pub(crate) fn configured(pod: Option<(&str, &str)>) -> Result<Self> {
        let root = std::env::var_os("HANZO_CONTAINER_CGROUP_ROOT");
        let mode = std::env::var("HANZO_CONTAINER_POD_CGROUPS");
        Self::configured_with(pod, mode, root)
    }

    fn configured_with(
        pod: Option<(&str, &str)>,
        mode: std::result::Result<String, std::env::VarError>,
        root: Option<std::ffi::OsString>,
    ) -> Result<Self> {
        match mode.as_deref() {
            Ok("1") => {
                ensure!(root.is_none(), "conflicting workload cgroup modes");
                let (uid, parent) = pod.context("CRI pod metadata required for accounting")?;
                Self::for_pod_path(pod_path(uid, parent)?)
            }
            Ok("0") => match root {
                Some(root) => Self::new(PathBuf::from(root)),
                None => Ok(Self::default()),
            },
            Err(std::env::VarError::NotPresent) => {
                if let Some(root) = root {
                    return Self::new(PathBuf::from(root));
                }
                let auto_path = pod
                    .filter(|(u, p)| !u.is_empty() && !p.is_empty())
                    .and_then(|(u, p)| pod_path(u, p).ok())
                    .filter(|p| fs::symlink_metadata(p).is_ok());
                if let Some(path) = auto_path {
                    match Self::for_pod_path(path) {
                        Ok(scopes) => return Ok(scopes),
                        Err(err) => {
                            tracing::warn!(
                                error = %format!("{err:#}"),
                                "auto-enabling pod cgroup v2 accounting failed; continuing without per-container cgroup leaf"
                            );
                        }
                    }
                }
                Ok(Self::default())
            }
            _ => anyhow::bail!("HANZO_CONTAINER_POD_CGROUPS must be 0 or 1"),
        }
    }

    fn for_pod_path(path: PathBuf) -> Result<Self> {
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            path.canonicalize()? == path
                && meta.is_dir()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0,
            "expected a trusted kubelet pod cgroup"
        );
        // Kubelet owns the pod and all its limits. Only enable memory
        // accounting for children when it has not already done so.
        let ctl = path.join("cgroup.subtree_control");
        if !has_memory(&fs::read_to_string(&ctl)?) {
            ensure!(
                has_memory(&fs::read_to_string(path.join("cgroup.controllers"))?)
                    && fs::read_to_string(path.join("cgroup.procs"))?
                        .trim()
                        .is_empty(),
                "pod cgroup cannot delegate memory accounting"
            );
            File::options()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(ctl)?
                .write_all(b"+memory")?;
        }
        Self::new(path)
    }

    fn new(root: PathBuf) -> Result<Self> {
        let mount = std::path::Path::new("/sys/fs/cgroup");
        ensure!(
            root != mount && root.starts_with(mount) && root.canonicalize()? == root,
            "expected a delegated cgroup-v2 directory below /sys/fs/cgroup"
        );
        let controllers = fs::read_to_string(root.join("cgroup.subtree_control"))?;
        ensure!(
            has_memory(&controllers),
            "delegated cgroup must already enable memory for children"
        );
        Ok(Self {
            root: Some(root),
            ..Self::default()
        })
    }

    pub(crate) fn attach(
        &self,
        id: &str,
        exec: bool,
        cmd: &mut Command,
    ) -> Result<Option<Arc<Leaf>>> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        ensure!(
            id.strip_prefix("ctr-")
                .is_some_and(|s| s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "scoped accounting requires a CRI workload ID"
        );
        let mut active = self.active.held();
        let leaf = if exec {
            active
                .get(id)
                .and_then(Weak::upgrade)
                .context("no live workload cgroup for exec")?
        } else {
            active.retain(|_, scope| scope.strong_count() > 0);
            let path = root.join(id);
            fs::create_dir(&path).context("creating exclusive workload cgroup")?;
            let leaf = Arc::new(Leaf(path));
            for name in ["memory.current", "memory.stat", "cpu.stat"] {
                File::open(leaf.0.join(name)).context("opening workload accounting counters")?;
            }
            active.insert(id.to_owned(), Arc::downgrade(&leaf));
            leaf
        };
        let procs = File::options()
            .write(true)
            .open(leaf.0.join("cgroup.procs"))?;
        join_before_exec(cmd, procs);
        Ok(Some(leaf))
    }
}

fn has_memory(controllers: &str) -> bool {
    controllers.split_whitespace().any(|c| c == "memory")
}

// cgroupfs is the driver advertised by the K3s ZAP CRI. Reconstruct the
// path from the UID and an allowlisted QoS prefix, never join a supplied path.
fn pod_path(uid: &str, parent: &str) -> Result<PathBuf> {
    ensure!(
        matches!(uid.len(), 32 | 36)
            && uid.bytes().enumerate().all(|(i, b)| {
                if uid.len() == 36 && matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            }),
        "expected kubelet pod UID"
    );
    for qos in ["kubepods", "kubepods/burstable", "kubepods/besteffort"] {
        let expected = format!("/{qos}/pod{uid}");
        if parent == expected {
            return Ok(PathBuf::from(format!("/sys/fs/cgroup{expected}")));
        }
    }
    anyhow::bail!("CRI cgroup parent does not match pod UID or QoS hierarchy")
}

// SAFETY: after fork, only use async-signal-safe write on an owned, pre-opened
// CLOEXEC descriptor and capture errno on failure. Writing 0 joins the calling
// child itself, before nsenter/unshare can fork or the OCI environment is loaded.
// Command::spawn propagates the error to the parent without executing the job.
#[allow(unsafe_code)]
fn join_before_exec(cmd: &mut Command, procs: File) {
    unsafe {
        cmd.pre_exec(
            move || match libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) {
                1 => Ok(()),
                -1 => Err(io::Error::last_os_error()),
                _ => Err(io::Error::from_raw_os_error(libc::EIO)),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    const ID: &str = "ctr-0123456789abcdef01234567";

    #[test]
    fn kubelet_parent_must_exactly_match_uid_and_qos() {
        for uid in [
            "545f9b74-018c-411a-b73b-370693f4f180",
            "1234567890abcdef1234567890abcdef",
        ] {
            for prefix in ["/kubepods", "/kubepods/burstable", "/kubepods/besteffort"] {
                let parent = format!("{prefix}/pod{uid}");
                assert_eq!(
                    pod_path(uid, &parent).unwrap(),
                    PathBuf::from(format!("/sys/fs/cgroup{parent}"))
                );
                for other in [
                    "",
                    "/kubepods",
                    &format!("{parent}/"),
                    &format!("{parent}/../pod{uid}"),
                    &format!("/kubepods/other/pod{uid}"),
                    &format!("/system.slice/pod{uid}"),
                    &format!("/kubepods/pod{uid}0"),
                    "/kubepods/podaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ] {
                    assert!(pod_path(uid, other).is_err(), "{other}");
                }
            }
        }
        for bad in [
            "",
            ".",
            "../x",
            "abc",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/",
            "1234567890abcdef1234567890abcdef1234",
        ] {
            assert!(pod_path(bad, &format!("/kubepods/pod{bad}")).is_err());
        }
    }

    #[test]
    fn configured_modes_auto_opt_out_and_strict() {
        let uid = "545f9b74-018c-411a-b73b-370693f4f180";
        let missing_parent = format!("/kubepods/burstable/pod{uid}");

        // Explicit opt-out disables pod cgroups even when pod metadata is passed.
        let disabled =
            Scopes::configured_with(Some((uid, &missing_parent)), Ok("0".to_string()), None)
                .unwrap();
        assert!(disabled.root.is_none());

        // Strict opt-in fails closed when pod metadata or cgroup directory is missing.
        assert!(Scopes::configured_with(None, Ok("1".to_string()), None).is_err());
        assert!(
            Scopes::configured_with(Some((uid, &missing_parent)), Ok("1".to_string()), None)
                .is_err()
        );
        assert!(Scopes::configured_with(
            Some((uid, &missing_parent)),
            Ok("1".to_string()),
            Some("/sys/fs/cgroup/hanzo".into()),
        )
        .is_err());

        // Invalid env value always fails closed.
        assert!(Scopes::configured_with(None, Ok("maybe".to_string()), None).is_err());

        // Default (unset) falls back cleanly when pod metadata is absent or cgroup path
        // does not exist on disk (e.g. unit tests / non-kubelet environments).
        let auto_none =
            Scopes::configured_with(None, Err(std::env::VarError::NotPresent), None).unwrap();
        assert!(auto_none.root.is_none());
        let auto_missing = Scopes::configured_with(
            Some((uid, &missing_parent)),
            Err(std::env::VarError::NotPresent),
            None,
        )
        .unwrap();
        assert!(auto_missing.root.is_none());
    }

    #[test]
    fn no_implicit_scope_or_fallback() {
        let mut cmd = Command::new("true");
        assert!(Scopes::default()
            .attach("", false, &mut cmd)
            .unwrap()
            .is_none());
        assert!(Scopes::new("/sys/fs/cgroup".into()).is_err());
        let dir = tempfile::tempdir().unwrap();
        assert!(Scopes::new(dir.path().into()).is_err());
        let scopes = Scopes {
            root: Some(dir.path().into()),
            ..Scopes::default()
        };
        assert!(scopes.attach("../sibling", false, &mut cmd).is_err());
        assert!(scopes.attach(ID, true, &mut cmd).is_err());
        assert!(scopes.attach(ID, false, &mut cmd).is_err());
        assert!(!dir.path().join(ID).exists());
        // Read-only descriptor simulates a failed kernel migration. Even a
        // successful target must never be launched when pre_exec fails.
        join_before_exec(&mut cmd, File::open("/dev/null").unwrap());
        assert_eq!(cmd.spawn().unwrap_err().raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn remove_leaf_dir_retries_transient_ebusy_and_ignores_not_found() {
        let mut calls = 0usize;
        remove_leaf_dir_with(4, std::time::Duration::ZERO, || {
            calls += 1;
            if calls < 3 {
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(calls, 3);

        let mut not_found_calls = 0usize;
        remove_leaf_dir_with(4, std::time::Duration::ZERO, || {
            not_found_calls += 1;
            Err(io::Error::from(io::ErrorKind::NotFound))
        })
        .unwrap();
        assert_eq!(not_found_calls, 1);

        let mut exhausted_calls = 0usize;
        let err = remove_leaf_dir_with(3, std::time::Duration::ZERO, || {
            exhausted_calls += 1;
            Err(io::Error::from_raw_os_error(libc::EBUSY))
        })
        .unwrap_err();
        assert_eq!(exhausted_calls, 3);
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));

        let mut other_calls = 0usize;
        let err = remove_leaf_dir_with(4, std::time::Duration::ZERO, || {
            other_calls += 1;
            Err(io::Error::from_raw_os_error(libc::EACCES))
        })
        .unwrap_err();
        assert_eq!(other_calls, 1);
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));

        let dir = tempfile::tempdir().unwrap();
        let leaf_path = dir.path().join(ID);
        fs::create_dir(&leaf_path).unwrap();
        drop(Leaf(leaf_path.clone()));
        assert!(!leaf_path.exists());
    }

    #[test]
    #[ignore = "payload for delegated_workload"]
    fn hold_memory() {
        if std::env::var_os("HANZO_TEST_PAYLOAD").is_none() {
            return;
        }
        let pages = vec![17u8; 9 << 20];
        let mut buf = String::new();
        std::io::stdin().read_line(&mut buf).unwrap();
        std::hint::black_box(pages);
    }

    #[test]
    #[ignore = "requires a fresh, isolated cgroup v2 delegation"]
    fn delegated_workload() -> Result<()> {
        let scopes = Scopes::configured(None)?;
        let dir = scopes
            .root
            .as_ref()
            .expect("set HANZO_CONTAINER_CGROUP_ROOT")
            .join(ID);
        let mut main = Command::new("sh");
        main.args(["-c", r#""$@" && :"#, "--"])
            .arg(std::env::current_exe()?)
            .env("HANZO_TEST_PAYLOAD", "1")
            .args(["--ignored", "--exact", "linux_cgroup::tests::hold_memory"])
            .stdin(Stdio::piped());
        let scope = scopes.attach(ID, false, &mut main)?;
        let mut child = main.spawn()?;
        assert!(scopes.attach(ID, false, &mut Command::new("true")).is_err());
        let mut exec = Command::new("cat");
        exec.arg("/proc/self/cgroup");
        let sibling = scopes.attach(ID, true, &mut exec)?;
        assert!(String::from_utf8(exec.output()?.stdout)?
            .trim()
            .ends_with(ID));
        for _ in 0..200 {
            let stat = fs::read_to_string(dir.join("memory.stat"))?;
            let anon = stat
                .lines()
                .find_map(|l| l.strip_prefix("anon "))
                .context("missing anon")?
                .parse::<u64>()?;
            if anon >= 9 << 20 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let usage = fs::read_to_string(dir.join("memory.current"))?
            .trim()
            .parse::<u64>()?;
        assert!(usage >= 9 << 20);
        println!("live delegated memory.current={usage}");
        if let Some(probe) = std::env::var_os("HANZO_TEST_K3S_PROBE") {
            assert!(Command::new(probe)
                .args(["-test.v", "-test.run", "^TestDelegatedWorkloadUsage$"])
                .env("HANZO_TEST_WORKLOAD_ID", ID)
                .env("HANZO_TEST_WORKLOAD_PID", child.id().to_string())
                .status()?
                .success());
        }
        assert!(child.wait()?.success());
        drop(scope);
        assert!(dir.exists());
        drop(sibling);
        assert!(!dir.exists());
        Ok(())
    }
}
