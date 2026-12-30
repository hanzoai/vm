//! Private checkout only. Every check narrows execution; no claim or label
//! grants a capability. The source runner also verifies its received files.
use crate::oci::ProcessPlan;
use anyhow::{bail, ensure, Result};
use std::path::Path;

const KEYS: &str = "/run/hanzo-init";
const SOURCE: &str = "/run/hanzo-checks";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Key,
    Receive,
    Worker,
}

fn reserved(args: &[String]) -> bool {
    matches!(args.first().map(String::as_str), Some("/checks-init"))
        || (args.first().is_some_and(|s| s == "/usr/local/bin/runner")
            && args.get(1).is_some_and(|s| s == "checks-source"))
}

/// Require the actual sandbox metadata and its approved CNI attachment.
/// A CreateContainer request cannot choose another Pod or host log file.
pub(crate) fn check_sandbox(
    args: &[String],
    real: &str,
    uid: &str,
    cni: bool,
    log_root: &str,
    requested_root: &str,
    log: &str,
) -> Result<()> {
    if reserved(args) {
        ensure!(
            !real.is_empty() && real == uid && cni,
            "private checks require the original Pod and CNI"
        );
        ensure!(
            log.is_empty()
                || (!log_root.is_empty()
                    && log_root == requested_root
                    && Path::new(log)
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))),
            "private checks require sandbox-owned logs"
        );
    }
    Ok(())
}

pub(crate) fn requested(p: &ProcessPlan) -> bool {
    reserved(&p.args)
        || p.env
            .get("HANZO_FACTORY_CHECKS_WORKER")
            .is_some_and(|s| s == "source-v1")
        || p.mounts
            .iter()
            .any(|m| matches!(m.guest_path.as_str(), KEYS | SOURCE))
}

fn role(args: &[String]) -> Result<Role> {
    match args {
        [bin, action, _] if bin == "/checks-init" && action == "key" => Ok(Role::Key),
        [bin, action, _] if bin == "/checks-init" && action == "receive" => Ok(Role::Receive),
        [bin, action, repo, _, _, _, _]
            if bin == "/usr/local/bin/runner"
                && action == "checks-source"
                && repo == "hanzoai/git" =>
        {
            Ok(Role::Worker)
        }
        _ => bail!("private checks require a fixed command"),
    }
}

pub(crate) fn offline(p: &ProcessPlan) -> Result<bool> {
    Ok(role(&p.args)? != Role::Receive)
}

/// Do not forward arbitrary image or workflow environment into the trusted helper.
pub(crate) fn environment(p: &ProcessPlan) -> Result<Vec<(&str, &str)>> {
    let names: &[&str] = match role(&p.args)? {
        Role::Key => &["CHECK_POD_UID", "CHECK_JOB_UID"],
        Role::Receive => &["CHECK_POD_UID", "CHECK_JOB_UID", "CHECK_PUBLIC_CA"],
        Role::Worker => &["HANZO_FACTORY_CHECKS_WORKER"],
    };
    names
        .iter()
        .map(|&k| {
            Ok((
                k,
                p.env
                    .get(k)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| anyhow::anyhow!("missing private checks environment"))?
                    .as_str(),
            ))
        })
        .collect()
}

fn volumes(r: Role) -> &'static [(&'static str, &'static str, bool)] {
    match r {
        Role::Key => &[(KEYS, "keys", false)],
        Role::Receive => &[(KEYS, "keys", true), (SOURCE, "source", false)],
        Role::Worker => &[(SOURCE, "source", true), ("/tmp", "scratch", false)],
    }
}

/// Only the key creator writes a public pin into a kubelet receipt.
pub(crate) fn force_readonly(p: &ProcessPlan, dest: &str) -> bool {
    dest == "/etc/hosts"
        || (dest == "/dev/termination-log" && role(&p.args).ok() != Some(Role::Key))
}

pub(crate) fn validate(p: &ProcessPlan, pod: Option<&str>, sandbox: &str) -> Result<()> {
    let r = role(&p.args)?;
    environment(p)?;
    let pod = pod
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("private checks missing Pod UID"))?;
    ensure!(
        !p.terminal
            && p.no_new_privileges
            && p.user.uid == 1000
            && p.user.gid == 1000
            && p.user.additional_gids.iter().all(|&gid| gid == 1000),
        "private checks require the restricted worker identity"
    );
    if r == Role::Worker {
        ensure!(
            p.env
                .get("HANZO_FACTORY_CHECKS_WORKER")
                .is_some_and(|s| s == "source-v1"),
            "missing private worker mode"
        );
    } else {
        ensure!(
            p.env.get("CHECK_POD_UID").is_some_and(|s| s == pod),
            "private checks Pod mismatch"
        );
    }
    let mut seen = std::collections::HashSet::new();
    for m in &p.mounts {
        let dst = m.guest_path.as_str();
        ensure!(seen.insert(dst), "duplicate private checks mount");
        let src = m.host_path.as_str();
        let scoped = crate::oci::is_pod_scoped_kubelet_mount(src, Some(pod))
            && src.matches("/pods/").count() == 1;
        if let Some((_, volume, ro)) = volumes(r).iter().find(|(path, _, _)| *path == dst) {
            ensure!(
                m.read_only == *ro
                    && scoped
                    && src.ends_with(&format!(
                        "/pods/{pod}/volumes/kubernetes.io~empty-dir/{volume}"
                    )),
                "private checks require exact Pod emptyDir and mount mode"
            );
        } else {
            let allowed = match dst {
                "/etc/hosts" => scoped && src.ends_with(&format!("/pods/{pod}/etc-hosts")),
                "/etc/resolv.conf" => {
                    m.read_only
                        && crate::oci::is_sandbox_scoped_cri_mount(src, Some(sandbox))
                        && src.ends_with("/resolv.conf")
                }
                "/dev/termination-log" => {
                    scoped && src.contains(&format!("/pods/{pod}/containers/"))
                }
                _ => false,
            };
            ensure!(allowed, "unexpected private checks mount");
        }
    }
    ensure!(
        volumes(r).iter().all(|(path, _, _)| seen.contains(path)),
        "private checks missing required volume"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn isolated_net(path: Option<&Path>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let net = std::fs::metadata(
        path.ok_or_else(|| anyhow::anyhow!("missing private checks CNI namespace"))?,
    )?;
    let host = std::fs::metadata("/proc/self/ns/net")?;
    ensure!(
        (net.dev(), net.ino()) != (host.dev(), host.ino()),
        "private checks cannot share the host network"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn effective(root: &Path, r: Role, mounts: &str, status: &str) -> Result<()> {
    ensure!(
        status
            .lines()
            .any(|s| s.split_whitespace().eq(["Seccomp:", "2"])),
        "private checks require an inherited seccomp filter"
    );
    let mut devices = std::collections::HashSet::new();
    for &(suffix, _, ro) in volumes(r) {
        let target = root.join(suffix.trim_start_matches('/'));
        let mut rows = mounts.lines().filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let mut fields = before.split_whitespace();
            let device = fields.nth(2)?;
            let path = fields.nth(1)?;
            let mode = fields.next()?;
            (Path::new(path) == target).then_some((device, mode, after))
        });
        let Some((dev, mode, after)) = rows.next() else {
            bail!("private checks mount missing")
        };
        ensure!(
            rows.next().is_none()
                && mode.split(',').next() == Some(if ro { "ro" } else { "rw" })
                && (["nosuid", "nodev"]
                    .iter()
                    .all(|flag| mode.split(',').any(|v| v == *flag))),
            "private checks mount mode mismatch"
        );
        {
            ensure!(
                after.starts_with("tmpfs ") && devices.insert(dev),
                "private checks require distinct tmpfs mounts"
            );
        }
    }
    Ok(())
}

/// Run after trusted setup but before entering the image. A successful mount
/// exit status is insufficient proof of the actual namespace view.
#[cfg(target_os = "linux")]
pub fn before_chroot(root: &Path, argv: &[String], uid: u32, gid: u32) -> Result<()> {
    if !reserved(argv) {
        return Ok(());
    }
    ensure!(
        uid == 1000 && gid == 1000,
        "private checks identity changed"
    );
    isolated_net(Some(Path::new("/proc/1/ns/net")))?;
    // A self-bind above an existing overlay produces two entries for the
    // same path in mountinfo. Query the effective top mount via statvfs.
    use rustix::fs::{statvfs, StatVfsMountFlags as Flags};
    ensure!(
        statvfs(root)?
            .f_flag
            .contains(Flags::RDONLY | Flags::NOSUID | Flags::NODEV),
        "private checks rootfs not confined"
    );
    effective(
        root,
        role(argv)?,
        &std::fs::read_to_string("/proc/self/mountinfo")?,
        &std::fs::read_to_string("/proc/self/status")?,
    )?;
    rustix::thread::set_no_new_privs(true)?;
    ensure!(
        rustix::thread::no_new_privs()?,
        "private checks require no new privileges"
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::oci::{OciUser, SeccompMode, SharedMount, SharedMountKind};

    fn plan(r: Role) -> ProcessPlan {
        let command = match r {
            Role::Key => "/checks-init key abc",
            Role::Receive => "/checks-init receive abc",
            Role::Worker => "/usr/local/bin/runner checks-source hanzoai/git abc 12 1 42",
        };
        ProcessPlan {
            args: command.split_whitespace().map(String::from).collect(),
            cwd: "/".into(),
            user: OciUser {
                uid: 1000,
                gid: 1000,
                additional_gids: vec![1000],
            },
            no_new_privileges: true,
            rlimits: vec![],
            terminal: false,
            seccomp: SeccompMode::RuntimeDefault,
            rootfs: Some("/image".into()),
            readonly_rootfs: true,
            env: [
                ("HANZO_FACTORY_CHECKS_WORKER", "source-v1"),
                ("CHECK_JOB_UID", "job"),
                ("CHECK_POD_UID", "pod"),
                ("CHECK_PUBLIC_CA", "public"),
                ("UNRELATED", "value"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
            mounts: volumes(r)
                .iter()
                .map(|&(dst, name, read_only)| SharedMount {
                    host_path: format!(
                        "/var/lib/kubelet/pods/pod/volumes/kubernetes.io~empty-dir/{name}"
                    ),
                    guest_path: dst.to_owned(),
                    read_only,
                    source_kind: SharedMountKind::BindToVirtioFs,
                    cache_mode: vm::VirtioFsCacheMode::Direct,
                })
                .collect(),
        }
    }

    #[test]
    fn sandbox_binding_is_not_supplied_by_workload() {
        let p = plan(Role::Worker);
        let check = |uid: &str, cni: bool, path: &str| {
            check_sandbox(&p.args, "pod", uid, cni, "/logs", "/logs", path)
        };
        check("pod", true, "runner/0.log").unwrap();
        assert!(check("other", true, "").is_err());
        assert!(check("pod", false, "").is_err());
        assert!(check("pod", true, "/another/0.log").is_err());
        assert!(check("pod", true, "../another/0.log").is_err());
    }

    #[test]
    fn private_roles_require_exact_mounts_identity_and_environment() {
        for r in [Role::Key, Role::Receive, Role::Worker] {
            let p = plan(r);
            assert!(requested(&p));
            validate(&p, Some("pod"), "sb").unwrap();
            assert_eq!(offline(&p).unwrap(), r != Role::Receive);
            let env = environment(&p).unwrap();
            assert_eq!(
                env.len(),
                match r {
                    Role::Key => 2,
                    Role::Receive => 3,
                    Role::Worker => 1,
                }
            );
            assert!(env.iter().all(|(k, _)| *k != "UNRELATED"));
            assert!(validate(&p, None, "sb").is_err());
            assert!(validate(&p, Some("different"), "sb").is_err());
            let edits: [fn(&mut ProcessPlan); 10] = [
                |p| p.mounts[0].read_only = !p.mounts[0].read_only,
                |p| p.mounts[0].host_path = "/other".into(),
                |p| p.mounts.push(p.mounts[0].clone()),
                |p| p.mounts.clear(),
                |p| p.mounts[0].guest_path = "/secrets".into(),
                |p| p.no_new_privileges = false,
                |p| p.user.additional_gids.push(0),
                |p| p.user.uid = 0,
                |p| p.args[0] = "/bin/sh".into(),
                |p| p.env.clear(),
            ];
            for edit in edits {
                let mut changed = p.clone();
                edit(&mut changed);
                assert!(validate(&changed, Some("pod"), "sb").is_err());
            }
        }
        assert!(isolated_net(None).is_err());
    }

    #[test]
    fn effective_private_view_must_match_even_after_mount_success() {
        let check = |mounts: &str, status: &str| {
            effective(Path::new("/image"), Role::Worker, mounts, status)
        };
        let status = "Seccomp:\t2\n";
        let good="1 0 8:0 /dir /image ro,nosuid,nodev - ext4 disk rw\n2 1 0:2 / /image/run/hanzo-checks ro,nosuid,nodev - tmpfs tmpfs rw\n3 1 0:3 / /image/tmp rw,nosuid,nodev - tmpfs tmpfs rw\n";
        check(good, status).unwrap();
        assert!(check(good, "Seccomp: 0").is_err());
        for bad in [
            good.replace("checks ro", "checks rw"),
            good.replace("nodev", "dev"),
            good.replace("0:3", "0:2"),
            good.replace("tmpfs", "ext4"),
            good.replace("/image/tmp", "/image/sys"),
            format!("{good}{good}"),
        ] {
            assert!(check(&bad, status).is_err());
        }
    }
}
