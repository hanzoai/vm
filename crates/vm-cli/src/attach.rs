//! `--attach PATH[:ro]`: extra disks, written in place.
//!
//! An attached disk is somebody's data, not a copy of the base image: it is
//! never made copy-on-write, never discarded, never deleted, and nothing but
//! the guest writes to it. The guest sees them after the root disk, in the
//! order given, as `/dev/vdb`, `/dev/vdc`, and so on (command line first,
//! then `vm.json`).

use std::fs::{File, Metadata, OpenOptions};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;

use anyhow::{bail, Context, Result};
use vm::Disk;

use crate::cli::VmArgs;
use crate::config::Config;

/// The disks `--attach` and `vm.json` ask for, each checked to be there, to
/// be a regular file or a block device the caller may open as asked, and to
/// be a different disk from every other.
pub(crate) fn resolve(vm: &VmArgs, cfg: &Config) -> Result<Vec<Disk>> {
    let specs = vm
        .attach
        .iter()
        .chain(cfg.attach.iter().flatten())
        .map(String::as_str);
    let mut disks: Vec<(Disk, Metadata)> = Vec::new();
    for spec in specs {
        let (disk, meta) = parse(spec).with_context(|| format!("invalid --attach '{spec}'"))?;
        if let Some((first, _)) = disks.iter().find(|(_, other)| same(&meta, other)) {
            bail!(
                "invalid --attach '{spec}': {} is {}, which is already attached",
                disk.path,
                if first.path == disk.path {
                    "the same disk".to_string()
                } else {
                    format!("the same disk as {}", first.path)
                }
            );
        }
        disks.push((disk, meta));
    }
    if cfg!(not(target_os = "linux")) && !disks.is_empty() {
        bail!("--attach is supported on Linux hosts only");
    }
    Ok(disks.into_iter().map(|(disk, _)| disk).collect())
}

/// Read `PATH` or `PATH:ro` and check the path is a disk this user can open
/// as asked. The path kept is the canonical one, so a link swapped after this
/// check does not change what is attached.
fn parse(spec: &str) -> Result<(Disk, Metadata)> {
    let (path, read_only) = match spec.strip_suffix(":ro") {
        Some(path) => (path, true),
        None => (spec, false),
    };
    if path.is_empty() {
        bail!("the path is empty");
    }
    let path = std::fs::canonicalize(path).with_context(|| format!("cannot attach {path}"))?;
    let meta = std::fs::metadata(&path).with_context(|| format!("cannot attach {path:?}"))?;
    let kind = meta.file_type();
    if kind.is_dir() {
        bail!("{path:?} is a directory");
    }
    if !kind.is_file() && !kind.is_block_device() {
        bail!("{path:?} is neither a regular file nor a block device");
    }
    if kind.is_file() && meta.len() == 0 {
        bail!("{path:?} is empty");
    }
    OpenOptions::new()
        .read(true)
        .write(!read_only)
        .open(&path)
        .with_context(|| {
            format!(
                "cannot open {path:?} {}",
                if read_only {
                    "for reading"
                } else {
                    "for reading and writing (append :ro to attach it read-only)"
                }
            )
        })?;
    let path = path
        .to_str()
        .with_context(|| format!("{path:?} is not valid UTF-8"))?
        .to_string();
    Ok((Disk { path, read_only }, meta))
}

/// Whether two paths led to the same storage: the same block device, or the
/// same file however it was reached.
fn same(a: &Metadata, b: &Metadata) -> bool {
    let (a_block, b_block) = (
        a.file_type().is_block_device(),
        b.file_type().is_block_device(),
    );
    match (a_block, b_block) {
        (true, true) => a.rdev() == b.rdev(),
        (false, false) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Hold `path` against every other `hanzo-vm`: alone if the guest writes it,
/// with other readers if it is read-only. The hold lasts as long as the file
/// that is returned, so it is kept for the whole life of the VM and goes with
/// the process however it ends. A VM that would write a disk another holds, or
/// read one another writes, is refused here; two guests mounting one ext4
/// corrupt it.
///
/// The lock is advisory and keeps out only those that ask for it. A block
/// device written is also opened exclusively, which the kernel refuses while
/// the device is mounted or held by anything else that opened it so. The VMM
/// that attaches it opens it plainly, as the kernel allows beside a claim:
/// neither the arm64 backend nor cloud-hypervisor passes `O_EXCL`.
pub(crate) fn lock(path: &str, read_only: bool) -> Result<File> {
    let block = std::fs::metadata(path)
        .with_context(|| format!("cannot lock {path}"))?
        .file_type()
        .is_block_device();
    let mut open = OpenOptions::new();
    open.read(true).write(!read_only);
    if block && !read_only {
        open.custom_flags(libc::O_EXCL);
    }
    let file = open.open(path).with_context(|| {
        if block && !read_only {
            format!("cannot open {path} exclusively: it is mounted or in use")
        } else {
            format!("cannot open {path}")
        }
    })?;
    let how = if read_only {
        libc::LOCK_SH
    } else {
        libc::LOCK_EX
    };
    // SAFETY: the descriptor is open for as long as `file` is.
    if unsafe { libc::flock(file.as_raw_fd(), how | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            bail!(
                "{path} is in use by another VM: {}",
                if read_only {
                    "it is written there, so it cannot be attached here"
                } else {
                    "a disk the guest writes is held by one VM alone"
                }
            );
        }
        return Err(err).with_context(|| format!("cannot lock {path}"));
    }
    Ok(file)
}

/// Refuse a disk that is also the one the VM boots from: the guest would hold
/// one image through two devices.
pub(crate) fn refuse_root(disks: &[Disk], root: &str, what: &str) -> Result<()> {
    let Ok(root_meta) = File::open(root).and_then(|f| f.metadata()) else {
        return Ok(());
    };
    for disk in disks {
        let meta = std::fs::metadata(&disk.path)
            .with_context(|| format!("cannot attach {}", disk.path))?;
        if same(&meta, &root_meta) {
            bail!(
                "invalid --attach '{}': it is the {what} ({root}) the VM boots from",
                disk.path
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn args(extra: &[&str]) -> VmArgs {
        let mut argv = vec!["hanzo-vm", "run"];
        argv.extend(extra);
        match crate::cli::Cli::try_parse_from(argv).unwrap().command {
            crate::cli::Commands::Run { vm, .. } => vm,
            _ => unreachable!(),
        }
    }

    fn disk(dir: &TempDir, name: &str) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn refusal(vm: &VmArgs, cfg: &Config) -> String {
        format!("{:#}", resolve(vm, cfg).err().expect("refused"))
    }

    #[test]
    fn disks_are_attached_in_flag_order_read_write_unless_marked() {
        let dir = TempDir::new().unwrap();
        let (a, b, c) = (
            disk(&dir, "a.img"),
            disk(&dir, "b.img"),
            disk(&dir, "c.img"),
        );
        let vm = args(&[
            "--attach",
            &a,
            "--attach",
            &format!("{b}:ro"),
            "--attach",
            &c,
        ]);
        let disks = resolve(&vm, &Config::default()).unwrap();
        let canonical = |p: &str| {
            std::fs::canonicalize(p)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            disks,
            [
                Disk {
                    path: canonical(&a),
                    read_only: false
                },
                Disk {
                    path: canonical(&b),
                    read_only: true
                },
                Disk {
                    path: canonical(&c),
                    read_only: false
                },
            ]
        );
    }

    #[test]
    fn vm_json_disks_follow_the_flags() {
        let dir = TempDir::new().unwrap();
        let (a, b) = (disk(&dir, "a.img"), disk(&dir, "b.img"));
        let cfg = Config {
            attach: Some(vec![format!("{b}:ro")]),
            ..Config::default()
        };
        let disks = resolve(&args(&["--attach", &a]), &cfg).unwrap();
        assert_eq!(disks.len(), 2);
        assert!(disks[0].path.ends_with("a.img") && !disks[0].read_only);
        assert!(disks[1].path.ends_with("b.img") && disks[1].read_only);
    }

    #[test]
    fn no_attach_is_no_disks() {
        assert!(resolve(&args(&[]), &Config::default()).unwrap().is_empty());
    }

    #[test]
    fn a_missing_path_is_refused() {
        let err = refusal(
            &args(&["--attach", "/nonexistent/disk.img"]),
            &Config::default(),
        );
        assert!(
            err.contains("invalid --attach '/nonexistent/disk.img'"),
            "{err}"
        );
        assert!(err.contains("cannot attach"), "{err}");
        let err = refusal(
            &args(&["--attach", "/nonexistent/disk.img:ro"]),
            &Config::default(),
        );
        assert!(err.contains("cannot attach /nonexistent/disk.img"), "{err}");
    }

    #[test]
    fn an_empty_path_a_directory_and_other_files_are_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().to_str().unwrap();
        assert!(refusal(&args(&["--attach", ":ro"]), &Config::default()).contains("path is empty"));
        assert!(refusal(&args(&["--attach", path]), &Config::default()).contains("is a directory"));
        let err = refusal(&args(&["--attach", "/dev/null"]), &Config::default());
        assert!(
            err.contains("neither a regular file nor a block device"),
            "{err}"
        );
        let empty = dir.path().join("empty.img");
        std::fs::write(&empty, b"").unwrap();
        let err = refusal(
            &args(&["--attach", empty.to_str().unwrap()]),
            &Config::default(),
        );
        assert!(err.contains("is empty"), "{err}");
    }

    #[test]
    fn a_disk_attached_twice_is_refused_however_it_is_reached() {
        let dir = TempDir::new().unwrap();
        let a = disk(&dir, "a.img");
        let link = dir.path().join("link.img");
        symlink(&a, &link).unwrap();
        let hard = dir.path().join("hard.img");
        std::fs::hard_link(&a, &hard).unwrap();

        let twice = refusal(&args(&["--attach", &a, "--attach", &a]), &Config::default());
        assert!(
            twice.contains("the same disk, which is already attached"),
            "{twice}"
        );
        let by_link = refusal(
            &args(&[
                "--attach",
                &a,
                "--attach",
                &format!("{}:ro", link.display()),
            ]),
            &Config::default(),
        );
        assert!(by_link.contains("already attached"), "{by_link}");
        let by_hard = refusal(
            &args(&["--attach", &a, "--attach", hard.to_str().unwrap()]),
            &Config::default(),
        );
        assert!(by_hard.contains("the same disk as"), "{by_hard}");
        // Across the flag and the config file as well.
        let cfg = Config {
            attach: Some(vec![a.clone()]),
            ..Config::default()
        };
        assert!(refusal(&args(&["--attach", &a]), &cfg).contains("already attached"));
    }

    #[test]
    fn a_read_only_file_cannot_be_attached_writable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let a = disk(&dir, "a.img");
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o444)).unwrap();
        // A superuser can open anything; the check is for everyone else.
        if unsafe { libc::geteuid() } != 0 {
            let err = refusal(&args(&["--attach", &a]), &Config::default());
            assert!(err.contains("append :ro to attach it read-only"), "{err}");
        }
        assert!(resolve(&args(&["--attach", &format!("{a}:ro")]), &Config::default()).is_ok());
    }

    #[test]
    fn a_disk_written_by_one_vm_is_held_against_every_other() {
        let dir = TempDir::new().unwrap();
        let path = disk(&dir, "a.img");
        let held = lock(&path, false).unwrap();
        for read_only in [false, true] {
            let err = format!("{:#}", lock(&path, read_only).err().expect("refused"));
            assert!(err.contains("in use by another VM"), "{err}");
        }
        drop(held);
        // Letting go frees it, to a writer again.
        drop(lock(&path, false).unwrap());
    }

    #[test]
    fn a_disk_read_by_several_vms_is_held_against_a_writer() {
        let dir = TempDir::new().unwrap();
        let path = disk(&dir, "a.img");
        let first = lock(&path, true).unwrap();
        let second = lock(&path, true).unwrap();
        let err = format!("{:#}", lock(&path, false).err().expect("refused"));
        assert!(err.contains("in use by another VM"), "{err}");
        drop(first);
        assert!(lock(&path, false).is_err(), "one reader still holds it");
        drop(second);
        lock(&path, false).unwrap();
    }

    #[test]
    fn a_lock_is_a_property_of_the_disk_not_of_the_path_to_it() {
        let dir = TempDir::new().unwrap();
        let path = disk(&dir, "a.img");
        let link = dir.path().join("link.img");
        symlink(&path, &link).unwrap();
        let _held = lock(&path, false).unwrap();
        assert!(lock(link.to_str().unwrap(), false).is_err());
    }

    #[test]
    fn the_boot_disk_cannot_be_attached() {
        let dir = TempDir::new().unwrap();
        let (root, data) = (disk(&dir, "root.ext4"), disk(&dir, "data.img"));
        let link = dir.path().join("root-link.ext4");
        symlink(&root, &link).unwrap();

        let disks = resolve(&args(&["--attach", &data]), &Config::default()).unwrap();
        assert!(refuse_root(&disks, &root, "root image").is_ok());

        for path in [root.clone(), link.to_str().unwrap().to_string()] {
            let disks = resolve(&args(&["--attach", &path]), &Config::default()).unwrap();
            let err = refuse_root(&disks, &root, "persistent disk")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("the persistent disk") && err.contains("boots from"),
                "{err}"
            );
        }
        // A root that does not exist yet (a persistent disk made on first
        // run) cannot be any of the attached disks.
        let missing = dir.path().join("new.ext4");
        assert!(refuse_root(&disks, missing.to_str().unwrap(), "persistent disk").is_ok());
    }
}
