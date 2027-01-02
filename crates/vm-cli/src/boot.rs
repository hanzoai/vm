use std::ffi::CString;
use std::io::IsTerminal;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

#[cfg(target_os = "macos")]
extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
}

#[cfg(target_os = "macos")]
pub(crate) fn clone_file(src: &str, dst: &str) -> Result<()> {
    let c_src = CString::new(src).context("invalid source path")?;
    let c_dst = CString::new(dst).context("invalid destination path")?;
    let ret = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        bail!("clonefile({} -> {}) failed: {}", src, dst, err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) use vm::clone_file;

use vm::{
    BalloonConfig, DiskCacheMode, DiskConfig, GuestOs, MountCacheMode, MountConfig,
    PortMapping, Sandbox, ShareConfig, TapConfig,
};

use crate::assets;
use crate::cli::VmArgs;
use crate::config::Config;
use crate::stamp;
use crate::zt::{self, ZtPlan, ZtTunnelGuard};

pub(crate) fn trace_boot(label: &str) {
    use std::sync::OnceLock;
    use std::time::Instant;
    static T0: OnceLock<Instant> = OnceLock::new();
    let t0 = *T0.get_or_init(Instant::now);
    if std::env::var("HANZO_VM_BOOT_TRACE").is_ok() {
        eprintln!(
            "hanzo-vm-trace: {:>7.1}ms {}",
            t0.elapsed().as_secs_f64() * 1000.0,
            label
        );
    }
}

/// What a launch IS: everything the hypervisor will be handed, decided before
/// anything is copied. Separated from [`PreparedVm`] because a launch can be
/// stated without being performed — `hanzo-vm measure` prints one, and the
/// measurement it prints has to be of the same inputs a boot would use.
pub(crate) struct Plan {
    pub source_rootfs: String,
    /// If restoring from a CAS checkpoint, the index path.
    pub cas_index: Option<String>,
    pub kernel_path: String,
    pub initrd_path: Option<String>,
    pub guest_os: GuestOs,
    pub command_line: Option<String>,
    pub cpus: usize,
    pub nested_virt: bool,
    pub pin_cpus: bool,
    pub lock_memory: bool,
    pub memory: u64,
    pub balloon: Option<BalloonConfig>,
    pub disk_size: u64,
    pub no_copy_rootfs: bool,
    pub immutable_rootfs: bool,
    pub extra_disks: Vec<DiskConfig>,
    pub proxy_config: Option<vm_proxy::config::ProxyConfig>,
    pub net_tap: Option<TapConfig>,
    pub zt_plan: Option<ZtPlan>,
    pub gpu_plan: vm::GpuPlan,
    pub verbose: bool,
    pub forwards: Vec<PortMapping>,
    pub mounts: Vec<MountConfig>,
    pub shares: Vec<ShareConfig>,
}

/// A plan plus the working copy it will write to.
pub(crate) struct PreparedVm {
    pub plan: Plan,
    pub instance_dir: String,
    pub work_rootfs: String,
    /// Flush guest page cache to disk before stopping. Set for checkpoint
    /// creation, where the disk is cloned after the hard stop and unsynced
    /// writes would silently vanish from the saved image.
    pub sync_before_stop: bool,
    /// The work rootfs is thrown away when the VM stops: attach it without
    /// host durability and unlink it while the VM holds it open, so teardown
    /// deletes nothing. Set only by plain `run` — never for checkpoint
    /// creation, persistent disks, or stdio mode.
    pub discard_disk: bool,
    /// Persistent named disk kept on disk after exit (never deleted on stop).
    pub persist: bool,
    /// Resolve the disk backend once, before touching a persistent disk.
    pub use_cas: bool,
    /// Exclusive advisory lock on `<disk>.lock` for `--persist` runs, held
    /// until the VM stops so concurrent VMs never corrupt the same ext4 disk.
    _persist_lock: Option<std::fs::File>,
}

/// A prepared VM answers for its plan: `prepared.cpus` is the plan's, and
/// there is no second copy to drift from it.
impl std::ops::Deref for PreparedVm {
    type Target = Plan;
    fn deref(&self) -> &Plan {
        &self.plan
    }
}

const MIB: u64 = 1024 * 1024;

fn disk_bytes(mib: u64) -> Result<u64> {
    mib.checked_mul(MIB)
        .filter(|&size| size > 0)
        .context("--disk-size must be positive and fit in bytes")
}

fn require_capacity(target: u64, current: u64) -> Result<()> {
    if target < current {
        bail!(
            "--disk-size {}MB is smaller than the base image ({}MB)",
            target / MIB,
            current.div_ceil(MIB)
        );
    }
    Ok(())
}

/// Detect SquashFS (`hsqs` at offset 0) or EROFS (`0xe2e1f5e0` at offset 1024).
fn is_immutable_rootfs(path: &str) -> bool {
    use std::os::unix::fs::FileExt;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 4];
    if file.read_exact_at(&mut head, 0).is_ok() && &head == b"hsqs" {
        return true;
    }
    let mut sb = [0u8; 4];
    file.read_exact_at(&mut sb, 1024).is_ok() && sb == [0xe2, 0xe1, 0xf5, 0xe0]
}

/// Run this before measuring or creating an instance. A checkpoint index
/// describes a virtual disk, so its file length is not its disk capacity.
fn validate_source_size(source: &str, indexed: bool, disk_size: u64) -> Result<()> {
    let target = disk_bytes(disk_size)?;
    let current = if indexed {
        vm_store::ChunkIndex::load(source)?.disk_size()
    } else {
        std::fs::metadata(source)?.len()
    };
    require_capacity(target, current)
}

pub(crate) fn parse_guest_os(raw: Option<&str>) -> Result<GuestOs> {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        None | Some("linux") | Some("os1") => Ok(GuestOs::Linux),
        Some("os2") | Some("seijaku") | Some("serenity") => Ok(GuestOs::Os2),
        Some(other) => bail!("unsupported --guest '{other}' (expected linux or os2)"),
    }
}

/// Resolve a launch: flags over config over defaults, assets downloaded if
/// missing, the root image chosen. Touches no instance state.
pub(crate) fn plan(vm: &VmArgs, cfg: &Config, from: Option<&str>) -> Result<Plan> {
    trace_boot("plan start");
    let guest_os = parse_guest_os(vm.guest.as_deref())?;
    let command_line = vm.cmdline.clone();
    let default_cpus = if guest_os == GuestOs::Os2 && cfg!(target_arch = "aarch64") {
        1
    } else {
        2
    };
    let cpus = vm.cpus.or(cfg.cpus).unwrap_or(default_cpus);
    let nested_virt = vm.nested_virt || cfg.nested_virt.unwrap_or(false);
    let pin_cpus = vm.pin_cpus || cfg.pin_cpus.unwrap_or(false);
    let lock_memory = vm.lock_memory || cfg.lock_memory.unwrap_or(false);
    let default_memory = if guest_os == GuestOs::Os2 { 512 } else { 2048 };
    let memory = vm.memory.or(cfg.memory).unwrap_or(default_memory);
    let balloon = if guest_os == GuestOs::Os2 {
        None
    } else {
        Some(BalloonConfig::default())
    };
    let explicit_disk_size = vm.disk_size.or(cfg.disk_size);
    let allow_net = vm.allow_net || cfg.allow_net.unwrap_or(false);
    let allow_host_writes = vm.allow_host_writes || cfg.allow_host_writes.unwrap_or(false);
    let allow_absolute_mounts = vm.allow_absolute_mounts;
    let verbose = vm.verbose;

    let net_tap = match vm.net_tap.as_deref().or(cfg.net_tap.as_deref()) {
        Some(spec) => Some(
            parse_tap_spec(spec).with_context(|| format!("invalid --net-tap spec: '{spec}'"))?,
        ),
        None => None,
    };

    let gpu_mode = vm.gpu.or(cfg.gpu).unwrap_or(vm::GpuMode::None);
    let gpu_bridge_port = vm.gpu_bridge_port.or(cfg.gpu_bridge_port);
    let gpu_cap = vm::detect_host_gpu_capability();
    let mut gpu_plan = vm::resolve_gpu_plan(gpu_mode, &gpu_cap)?;
    if let Some(port) = gpu_bridge_port {
        gpu_plan = gpu_plan
            .with_host_bridge_port(port)
            .map_err(|e| anyhow::anyhow!(e))?;
    }

    let (mut proxy_config, zt_plan) = build_network_plan(vm, cfg, allow_net)?;
    if net_tap.is_some() && proxy_config.is_some() {
        bail!("--net-tap cannot be combined with --allow-net or --zt");
    }
    if gpu_plan.uses_vsock_bridge() {
        if let (Some(ref mut proxy), Some(host_port)) =
            (&mut proxy_config, gpu_plan.host_bridge_port())
        {
            if !proxy.expose_host.iter().any(|m| m.guest_port == host_port) {
                proxy.expose_host.push(vm_proxy::config::ExposeHostMapping {
                    host_port,
                    guest_port: host_port,
                });
            }
        }
    }

    // Merge secondary disks: CLI flags + config file
    let mut disk_strs: Vec<&str> = vm.disk.iter().map(|s| s.as_str()).collect();
    if let Some(ref cfg_disks) = cfg.disks {
        for d in cfg_disks {
            disk_strs.push(d.as_str());
        }
    }
    let mut extra_disks = Vec::with_capacity(disk_strs.len());
    for s in &disk_strs {
        let dc = parse_disk_spec(s).with_context(|| format!("invalid --disk spec: '{s}'"))?;
        if !std::path::Path::new(&dc.path).exists() {
            bail!("attached disk not found at {}", dc.path);
        }
        extra_disks.push(dc);
    }

    // Merge port forwards: CLI flags + config file
    let mut port_strs: Vec<&str> = vm.port.iter().map(|s| s.as_str()).collect();
    if let Some(ref cfg_ports) = cfg.ports {
        for p in cfg_ports {
            port_strs.push(p.as_str());
        }
    }
    let mut forwards = Vec::new();
    for s in &port_strs {
        let mapping =
            parse_port_mapping(s).with_context(|| format!("invalid port mapping: '{}'", s))?;
        forwards.push(mapping);
    }

    // Merge mounts: CLI flags + config file
    let mut mount_strs: Vec<&str> = vm.mount.iter().map(|s| s.as_str()).collect();
    if let Some(ref cfg_mounts) = cfg.mounts {
        for m in cfg_mounts {
            mount_strs.push(m.as_str());
        }
    }
    let mut mounts = Vec::new();
    for s in &mount_strs {
        let mc = parse_mount_spec(s).with_context(|| format!("invalid mount spec: '{}'", s))?;
        mounts.push(mc);
    }

    if !mounts.is_empty() {
        validate_mounts(&mounts, allow_host_writes, allow_absolute_mounts)?;
    }

    // Merge named virtio-fs shares (--share tag:host_path[:ro|:rw][:direct|:writeback])
    let mut share_strs: Vec<&str> = vm.share.iter().map(|s| s.as_str()).collect();
    if let Some(ref cfg_shares) = cfg.shares {
        for s in cfg_shares {
            share_strs.push(s.as_str());
        }
    }
    let mut shares = Vec::with_capacity(share_strs.len());
    for s in &share_strs {
        let sc = parse_share_spec(s).with_context(|| format!("invalid --share spec: '{s}'"))?;
        shares.push(sc);
    }
    if !shares.is_empty() {
        validate_shares(&shares, allow_host_writes, allow_absolute_mounts)?;
    }

    let data_dir = vm::default_data_dir();

    // Auto-download assets when using default paths
    if vm.kernel.is_none()
        && vm.rootfs.is_none()
        && vm.initrd.is_none()
        && !assets::assets_ready(&data_dir)
    {
        assets::download_os_image(&data_dir)?;
    }

    let kernel_path = vm
        .kernel
        .clone()
        .unwrap_or_else(|| format!("{}/Image", data_dir));
    let rootfs_path = vm
        .rootfs
        .clone()
        .unwrap_or_else(|| format!("{}/rootfs.ext4", data_dir));
    // Direct boot is the default: the kernel mounts /dev/vda and starts
    // /usr/bin/vm-guest itself. An initramfs is only used when explicitly
    // requested (--initrd / HANZO_VM_INITRD), kept as a fallback path.
    let initrd_path = match vm.initrd.clone() {
        Some(p) => {
            if !std::path::Path::new(&p).exists() {
                bail!("initramfs not found at {}", p);
            }
            Some(p)
        }
        None => None,
    };

    if !std::path::Path::new(&kernel_path).exists() {
        bail!(
            "Kernel not found at {}. Run `hanzo-vm init` to download.",
            kernel_path
        );
    }

    // Determine source for working copy: checkpoint or base rootfs
    let checkpoints_dir = format!("{}/checkpoints", data_dir);
    let mut cas_index: Option<String> = None;
    let source = match from {
        Some(name) => {
            vm::validate_checkpoint_name(name).map_err(|e| anyhow::anyhow!(e))?;
            // Check .idx (CAS) first, then .ext4 (legacy)
            let idx_path = format!("{}/{}.idx", checkpoints_dir, name);
            let ext4_path = format!("{}/{}.ext4", checkpoints_dir, name);
            let source = if std::path::Path::new(&idx_path).exists() {
                cas_index = Some(idx_path.clone());
                idx_path
            } else if std::path::Path::new(&ext4_path).exists() {
                ext4_path
            } else {
                bail!("Checkpoint '{}' not found", name);
            };
            stamp::require(&source, &format!("checkpoint '{}'", name))?;
            source
        }
        None => {
            if !std::path::Path::new(&rootfs_path).exists() {
                bail!(
                    "Rootfs not found at {}. Run `hanzo-vm init` to download.",
                    rootfs_path
                );
            }
            if guest_os == GuestOs::Linux {
                stamp::require(
                    &rootfs_path,
                    &format!("the root filesystem {}", rootfs_path),
                )?;
            }
            rootfs_path
        }
    };

    let immutable_rootfs =
        vm.immutable_rootfs || (cas_index.is_none() && is_immutable_rootfs(&source));
    let no_copy_rootfs = vm.no_copy_rootfs || immutable_rootfs || guest_os == GuestOs::Os2;

    let disk_size = if no_copy_rootfs {
        anyhow::ensure!(
            cas_index.is_none(),
            "--no-copy-rootfs cannot be used with a CAS checkpoint"
        );
        match explicit_disk_size {
            Some(mb) => mb,
            None => std::fs::metadata(&source)?.len().div_ceil(MIB).max(1),
        }
    } else {
        let mb = explicit_disk_size.unwrap_or(4096);
        validate_source_size(&source, cas_index.is_some(), mb)?;
        mb
    };
    trace_boot("plan done (config + assets checked)");
    Ok(Plan {
        source_rootfs: source,
        cas_index,
        kernel_path,
        initrd_path,
        guest_os,
        command_line,
        cpus,
        nested_virt,
        pin_cpus,
        lock_memory,
        memory,
        balloon,
        disk_size,
        no_copy_rootfs,
        immutable_rootfs,
        extra_disks,
        proxy_config,
        net_tap,
        zt_plan,
        gpu_plan,
        verbose,
        forwards,
        mounts,
        shares,
    })
}

/// Prepare a VM instance from a plan. `discard` marks a throwaway disk (plain
/// `run`): it is unlinked while the VM holds it open, never read back, and on
/// Linux may live on tmpfs when the data dir cannot reflink.
pub(crate) fn prepare_vm(plan: Plan, discard: bool) -> Result<PreparedVm> {
    prepare_vm_with_persist(plan, discard, None)
}

/// Acquire an exclusive non-blocking advisory lock on `<disk_path>.lock` so two
/// concurrent VMs cannot mount the same `--persist` ext4 image read-write.
/// The kernel drops the lock automatically if the process exits or is killed.
fn lock_persistent_disk(disk_path: &str, name: &str) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let lock_path = format!("{disk_path}.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .with_context(|| format!("failed to open persistent disk lock {lock_path}"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            bail!(
                "persistent disk '{name}' ({disk_path}) is already in use by another running VM \
                 (lock held on {lock_path})"
            );
        }
        return Err(err).with_context(|| format!("failed to lock persistent disk {lock_path}"));
    }
    Ok(file)
}

pub(crate) fn prepare_vm_with_persist(
    plan: Plan,
    discard: bool,
    persist_name: Option<&str>,
) -> Result<PreparedVm> {
    let data_dir = vm::default_data_dir();
    prepare_vm_in_dir(plan, discard, persist_name, &data_dir)
}

fn prepare_vm_in_dir(
    plan: Plan,
    discard: bool,
    persist_name: Option<&str>,
    data_dir: &str,
) -> Result<PreparedVm> {
    let use_cas = disk_backend(
        plan.cas_index.is_some(),
        &std::env::var("HANZO_VM_STORAGE").unwrap_or_default(),
        persist_name.is_some(),
        vm_store::archive_required()?,
    )?;
    let (verbose, disk_size) = (plan.verbose, plan.disk_size);
    // Create per-instance working copy (clean any stale dir from PID reuse)
    let instance_dir = format!("{}/instances/{}", data_dir, std::process::id());
    let _ = std::fs::remove_dir_all(&instance_dir);
    std::fs::create_dir_all(&instance_dir)?;

    let (mut work_rootfs, persist, persist_lock) = if let Some(name) = persist_name {
        vm::validate_checkpoint_name(name).map_err(|e| anyhow::anyhow!(e))?;
        anyhow::ensure!(
            !plan.no_copy_rootfs,
            "--no-copy-rootfs cannot be combined with --persist"
        );
        let disks_dir = format!("{}/disks", data_dir);
        std::fs::create_dir_all(&disks_dir)?;
        let disk_path = format!("{}/{}.ext4", disks_dir, name);
        let lock = lock_persistent_disk(&disk_path, name)?;
        (disk_path, true, Some(lock))
    } else {
        (format!("{}/rootfs.ext4", instance_dir), false, None)
    };
    trace_boot("prepare: instance dir ready");

    let target = disk_bytes(disk_size)?;
    let mut skip_resize = false;

    // CAS checkpoints don't need a file copy — the NBD server reads from the chunk store.
    // Persistent disks clone once atomically on first creation and boot in-place on subsequent starts.
    // Ephemeral Linux runs avoid copying the entire rootfs into /dev/shm:
    //   - immutable rootfs (SquashFS/EROFS or --immutable-rootfs): mounted read-only directly
    //   - ext4 (vm-linux): mounts source_rootfs directly with in-memory 4 KiB CoW overlay
    if plan.no_copy_rootfs {
        anyhow::ensure!(
            !persist,
            "--no-copy-rootfs cannot be combined with --persist"
        );
        anyhow::ensure!(
            plan.cas_index.is_none(),
            "--no-copy-rootfs cannot be used with a CAS checkpoint"
        );
        work_rootfs = plan.source_rootfs.clone();
        skip_resize = true;
    } else if plan.cas_index.is_none() {
        if persist && std::path::Path::new(&work_rootfs).exists() {
            stamp::require(&work_rootfs, &format!("persistent disk {}", work_rootfs))?;
            if verbose {
                eprintln!("hanzo-vm: reusing persistent disk {}", work_rootfs);
            }
        } else if discard
            && !persist
            && try_ephemeral_cow(&plan.source_rootfs, &mut work_rootfs, target)?
        {
            skip_resize = true;
        } else {
            if verbose {
                eprintln!("hanzo-vm: creating working copy...");
            }
            let pre_resize_len = std::fs::metadata(&plan.source_rootfs)
                .map(|m| m.len())
                .unwrap_or(0);
            let needs_warm = if persist {
                // Stage into a sibling temp file, extend to target size, then rename
                // atomically so a crashed or interrupted creation never leaves a
                // truncated persistent disk or orphaned `.guest-auth` sidecar.
                let mut staging = format!("{}.tmp.{}", work_rootfs, std::process::id());
                let _ = std::fs::remove_file(&staging);
                let init_res = (|| -> Result<bool> {
                    let warm = clone_rootfs(&plan.source_rootfs, &mut staging, false, target)?;
                    let f = std::fs::OpenOptions::new().write(true).open(&staging)?;
                    let current = f.metadata()?.len();
                    require_capacity(target, current)?;
                    if target > current {
                        f.set_len(target)?;
                    }
                    drop(f);
                    std::fs::rename(&staging, &work_rootfs).with_context(|| {
                        format!("failed to move staged persistent disk into {work_rootfs}")
                    })?;
                    stamp::grant(&work_rootfs)?;
                    Ok(warm)
                })();
                let warm = match init_res {
                    Ok(warm) => warm,
                    Err(e) => {
                        let _ = std::fs::remove_file(&staging);
                        return Err(e);
                    }
                };
                skip_resize = true;
                warm
            } else {
                clone_rootfs(&plan.source_rootfs, &mut work_rootfs, true, target)?
            };
            if needs_warm && pre_resize_len > 0 {
                let warm_path = work_rootfs.clone();
                std::thread::spawn(move || {
                    let _ = warm_data_extents(&warm_path, pre_resize_len);
                });
            }
        }
    } else {
        // Create a minimal placeholder so the VM builder doesn't fail
        std::fs::File::create(&work_rootfs)?;
    }
    trace_boot("prepare: rootfs cloned");

    // Extend raw working copies to requested disk size (in-memory CoW and qcow2 overlays
    // carry their virtual size without modifying or copying the backing file).
    if !skip_resize {
        let f = std::fs::OpenOptions::new().write(true).open(&work_rootfs)?;
        let current = f.metadata()?.len();
        require_capacity(target, current)?;
        if target > current {
            f.set_len(target)?;
        }
        drop(f);
    }

    trace_boot("prepare_vm done (disk cloned + extended)");
    Ok(PreparedVm {
        plan,
        instance_dir,
        work_rootfs,
        sync_before_stop: persist,
        discard_disk: discard && !persist,
        persist,
        use_cas,
        _persist_lock: persist_lock,
    })
}

/// Zero-copy ephemeral disk setup on Linux.
/// Native KVM (`vm-linux`) uses an in-memory 4 KiB CoW overlay over the raw
/// backing image. Returns `Ok(true)` when `work_rootfs` is ready without cloning.
#[cfg(target_os = "linux")]
fn try_ephemeral_cow(
    source: &str,
    work_rootfs: &mut String,
    target_bytes: u64,
) -> Result<bool> {
    let current = std::fs::metadata(source)?.len();
    require_capacity(target_bytes, current)?;
    if target_bytes == current {
        *work_rootfs = source.to_string();
        return Ok(true);
    }
    Ok(false)
}

#[cfg(not(target_os = "linux"))]
fn try_ephemeral_cow(
    _source: &str,
    _work_rootfs: &mut String,
    _target_bytes: u64,
) -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "macos")]
#[allow(clippy::ptr_arg)]
fn clone_rootfs(source: &str, work_rootfs: &mut String, _discard: bool, _bytes: u64) -> Result<bool> {
    clone_file(source, work_rootfs)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn clone_rootfs(source: &str, work_rootfs: &mut String, discard: bool, bytes: u64) -> Result<bool> {
    if vm::reflink_file(source, work_rootfs).is_ok() {
        return Ok(true);
    }
    if discard {
        if let Some(path) = tmpfs_work_path(bytes) {
            if clone_file(source, &path).is_ok() {
                *work_rootfs = path;
                return Ok(false);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    clone_file(source, work_rootfs)?;
    Ok(false)
}

fn warm_data_extents(path: &str, max_bytes: u64) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;

    let file = std::fs::File::open(path)?;
    let limit = file.metadata()?.len().min(max_bytes);
    if limit == 0 {
        return Ok(0);
    }

    let fd = file.as_raw_fd();
    let mut buf = vec![0u8; 1 << 20];
    let mut off: u64 = 0;
    let mut warmed: u64 = 0;

    while off < limit {
        let data = unsafe { libc::lseek(fd, off as libc::off_t, libc::SEEK_DATA) };
        if data < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return warm_range(fd, off, limit, &mut buf).map(|n| warmed + n);
        }
        let data = data as u64;
        if data >= limit {
            break;
        }
        let hole = unsafe { libc::lseek(fd, data as libc::off_t, libc::SEEK_HOLE) };
        let end = if hole < 0 {
            limit
        } else {
            (hole as u64).min(limit)
        };
        warmed += warm_range(fd, data, end, &mut buf)?;
        off = end;
    }

    Ok(warmed)
}

fn warm_range(fd: std::os::fd::RawFd, start: u64, end: u64, buf: &mut [u8]) -> std::io::Result<u64> {
    let mut pos = start;
    let mut warmed = 0u64;
    while pos < end {
        let want = ((end - pos) as usize).min(buf.len());
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                want,
                pos as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            break;
        }
        pos += n as u64;
        warmed += n as u64;
    }
    Ok(warmed)
}

/// Where this user's throwaway disks live on tmpfs. /dev/shm is shared by
/// every user, so the directory is per user and `vm::private_dir` refuses one
/// that someone else made.
#[cfg(target_os = "linux")]
pub(crate) fn tmpfs_dir() -> String {
    // SAFETY: geteuid has no preconditions and cannot fail.
    format!("/dev/shm/hanzo-vm-{}", unsafe { libc::geteuid() })
}

/// A per-pid path in [`tmpfs_dir`], only when the tmpfs has room for the full
/// disk. `prune` sweeps leftovers of crashed runs.
#[cfg(target_os = "linux")]
fn tmpfs_work_path(bytes: u64) -> Option<String> {
    let dir = tmpfs_dir();
    vm::private_dir(std::path::Path::new(&dir)).ok()?;
    if nix_statvfs(&dir)? < bytes {
        return None;
    }
    let path = format!("{}/{}.ext4", dir, std::process::id());
    // The leftover of a crashed run with this pid. The directory is ours
    // alone, so this unlink can only remove our own file.
    let _ = std::fs::remove_file(&path);
    Some(path)
}

/// Available bytes on the filesystem holding `path`.
#[cfg(target_os = "linux")]
fn nix_statvfs(path: &str) -> Option<u64> {
    let c_path = CString::new(path).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

pub(crate) fn build_sandbox(
    prepared: &PreparedVm,
    console: bool,
    network_fd: Option<i32>,
    nbd_uri: Option<&str>,
) -> Result<Sandbox> {
    let mut builder = Sandbox::builder()
        .kernel(&prepared.kernel_path)
        .rootfs(&prepared.work_rootfs)
        .rootfs_read_only(
            prepared.guest_os == GuestOs::Linux
                && (prepared.no_copy_rootfs || prepared.immutable_rootfs),
        )
        .overlay_rootfs(prepared.immutable_rootfs)
        .guest_os(prepared.guest_os)
        .cpus(prepared.cpus)
        .nested_virt(prepared.nested_virt)
        .pin_cpus(prepared.pin_cpus)
        .lock_memory(prepared.lock_memory)
        .memory_mb(prepared.memory)
        .balloon_config(prepared.balloon.clone())
        .console(console)
        .verbose(prepared.verbose)
        .sync_disk(!prepared.discard_disk);

    for disk in &prepared.extra_disks {
        builder = builder.disk(disk.clone());
    }

    if let Some(ref tap) = prepared.net_tap {
        builder = builder.network_tap(tap.clone());
    } else if let Some(fd) = network_fd {
        builder = builder.network_fd(fd);
        if let Some(ref proxy) = prepared.proxy_config {
            if proxy.guest_cidr != vm_proxy::GuestCidr::DEFAULT {
                builder = builder.guest_cidr(proxy.guest_cidr.to_string());
            }
        }
    }

    if let Some(uri) = nbd_uri {
        builder = builder.nbd_uri(uri);
    }

    if let Some(ref cmdline) = prepared.command_line {
        builder = builder.command_line(cmdline.clone());
    }

    if let Some(initrd) = &prepared.initrd_path {
        builder = builder.initrd(initrd);
    }

    for m in &prepared.mounts {
        builder = builder.mount(m.clone());
    }

    for s in &prepared.shares {
        builder = builder.share(s.clone());
    }

    builder = builder.gpu_plan(prepared.gpu_plan.clone());

    builder.build()
}

/// Start the CAS NBD server for a prepared VM. Direct disk mode is the
/// default; CAS is opt-in via HANZO_VM_STORAGE=cas. Booting from a CAS
/// checkpoint always uses NBD since the chunk store is the only place its
/// content exists.
pub(crate) fn start_nbd(prepared: &PreparedVm) -> Result<Option<vm_store::NbdHandle>> {
    if !prepared.use_cas {
        return Ok(None);
    }
    let socket_path = format!("{}/nbd.sock", prepared.instance_dir);
    let data_dir = vm::default_data_dir();
    let cas_dir = format!("{}/cas", data_dir);
    let index_path = if let Some(ref idx) = prepared.cas_index {
        idx.clone()
    } else {
        let source_hash = blake3::hash(prepared.source_rootfs.as_bytes()).to_hex();
        format!("{}/cas/indexes/{}.idx", data_dir, &source_hash[..16])
    };
    let target_size = disk_bytes(prepared.disk_size)?;
    Ok(Some(vm_store::start_cas_nbd_server(
        &prepared.source_rootfs,
        &cas_dir,
        &index_path,
        &socket_path,
        target_size,
    )?))
}

pub(crate) struct RunResult {
    pub exit_code: i32,
    pub nbd_handle: Option<vm_store::NbdHandle>,
}

/// Start host-side networking (optional Zero Trust tunnel + `vm-proxy`) for a prepared VM.
pub(crate) fn start_networking(
    prepared: &PreparedVm,
) -> Result<(
    Option<i32>,
    Option<vm_proxy::ProxyHandle>,
    Option<ZtTunnelGuard>,
)> {
    let Some(ref base_config) = prepared.proxy_config else {
        return Ok((None, None, None));
    };

    let mut proxy_config = base_config.clone();
    let zt_guard = if let Some(ref zt_plan) = prepared.zt_plan {
        zt::start_tunnels(zt_plan, &mut proxy_config, prepared.verbose)?
    } else {
        None
    };

    let (vm_fd, host_fd) = vm_proxy::create_socketpair()?;
    let handle = vm_proxy::start(host_fd, proxy_config)?;

    if prepared.verbose {
        eprintln!("hanzo-vm: proxy started");
    }

    Ok((Some(vm_fd), Some(handle), zt_guard))
}

pub(crate) fn run_command(prepared: &PreparedVm, command: &[String]) -> Result<RunResult> {
    if prepared.verbose {
        eprintln!("hanzo-vm: kernel={}", prepared.kernel_path);
        eprintln!("hanzo-vm: rootfs={} (work copy)", prepared.work_rootfs);
    }
    eprintln!(
        "hanzo-vm: booting VM ({}cpus, {}MB RAM, {}MB disk)...",
        prepared.cpus, prepared.memory, prepared.disk_size
    );

    // Set up proxy networking if --allow-net or --zt
    let (vm_fd, proxy_handle, _zt_guard) = start_networking(prepared)?;

    let nbd_handle = start_nbd(prepared)?;
    let nbd_uri = nbd_handle.as_ref().map(|h| h.uri());
    trace_boot("proxy + storage ready");

    let sandbox = Arc::new(build_sandbox(prepared, false, vm_fd, nbd_uri.as_deref())?);
    if prepared.verbose {
        eprintln!("hanzo-vm: VM created and validated successfully");
    }
    trace_boot("sandbox built + validated");

    sandbox.start()?;
    let _sigterm = crate::signal::ShutdownGuard::install(sandbox.clone(), None);
    if prepared.verbose {
        eprintln!("hanzo-vm: VM started, waiting for guest...");
    }
    // On macOS / raw Linux clones, the VMM already holds the file open so
    // unlinking now skips teardown deletion. Never unlink the shared source
    // image or a qcow2 overlay still being opened by Cloud Hypervisor.
    if prepared.discard_disk
        && prepared.work_rootfs != prepared.plan.source_rootfs
        && !prepared.work_rootfs.ends_with(".qcow2")
    {
        let _ = std::fs::remove_file(&prepared.work_rootfs);
    }
    trace_boot("vm running");
    if std::env::var("HANZO_VM_BOOT_TRACE").is_ok() && sandbox.wait_ready().is_ok() {
        trace_boot("guest vsock ready");
    }

    let _fwd = if !prepared.forwards.is_empty() {
        Some(sandbox.start_port_forwarding(&prepared.forwards)?)
    } else {
        None
    };

    // Inject GPU bridge env vars and (when MITM is needed) CA cert + secret placeholders
    let gateway_ip = prepared
        .proxy_config
        .as_ref()
        .map(|p| p.guest_cidr.gateway_ip());
    let mut env = prepared.gpu_plan.guest_env(gateway_ip);
    if let Some(ref handle) = proxy_handle {
        if !handle.placeholders.is_empty() {
            sandbox.write_file(
                "/usr/local/share/ca-certificates/vm-proxy.crt",
                &handle.ca_cert_pem,
            )?;
            sandbox.exec(
                &["update-ca-certificates", "--fresh"],
                &mut std::io::sink(),
                &mut std::io::sink(),
            )?;
            if prepared.verbose {
                eprintln!("hanzo-vm: proxy CA certificate injected");
            }
            for (name, placeholder) in &handle.placeholders {
                env.insert(name.clone(), placeholder.clone());
            }
        }
    }

    let exec_result = if std::io::stdin().is_terminal() {
        sandbox.shell(command, &env)
    } else {
        sandbox.exec_with_env(
            command,
            &env,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )
    };
    trace_boot("command done");

    drop(_sigterm);
    if crate::signal::shutdown_requested() {
        drop(proxy_handle);
        let _ = sandbox.stop();
        drop(_zt_guard);
        trace_boot("vm stopped (SIGTERM)");
        return Ok(RunResult {
            exit_code: exec_result.unwrap_or(143),
            nbd_handle,
        });
    }

    let exit_code = match exec_result {
        Ok(code) => code,
        Err(e) => {
            // Stop the VMM cleanly on error (e.g. guest auth or vsock failure)
            // so child processes are reaped and guest CID lock files are unlinked.
            drop(proxy_handle);
            let _ = sandbox.stop();
            drop(_zt_guard);
            trace_boot("vm stopped (error)");
            return Err(e);
        }
    };
    if prepared.sync_before_stop {
        let sync = sandbox.exec(&["sync"], &mut std::io::sink(), &mut std::io::sink());
        drop(proxy_handle);
        finish_checkpoint(sync, sandbox.stop())?;
    } else {
        drop(proxy_handle);
        let _ = sandbox.stop();
    }
    drop(_zt_guard);
    trace_boot("vm stopped");
    Ok(RunResult {
        exit_code,
        nbd_handle,
    })
}

/// Resolve proxy + Zero Trust network planning without touching host sockets or spawning subprocesses.
fn build_network_plan(
    vm: &VmArgs,
    cfg: &Config,
    allow_net: bool,
) -> Result<(Option<vm_proxy::config::ProxyConfig>, Option<ZtPlan>)> {
    let cfg_zt = cfg.zero_trust.as_ref();
    let zt_enabled = vm.zt
        || cfg_zt.and_then(|z| z.enabled).unwrap_or_else(|| {
            !vm.zt_service.is_empty()
                || cfg_zt
                    .and_then(|z| z.services.as_ref())
                    .is_some_and(|s| !s.is_empty())
        });

    if !allow_net && !zt_enabled {
        return Ok((None, None));
    }

    let mut proxy = cfg.to_proxy_config()?;

    if let Some(ref cidr) = vm.guest_cidr {
        proxy.guest_cidr = vm_proxy::GuestCidr::parse(cidr).map_err(|e| anyhow::anyhow!(e))?;
    }

    if let Some(resolver) = vm.dns_resolver {
        proxy.dns_resolver = resolver;
    }

    // Merge --secret flags: NAME=ENV_VAR@host1,host2
    for s in &vm.secret {
        let (name, from, hosts) = parse_secret_flag(s).with_context(|| {
            format!("invalid --secret: '{}' (expected NAME=ENV@host1,host2)", s)
        })?;
        proxy
            .secrets
            .insert(name, vm_proxy::config::SecretConfig::from_env(from, hosts));
    }

    // Merge --allow-domain flags
    for d in &vm.allow_host {
        proxy.network.allow.push(d.clone());
    }
    if vm.public_only {
        proxy.network.public_only = true;
    }

    // Merge --expose-host flags
    for s in &vm.expose_host {
        let mapping = crate::config::parse_expose_host(s)
            .with_context(|| format!("invalid --expose-host: '{}'", s))?;
        proxy.expose_host.push(mapping);
    }

    let zt_plan = if zt_enabled {
        proxy.zero_trust.enabled = true;

        let identity = vm.zt_identity.clone().or_else(|| {
            cfg_zt.and_then(|z| z.identity.clone()).map(|p| {
                if p.is_relative() {
                    if let Some(ref dir) = cfg.config_dir {
                        return dir.join(p);
                    }
                }
                p
            })
        });
        let controller = vm
            .zt_controller
            .clone()
            .or_else(|| cfg_zt.and_then(|z| z.controller.clone()));
        let token_command = vm
            .zt_token_command
            .clone()
            .or_else(|| cfg_zt.and_then(|z| z.token_command.clone()));

        let mut services = Vec::new();
        if let Some(cfg_services) = cfg_zt.and_then(|z| z.services.as_ref()) {
            for s in cfg_services {
                services.push(zt::parse_zt_service_spec(s)?);
            }
        }
        for s in &vm.zt_service {
            services.push(zt::parse_zt_service_spec(s)?);
        }

        Some(ZtPlan {
            identity,
            controller,
            token_command,
            services,
        })
    } else {
        None
    };

    Ok((Some(proxy), zt_plan))
}

// Both operations run before checking either result. A failed sync must
// still stop the guest, and neither failure permits checkpoint publication.
fn finish_checkpoint(sync: Result<i32>, stop: Result<()>) -> Result<()> {
    stop.context("failed to stop VM before saving disk state")?;
    let status = sync.context("guest sync failed before saving disk state")?;
    anyhow::ensure!(
        status == 0,
        "guest sync exited with {status} before saving disk state"
    );
    Ok(())
}

// A CAS checkpoint uses a throwaway placeholder. Never create that
// placeholder at a named disk path, which would truncate an existing disk.
fn disk_backend(indexed: bool, storage: &str, persist: bool, archive: bool) -> Result<bool> {
    let cas = indexed || matches!(storage, "cas" | "nbd");
    anyhow::ensure!(
        !(persist && cas),
        "--persist requires a direct disk and cannot use a CAS checkpoint"
    );
    anyhow::ensure!(
        !archive || cas,
        "a required S3 archive needs HANZO_VM_STORAGE=cas on a supported backend"
    );
    Ok(cas)
}

/// Pure string validation — no filesystem access. Separated from `parse_mount_spec`
/// so unit tests can exercise mode/path/cache logic without touching the filesystem.
///
/// Accepts `HOST:GUEST[:ro|:rw][:nocache|:cache=never|auto|always]` (options may
/// be separated by `:` or `,` in any order). Defaults to `ro` and `cache_mode: None`
/// (which defaults to `auto` so guest `MAP_SHARED`
/// mmap continues to work safely).
fn parse_mount_parts(host: &str, guest: &str, opts: Option<&str>) -> Result<MountConfig> {
    if !guest.starts_with('/') {
        bail!("guest path must be absolute (start with /): '{}'", guest);
    }
    let mut read_only: Option<bool> = None;
    let mut cache_mode: Option<MountCacheMode> = None;

    if let Some(raw_opts) = opts {
        for tok in raw_opts.split([':', ',']) {
            match tok {
                "ro" => {
                    if read_only == Some(false) {
                        bail!("conflicting mount options: both 'ro' and 'rw' specified");
                    }
                    read_only = Some(true);
                }
                "rw" => {
                    if read_only == Some(true) {
                        bail!("conflicting mount options: both 'ro' and 'rw' specified");
                    }
                    read_only = Some(false);
                }
                "direct" | "cache=direct" => {
                    if let Some(prev) = cache_mode {
                        if prev != MountCacheMode::Direct {
                            bail!("conflicting mount cache options");
                        }
                    }
                    cache_mode = Some(MountCacheMode::Direct);
                }
                "writeback" | "cache=writeback" => {
                    if let Some(prev) = cache_mode {
                        if prev != MountCacheMode::Writeback {
                            bail!("conflicting mount cache options");
                        }
                    }
                    cache_mode = Some(MountCacheMode::Writeback);
                }
                "nocache" | "cache=never" => {
                    if let Some(prev) = cache_mode {
                        if prev != MountCacheMode::Never {
                            bail!("conflicting mount cache options");
                        }
                    }
                    cache_mode = Some(MountCacheMode::Never);
                }
                "cache=auto" => {
                    if let Some(prev) = cache_mode {
                        if prev != MountCacheMode::Auto {
                            bail!("conflicting mount cache options");
                        }
                    }
                    cache_mode = Some(MountCacheMode::Auto);
                }
                "cache=always" => {
                    if let Some(prev) = cache_mode {
                        if prev != MountCacheMode::Always {
                            bail!("conflicting mount cache options");
                        }
                    }
                    cache_mode = Some(MountCacheMode::Always);
                }
                other => {
                    bail!(
                        "invalid mount option '{}': expected 'ro', 'rw', 'direct', 'writeback', 'nocache', or 'cache=direct|writeback|never|auto|always'",
                        other
                    );
                }
            }
        }
    }

    let default_read_only = vm_proto::volume::socket(host).is_none();
    Ok(MountConfig {
        host_path: host.to_string(),
        guest_path: guest.to_string(),
        read_only: read_only.unwrap_or(default_read_only),
        cache_mode,
    })
}

fn parse_mount_spec(s: &str) -> Result<MountConfig> {
    if let Some(rest) = vm_proto::volume::socket(s) {
        let parts: Vec<&str> = rest.splitn(3, ':').collect();
        if parts.len() < 2 || parts[0].is_empty() {
            bail!(
                "expected {}SOCKET:GUEST[:ro|rw] format (e.g. {}./vol.sock:/mnt/v)",
                vm_proto::volume::SCHEME,
                vm_proto::volume::SCHEME,
            );
        }
        let canon = std::fs::canonicalize(parts[0])
            .with_context(|| format!("vfs socket does not exist: '{}'", parts[0]))?
            .to_string_lossy()
            .to_string();
        let host_path = format!("{}{}", vm_proto::volume::SCHEME, canon);
        return parse_mount_parts(&host_path, parts[1], parts.get(2).copied());
    }

    let parts: Vec<&str> = s.splitn(3, ':').collect();
    if parts.len() < 2 {
        bail!("expected HOST:GUEST[:ro|rw][:nocache|cache=never|auto|always] format (e.g. ./src:/workspace:rw)");
    }

    let host_path = std::fs::canonicalize(parts[0])
        .with_context(|| format!("host path does not exist: '{}'", parts[0]))?
        .to_string_lossy()
        .to_string();

    let guest = parts[1];
    let opts = parts.get(2).copied();

    parse_mount_parts(&host_path, guest, opts)
}

fn parse_share_spec(s: &str) -> Result<ShareConfig> {
    let parsed = vm_proto::VirtioFsShareSpec::parse(s).map_err(|e| anyhow::anyhow!(e))?;
    let host_path = if let Some(sock) = vm_proto::volume::socket(&parsed.host_path) {
        let canon = std::fs::canonicalize(sock)
            .with_context(|| format!("vfs socket does not exist: '{sock}'"))?
            .to_string_lossy()
            .to_string();
        format!("{}{}", vm_proto::volume::SCHEME, canon)
    } else {
        std::fs::canonicalize(&parsed.host_path)
            .with_context(|| format!("share host path does not exist: '{}'", parsed.host_path))?
            .to_string_lossy()
            .to_string()
    };
    Ok(ShareConfig {
        tag: parsed.tag,
        host_path,
        read_only: parsed.read_only,
        cache_mode: parsed.cache_mode,
    })
}

fn validate_shares(
    shares: &[ShareConfig],
    allow_host_writes: bool,
    allow_absolute_mounts: bool,
) -> Result<()> {
    let mut seen_tags = std::collections::HashSet::with_capacity(shares.len());
    for sc in shares {
        if !seen_tags.insert(sc.tag.as_str()) {
            bail!("duplicate --share tag '{}'", sc.tag);
        }
    }
    let as_mounts: Vec<MountConfig> = shares
        .iter()
        .map(|sc| MountConfig {
            host_path: sc.host_path.clone(),
            guest_path: format!("/{}", sc.tag),
            read_only: sc.read_only,
            cache_mode: Some(MountCacheMode::from(sc.cache_mode)),
        })
        .collect();
    validate_mounts(&as_mounts, allow_host_writes, allow_absolute_mounts)
}

fn validate_mounts(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    allow_absolute_mounts: bool,
) -> Result<()> {
    if allow_absolute_mounts {
        return validate_mounts_policy(mounts, allow_host_writes, true, std::path::Path::new("/"));
    }
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let cwd =
        std::fs::canonicalize(&cwd).context("failed to canonicalize current working directory")?;
    validate_mounts_policy(mounts, allow_host_writes, false, &cwd)
}

#[cfg(test)]
fn validate_mounts_with_cwd(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    cwd: &std::path::Path,
) -> Result<()> {
    validate_mounts_policy(mounts, allow_host_writes, false, cwd)
}

fn validate_mounts_policy(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    allow_absolute_mounts: bool,
    cwd: &std::path::Path,
) -> Result<()> {
    let has_host_dir = mounts
        .iter()
        .any(|mc| vm_proto::volume::socket(&mc.host_path).is_none());
    if has_host_dir && !allow_absolute_mounts && cwd == std::path::Path::new("/") {
        bail!(
            "cannot use mounts when the current working directory is '/'. \
             Change to a project directory first."
        );
    }

    for mc in mounts {
        // A vfs+unix:<socket> share is served by an external `vfs serve` process
        // and neither exposes nor writes the host filesystem.
        if vm_proto::volume::socket(&mc.host_path).is_some() {
            continue;
        }

        let host = std::path::Path::new(&mc.host_path);

        if host == std::path::Path::new("/") {
            bail!("mounting '/' as a host path is not allowed. Mount a specific subdirectory instead.");
        }

        if !allow_absolute_mounts && !host.starts_with(cwd) {
            bail!(
                "mount host path '{}' is outside the current working directory '{}'. \
                 Only paths within CWD can be mounted.",
                mc.host_path,
                cwd.display()
            );
        }

        if !mc.read_only && !allow_host_writes {
            bail!(
                "read-write mount '{}:{}:rw' requires --allow-host-writes flag \
                 (or \"allow_host_writes\": true in config).",
                mc.host_path,
                mc.guest_path
            );
        }
    }

    Ok(())
}

/// Parse `--disk PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard]`
/// (default mode: `rw`, `DiskCacheMode::Auto`, `discard: true`).
///
/// Options may be separated by `:` or `,` in any order after the path. Any colons
/// in parent directory names (before the final `/`) are preserved untouched.
pub(crate) fn parse_disk_spec(s: &str) -> Result<DiskConfig> {
    let base_start = s.rfind('/').map(|i| i + 1).unwrap_or(0);
    let (path, raw_opts) = match s[base_start..].find(':') {
        Some(rel_colon) => {
            let split_at = base_start + rel_colon;
            (&s[..split_at], Some(&s[split_at + 1..]))
        }
        None => (s, None),
    };
    if path.is_empty() {
        bail!("disk path cannot be empty");
    }

    let mut read_only: Option<bool> = None;
    let mut cache_mode: Option<DiskCacheMode> = None;
    let mut discard: Option<bool> = None;

    if let Some(opts) = raw_opts {
        for tok in opts.split([':', ',']) {
            match tok {
                "ro" => {
                    if read_only == Some(false) {
                        bail!("conflicting disk options: both 'ro' and 'rw' specified");
                    }
                    read_only = Some(true);
                }
                "rw" => {
                    if read_only == Some(true) {
                        bail!("conflicting disk options: both 'ro' and 'rw' specified");
                    }
                    read_only = Some(false);
                }
                "direct" => {
                    if cache_mode == Some(DiskCacheMode::Cached) {
                        bail!("conflicting disk cache options: both 'direct' and 'cached' specified");
                    }
                    cache_mode = Some(DiskCacheMode::Direct);
                }
                "cached" => {
                    if cache_mode == Some(DiskCacheMode::Direct) {
                        bail!("conflicting disk cache options: both 'direct' and 'cached' specified");
                    }
                    cache_mode = Some(DiskCacheMode::Cached);
                }
                "discard" => {
                    if discard == Some(false) {
                        bail!("conflicting disk options: both 'discard' and 'nodiscard' specified");
                    }
                    discard = Some(true);
                }
                "nodiscard" => {
                    if discard == Some(true) {
                        bail!("conflicting disk options: both 'discard' and 'nodiscard' specified");
                    }
                    discard = Some(false);
                }
                other => bail!(
                    "invalid disk option '{other}': expected 'ro', 'rw', 'direct', 'cached', 'discard', or 'nodiscard'"
                ),
            }
        }
    }

    Ok(DiskConfig {
        path: path.to_string(),
        read_only: read_only.unwrap_or(false),
        cache_mode: cache_mode.unwrap_or(DiskCacheMode::Auto),
        discard: discard.unwrap_or(true),
    })
}

/// Parse `--net-tap IFACE[:MAC]` where `IFACE` is a Linux TAP device name (<=15 bytes)
/// and optional `MAC` is a unicast colon-separated 6-byte hardware address.
pub(crate) fn parse_tap_spec(s: &str) -> Result<TapConfig> {
    let (iface, mac_str) = match s.split_once(':') {
        Some((i, m)) => (i, Some(m)),
        None => (s, None),
    };
    if iface.is_empty() || iface.len() >= 16 {
        bail!("TAP interface name '{iface}' must be 1..=15 bytes");
    }
    if iface.bytes().any(|b| !b.is_ascii_graphic() || b == b'/') {
        bail!("invalid characters in TAP interface name '{iface}'");
    }
    let mac = match mac_str {
        Some(m) => Some(parse_mac_address(m)?),
        None => None,
    };
    Ok(TapConfig {
        iface: iface.to_string(),
        mac,
    })
}

fn parse_mac_address(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        bail!("invalid MAC address '{s}': expected 6 colon-separated hex octets");
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            bail!("invalid MAC octet '{part}' in '{s}'");
        }
        bytes[i] = u8::from_str_radix(part, 16)
            .with_context(|| format!("invalid hex octet '{part}' in MAC '{s}'"))?;
    }
    if bytes == [0; 6] || (bytes[0] & 0x01) != 0 {
        bail!("MAC address '{s}' must be a non-zero unicast address");
    }
    Ok(bytes)
}

/// Parse `NAME=ENV_VAR@host1,host2` into (name, from, hosts).
fn parse_secret_flag(s: &str) -> Result<(String, String, Vec<String>)> {
    let (name, rest) = s
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("missing '=' separator"))?;
    let (from, hosts_str) = rest
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("missing '@' separator for hosts"))?;
    let hosts: Vec<String> = hosts_str.split(',').map(|h| h.trim().to_string()).collect();
    if name.is_empty() || from.is_empty() || hosts.is_empty() {
        bail!("name, env var, and hosts must all be non-empty");
    }
    Ok((name.to_string(), from.to_string(), hosts))
}

fn parse_port_mapping(s: &str) -> Result<PortMapping> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        bail!("expected HOST:GUEST format (e.g. 8080:80)");
    }
    let host_port: u16 = parts[0]
        .parse()
        .with_context(|| format!("invalid host port: '{}'", parts[0]))?;
    let guest_port: u16 = parts[1]
        .parse()
        .with_context(|| format!("invalid guest port: '{}'", parts[1]))?;
    Ok(PortMapping {
        host_port,
        guest_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measure_and_run_agree_before_opening_an_instance() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("mock-kernel");
        let root = dir.path().join("mock-disk");
        std::fs::write(&kernel, "synthetic kernel").unwrap();
        let disk = std::fs::File::create(&root).unwrap();
        disk.set_len(4096 * MIB).unwrap(); // sparse metadata fixture only
        stamp::grant(root.to_str().unwrap()).unwrap();
        for action in ["measure", "run"] {
            let cli = crate::cli::Cli::try_parse_from([
                "hanzo-vm",
                action,
                "--kernel",
                kernel.to_str().unwrap(),
                "--rootfs",
                root.to_str().unwrap(),
                "--disk-size",
                "512",
            ])
            .unwrap();
            let mut vm = match cli.command {
                crate::cli::Commands::Run { vm, .. } | crate::cli::Commands::Measure { vm, .. } => {
                    vm
                }
                _ => unreachable!(),
            };
            let cfg = Config::default();
            let err = plan(&vm, &cfg, None).err().unwrap();
            assert!(err
                .to_string()
                .contains("smaller than the base image (4096MB)"));
            vm.disk_size = Some(4096);
            assert_eq!(plan(&vm, &cfg, None).unwrap().disk_size, 4096);
        }
    }

    #[test]
    fn disk_measurement_rejects_unbootable_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rootfs.ext4");
        let base = path.to_str().unwrap();
        let file = std::fs::File::create(base).unwrap();
        file.set_len(4 * MIB + 1).unwrap();
        let err = validate_source_size(base, false, 4).unwrap_err();
        assert!(err.to_string().contains("(5MB)"));
        validate_source_size(base, false, 5).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 4 * MIB + 1);
        assert!(disk_bytes(0).is_err());
        assert!(disk_bytes(u64::MAX / MIB + 1).is_err());
        assert!(require_capacity(512 * MIB, 4096 * MIB).is_err());
        require_capacity(4096 * MIB, 4096 * MIB).unwrap();
    }

    #[test]
    fn checkpoint_capacity_is_the_logical_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snap.idx");
        let index = path.to_str().unwrap();
        vm_store::ChunkIndex::new(8 * MIB).save(index).unwrap();
        assert!(std::fs::metadata(index).unwrap().len() < MIB);
        assert!(validate_source_size(index, true, 7).is_err());
        validate_source_size(index, true, 8).unwrap();
    }

    #[test]
    fn checkpoint_requires_sync_and_stop() {
        assert!(finish_checkpoint(Ok(0), Ok(())).is_ok());
        assert!(finish_checkpoint(Ok(1), Ok(())).is_err());
        assert!(finish_checkpoint(Err(anyhow::anyhow!("guest disconnected")), Ok(())).is_err());
        assert!(finish_checkpoint(Ok(0), Err(anyhow::anyhow!("stop failed"))).is_err());
    }

    #[test]
    fn named_disks_and_required_archives_cannot_change_backends() {
        assert!(!disk_backend(false, "", true, false).unwrap());
        assert!(disk_backend(true, "direct", true, false).is_err());
        for mode in ["cas", "nbd"] {
            assert!(disk_backend(false, mode, true, false).is_err());
            assert!(disk_backend(false, mode, false, true).unwrap());
        }
        assert!(disk_backend(true, "", false, true).unwrap());
        assert!(disk_backend(false, "direct", false, true).is_err());
        assert!(disk_backend(false, "", true, true).is_err());
    }

    #[test]
    fn mount_defaults_to_read_only() {
        let mc = parse_mount_parts("/some/host", "/workspace", None).unwrap();
        assert!(mc.read_only);
        assert_eq!(mc.cache_mode, None);
        assert_eq!(mc.guest_path, "/workspace");
    }

    #[test]
    fn mount_ro_suffix() {
        let mc = parse_mount_parts("/some/host", "/workspace", Some("ro")).unwrap();
        assert!(mc.read_only);
        assert_eq!(mc.cache_mode, None);
    }

    #[test]
    fn mount_rw_suffix() {
        let mc = parse_mount_parts("/some/host", "/workspace", Some("rw")).unwrap();
        assert!(!mc.read_only);
        assert_eq!(mc.cache_mode, None);
    }

    #[test]
    fn mount_per_mount_cache_options_parse_and_validate() {
        let m1 = parse_mount_parts("/host/logs", "/var/log/app", Some("rw:nocache")).unwrap();
        assert!(!m1.read_only);
        assert_eq!(m1.cache_mode, Some(MountCacheMode::Never));

        let m2 = parse_mount_parts("/host/logs", "/var/log/app", Some("ro:cache=never")).unwrap();
        assert!(m2.read_only);
        assert_eq!(m2.cache_mode, Some(MountCacheMode::Never));

        let m3 = parse_mount_parts("/host/db", "/var/lib/db", Some("rw:cache=auto")).unwrap();
        assert!(!m3.read_only);
        assert_eq!(m3.cache_mode, Some(MountCacheMode::Auto));

        let m4 = parse_mount_parts("/host/ro", "/opt/data", Some("ro,cache=always")).unwrap();
        assert!(m4.read_only);
        assert_eq!(m4.cache_mode, Some(MountCacheMode::Always));

        // Cache-only option keeps safe ro default
        let m5 = parse_mount_parts("/host/bulk", "/mnt/bulk", Some("nocache")).unwrap();
        assert!(m5.read_only);
        assert_eq!(m5.cache_mode, Some(MountCacheMode::Never));

        // Order-independent
        let m6 = parse_mount_parts("/host/logs", "/var/log/app", Some("cache=never:rw")).unwrap();
        assert!(!m6.read_only);
        assert_eq!(m6.cache_mode, Some(MountCacheMode::Never));

        // Direct and Writeback workload-aware mount options
        let m7 = parse_mount_parts("/host/db", "/var/lib/sql", Some("rw:direct")).unwrap();
        assert!(!m7.read_only);
        assert_eq!(m7.cache_mode, Some(MountCacheMode::Direct));

        let m8 = parse_mount_parts("/host/ws", "/workspace", Some("rw:writeback")).unwrap();
        assert!(!m8.read_only);
        assert_eq!(m8.cache_mode, Some(MountCacheMode::Writeback));

        // Reject conflicts and invalid tokens
        assert!(parse_mount_parts("/host", "/guest", Some("ro:rw")).is_err());
        assert!(parse_mount_parts("/host", "/guest", Some("nocache:cache=auto")).is_err());
        assert!(parse_mount_parts("/host", "/guest", Some("direct:writeback")).is_err());
        assert!(parse_mount_parts("/host", "/guest", Some("cache=bogus")).is_err());
        assert!(parse_mount_parts("/host", "/guest", Some("ro:")).is_err());
    }

    #[test]
    fn share_spec_parses_canonical_path_and_enforces_unique_tags() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let canonical_ws = std::fs::canonicalize(&ws).unwrap();

        let s_default = parse_share_spec(&format!("db:{}", ws.display())).unwrap();
        assert_eq!(s_default.tag, "db");
        assert_eq!(s_default.host_path, canonical_ws.to_string_lossy());
        assert!(s_default.read_only);
        assert_eq!(s_default.cache_mode, vm::VirtioFsCacheMode::Direct);

        let s_wb = parse_share_spec(&format!("ws:{}:rw:writeback", ws.display())).unwrap();
        assert_eq!(s_wb.tag, "ws");
        assert!(!s_wb.read_only);
        assert_eq!(s_wb.cache_mode, vm::VirtioFsCacheMode::Writeback);

        // Duplicate share tags rejected
        let dup = vec![s_wb.clone(), s_wb.clone()];
        assert!(validate_shares(&dup, true, true).is_err());
        assert!(validate_shares(&[s_default, s_wb], true, true).is_ok());
    }

    #[test]
    fn mount_rejects_bad_mode() {
        assert!(parse_mount_parts("/some/host", "/workspace", Some("xx")).is_err());
    }

    #[test]
    fn mount_rejects_relative_guest() {
        assert!(parse_mount_parts("/some/host", "relative/path", None).is_err());
    }

    #[test]
    fn rw_mount_rejected_without_flag() {
        let cwd = std::env::current_dir().unwrap();
        let mounts = vec![MountConfig {
            host_path: cwd.to_string_lossy().to_string(),
            guest_path: "/workspace".to_string(),
            read_only: false,
            cache_mode: None,
        }];
        let err = validate_mounts_with_cwd(&mounts, false, &cwd).unwrap_err();
        assert!(err.to_string().contains("--allow-host-writes"));
    }

    #[test]
    fn rw_mount_accepted_with_flag() {
        let cwd = std::env::current_dir().unwrap();
        let mounts = vec![MountConfig {
            host_path: cwd.to_string_lossy().to_string(),
            guest_path: "/workspace".to_string(),
            read_only: false,
            cache_mode: None,
        }];
        assert!(validate_mounts_with_cwd(&mounts, true, &cwd).is_ok());
    }

    #[test]
    fn ro_mount_accepted_without_flag() {
        let cwd = std::env::current_dir().unwrap();
        let mounts = vec![MountConfig {
            host_path: cwd.to_string_lossy().to_string(),
            guest_path: "/workspace".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        assert!(validate_mounts_with_cwd(&mounts, false, &cwd).is_ok());
    }

    #[test]
    fn mount_outside_cwd_rejected() {
        let cwd = std::path::Path::new("/Users/testuser/project");
        let mounts = vec![MountConfig {
            host_path: "/tmp".to_string(),
            guest_path: "/workspace".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        let err = validate_mounts_with_cwd(&mounts, false, cwd).unwrap_err();
        assert!(err
            .to_string()
            .contains("outside the current working directory"));
    }

    #[test]
    fn root_host_path_rejected() {
        let cwd = std::path::Path::new("/Users/testuser/project");
        let mounts = vec![MountConfig {
            host_path: "/".to_string(),
            guest_path: "/workspace".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        let err = validate_mounts_with_cwd(&mounts, false, cwd).unwrap_err();
        assert!(err.to_string().contains("mounting '/'"));
    }

    #[test]
    fn empty_mounts_passes() {
        let cwd = std::env::current_dir().unwrap();
        assert!(validate_mounts_with_cwd(&[], false, &cwd).is_ok());
    }

    #[test]
    fn cwd_root_rejected() {
        let mounts = vec![MountConfig {
            host_path: "/usr".to_string(),
            guest_path: "/workspace".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        let err = validate_mounts_with_cwd(&mounts, false, std::path::Path::new("/")).unwrap_err();
        assert!(err.to_string().contains("current working directory is '/'"));
    }

    #[test]
    fn zt_enables_proxy_without_allow_net() {
        use clap::Parser;
        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--zt",
            "--zt-service",
            "api.myorg.zt:443=127.0.0.1:19000",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let cfg = Config::default();
        let (proxy, zt_plan) = build_network_plan(&vm, &cfg, false).unwrap();
        let proxy = proxy.expect("--zt must attach proxy even without --allow-net");
        assert!(proxy.zero_trust.enabled);
        let zt_plan = zt_plan.expect("zt_plan should be populated");
        assert_eq!(zt_plan.services.len(), 1);
        assert_eq!(zt_plan.services[0].domain, "api.myorg.zt");
        assert_eq!(zt_plan.services[0].port, 443);
    }

    #[test]
    fn no_net_and_no_zt_keeps_networking_disabled() {
        use clap::Parser;
        let parsed = crate::cli::Cli::try_parse_from(["hanzo-vm", "run", "true"]).unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let cfg = Config::default();
        let (proxy, zt_plan) = build_network_plan(&vm, &cfg, false).unwrap();
        assert!(proxy.is_none());
        assert!(zt_plan.is_none());
    }

    #[test]
    fn parse_disk_spec_handles_modes_and_rejects_bad_input() {
        let d1 = parse_disk_spec("/var/lib/hanzo/data.raw").unwrap();
        assert_eq!(d1.path, "/var/lib/hanzo/data.raw");
        assert!(!d1.read_only);
        assert_eq!(d1.cache_mode, DiskCacheMode::Auto);
        assert!(d1.discard);

        let d2 = parse_disk_spec("/var/lib/hanzo/data.raw:ro").unwrap();
        assert_eq!(d2.path, "/var/lib/hanzo/data.raw");
        assert!(d2.read_only);
        assert_eq!(d2.cache_mode, DiskCacheMode::Auto);
        assert!(d2.discard);

        let d3 = parse_disk_spec("/dev/nvme0n1p3:rw").unwrap();
        assert_eq!(d3.path, "/dev/nvme0n1p3");
        assert!(!d3.read_only);
        assert_eq!(d3.cache_mode, DiskCacheMode::Auto);
        assert!(d3.discard);

        let d4 = parse_disk_spec("/var/lib/hanzo/sql.raw:rw:direct:discard").unwrap();
        assert_eq!(d4.path, "/var/lib/hanzo/sql.raw");
        assert!(!d4.read_only);
        assert_eq!(d4.cache_mode, DiskCacheMode::Direct);
        assert!(d4.discard);

        let d5 = parse_disk_spec("/var/lib/hanzo/cache.raw:rw,cached,nodiscard").unwrap();
        assert_eq!(d5.path, "/var/lib/hanzo/cache.raw");
        assert!(!d5.read_only);
        assert_eq!(d5.cache_mode, DiskCacheMode::Cached);
        assert!(!d5.discard);

        // Parent directory containing colons is preserved
        let d6 = parse_disk_spec("/mnt/disk:0/datastore.raw:rw:direct").unwrap();
        assert_eq!(d6.path, "/mnt/disk:0/datastore.raw");
        assert!(!d6.read_only);
        assert_eq!(d6.cache_mode, DiskCacheMode::Direct);

        assert!(parse_disk_spec(":ro").is_err());
        assert!(parse_disk_spec("/var/lib/hanzo/data.raw:bogus").is_err());
        assert!(parse_disk_spec("/var/lib/hanzo/data.raw:ro:rw").is_err());
        assert!(parse_disk_spec("/var/lib/hanzo/data.raw:direct:cached").is_err());
        assert!(parse_disk_spec("/var/lib/hanzo/data.raw:discard:nodiscard").is_err());
    }

    #[test]
    fn parse_tap_spec_validates_iface_and_mac() {
        let t1 = parse_tap_spec("tap-k3s0").unwrap();
        assert_eq!(t1.iface, "tap-k3s0");
        assert_eq!(t1.mac, None);

        let t2 = parse_tap_spec("tap-k3s0:02:aa:bb:cc:dd:ee").unwrap();
        assert_eq!(t2.iface, "tap-k3s0");
        assert_eq!(t2.mac, Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]));

        assert!(parse_tap_spec("").is_err());
        assert!(parse_tap_spec("this-iface-name-is-way-too-long").is_err());
        assert!(parse_tap_spec("tap0:01:00:00:00:00:01").is_err()); // multicast
        assert!(parse_tap_spec("tap0:00:00:00:00:00:00").is_err()); // all-zero
        assert!(parse_tap_spec("tap0:02:aa:bb").is_err()); // too short
    }

    #[test]
    fn allow_absolute_mounts_permits_host_paths_but_still_enforces_root_and_rw_guards() {
        let mounts = vec![MountConfig {
            host_path: "/var/lib/hanzo/tls".to_string(),
            guest_path: "/etc/hanzo/tls".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        let cwd = std::path::Path::new("/srv/app");
        assert!(validate_mounts_policy(&mounts, false, false, cwd).is_err());
        assert!(validate_mounts_policy(&mounts, false, true, cwd).is_ok());
        assert!(validate_mounts_policy(&mounts, false, true, std::path::Path::new("/")).is_ok());

        // Still refuses mounting host root '/'
        let root_mount = vec![MountConfig {
            host_path: "/".to_string(),
            guest_path: "/host".to_string(),
            read_only: true,
            cache_mode: None,
        }];
        assert!(validate_mounts_policy(&root_mount, false, true, cwd).is_err());

        // Still requires --allow-host-writes for :rw mounts
        let rw_mount = vec![MountConfig {
            host_path: "/var/lib/hanzo/data".to_string(),
            guest_path: "/var/lib/data".to_string(),
            read_only: false,
            cache_mode: None,
        }];
        assert!(validate_mounts_policy(&rw_mount, false, true, cwd).is_err());
        assert!(validate_mounts_policy(&rw_mount, true, true, cwd).is_ok());
    }

    #[test]
    fn no_copy_rootfs_uses_golden_image_directly_and_rejects_persist() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("Image");
        let root = dir.path().join("golden.ext4");
        let extra = dir.path().join("data.raw");
        std::fs::write(&kernel, "synthetic kernel").unwrap();
        std::fs::write(&root, vec![0u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(&extra, vec![0u8; 1024 * 1024]).unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();

        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--no-copy-rootfs",
            "--disk",
            &format!("{}:rw", extra.display()),
            "--net-tap",
            "tap-k3s0:02:11:22:33:44:55",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let p = plan(&vm, &Config::default(), None).unwrap();
        assert!(p.no_copy_rootfs);
        assert!(!p.nested_virt);
        assert_eq!(p.extra_disks.len(), 1);
        assert!(!p.extra_disks[0].read_only);
        assert_eq!(p.net_tap.as_ref().unwrap().iface, "tap-k3s0");

        let parsed_nested = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--nested-virt",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm: vm_nested, .. } = parsed_nested.command else {
            panic!("expected Run");
        };
        assert!(plan(&vm_nested, &Config::default(), None).unwrap().nested_virt);
        assert!(!p.pin_cpus);
        assert!(!p.lock_memory);

        let parsed_pin = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--pin-cpus",
            "--lock-memory",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm: vm_pin, .. } = parsed_pin.command else {
            panic!("expected Run");
        };
        let pinned = plan(&vm_pin, &Config::default(), None).unwrap();
        assert!(pinned.pin_cpus);
        assert!(pinned.lock_memory);

        let prepared = prepare_vm_with_persist(p, true, None).unwrap();
        assert_eq!(prepared.work_rootfs, root.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&prepared.instance_dir);

        // --no-copy-rootfs + --persist is rejected
        let p2 = plan(&vm, &Config::default(), None).unwrap();
        let err = prepare_vm_with_persist(p2, false, Some("node1"))
            .err()
            .unwrap();
        assert!(err.to_string().contains("--no-copy-rootfs"));
    }

    #[test]
    fn immutable_rootfs_auto_detects_squashfs_and_erofs_without_copy_or_resize() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("Image");
        std::fs::write(&kernel, "synthetic kernel").unwrap();

        let sqsh = dir.path().join("golden.sqsh");
        let mut sqsh_bytes = vec![0u8; 4096];
        sqsh_bytes[..4].copy_from_slice(b"hsqs");
        std::fs::write(&sqsh, &sqsh_bytes).unwrap();
        stamp::grant(sqsh.to_str().unwrap()).unwrap();

        let erofs = dir.path().join("golden.erofs");
        let mut erofs_bytes = vec![0u8; 4096];
        erofs_bytes[1024..1028].copy_from_slice(&[0xe2, 0xe1, 0xf5, 0xe0]);
        std::fs::write(&erofs, &erofs_bytes).unwrap();
        stamp::grant(erofs.to_str().unwrap()).unwrap();

        for img in [&sqsh, &erofs] {
            let parsed = crate::cli::Cli::try_parse_from([
                "hanzo-vm",
                "run",
                "--kernel",
                kernel.to_str().unwrap(),
                "--rootfs",
                img.to_str().unwrap(),
                "true",
            ])
            .unwrap();
            let crate::cli::Commands::Run { vm, .. } = parsed.command else {
                panic!("expected Run");
            };
            let p = plan(&vm, &Config::default(), None).unwrap();
            assert!(p.immutable_rootfs, "{}", img.display());
            assert!(p.no_copy_rootfs, "{}", img.display());
            assert_eq!(p.disk_size, 1);

            let prepared = prepare_vm_with_persist(p, true, None).unwrap();
            assert_eq!(prepared.work_rootfs, img.to_str().unwrap());
            assert_eq!(std::fs::metadata(img).unwrap().len(), 4096);
            let _ = std::fs::remove_dir_all(&prepared.instance_dir);
        }

        // Explicit --immutable-rootfs on ext4 also avoids copy/resize.
        let ext4 = dir.path().join("golden.ext4");
        std::fs::write(&ext4, vec![0u8; 2 * 1024 * 1024]).unwrap();
        stamp::grant(ext4.to_str().unwrap()).unwrap();
        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            ext4.to_str().unwrap(),
            "--immutable-rootfs",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let p = plan(&vm, &Config::default(), None).unwrap();
        assert!(p.immutable_rootfs);
        assert!(p.no_copy_rootfs);
        let prepared = prepare_vm_with_persist(p, true, None).unwrap();
        assert_eq!(prepared.work_rootfs, ext4.to_str().unwrap());
        assert_eq!(std::fs::metadata(&ext4).unwrap().len(), 2 * 1024 * 1024);
        let _ = std::fs::remove_dir_all(&prepared.instance_dir);
    }

    #[test]
    fn custom_guest_cidr_propagates_to_proxy_plan() {
        use clap::Parser;
        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--allow-net",
            "--guest-cidr",
            "172.28.40.0/24",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let (proxy, _) = build_network_plan(&vm, &Config::default(), true).unwrap();
        let proxy = proxy.expect("proxy config present");
        assert_eq!(proxy.guest_cidr.to_string(), "172.28.40.0/24");
        assert_eq!(
            proxy.guest_cidr.gateway_ip(),
            std::net::Ipv4Addr::new(172, 28, 40, 1)
        );
    }

    #[test]
    fn plan_enables_balloon_by_default_and_honors_opt_out_and_size() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("Image");
        let root = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, "k").unwrap();
        std::fs::write(&root, vec![0u8; 2 * 1024 * 1024]).unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();

        let parse_vm = |extra: &[&str]| {
            let mut argv = vec![
                "hanzo-vm",
                "run",
                "--kernel",
                kernel.to_str().unwrap(),
                "--rootfs",
                root.to_str().unwrap(),
                "--memory",
                "2048",
            ];
            argv.extend_from_slice(extra);
            argv.push("true");
            let parsed = crate::cli::Cli::try_parse_from(argv).unwrap();
            let crate::cli::Commands::Run { vm, .. } = parsed.command else {
                panic!("expected Run");
            };
            vm
        };

        // Always enabled unconditionally: size=0, deflate_on_oom=true, free_page_reporting=true
        let p_default = plan(&parse_vm(&[]), &Config::default(), None).unwrap();
        assert_eq!(
            p_default.balloon,
            Some(BalloonConfig {
                size_bytes: 0,
                deflate_on_oom: true,
                free_page_reporting: true,
            })
        );
    }

    #[test]
    fn persistent_disk_lock_prevents_concurrent_writers_and_allows_distinct_names() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        let kernel = dir.path().join("Image");
        let root = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"synthetic kernel").unwrap();
        std::fs::write(&root, vec![0u8; 2 * 1024 * 1024]).unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();

        let make_plan = || {
            let parsed = crate::cli::Cli::try_parse_from([
                "hanzo-vm",
                "run",
                "--kernel",
                kernel.to_str().unwrap(),
                "--rootfs",
                root.to_str().unwrap(),
                "--disk-size",
                "4",
                "true",
            ])
            .unwrap();
            let crate::cli::Commands::Run { vm, .. } = parsed.command else {
                panic!("expected Run");
            };
            plan(&vm, &Config::default(), None).unwrap()
        };

        // First VM claims and atomically creates `k3s-node.ext4`.
        let k3s = prepare_vm_in_dir(make_plan(), true, Some("k3s-node"), data_dir).unwrap();
        assert!(k3s.persist);
        assert!(stamp::granted(&k3s.work_rootfs));
        assert_eq!(std::fs::metadata(&k3s.work_rootfs).unwrap().len(), 4 * MIB);

        // A second concurrent VM with a DISTINCT persistent name (`builder`) succeeds!
        let builder = prepare_vm_in_dir(make_plan(), true, Some("builder"), data_dir).unwrap();
        assert!(builder.persist);
        assert_ne!(k3s.work_rootfs, builder.work_rootfs);
        assert!(stamp::granted(&builder.work_rootfs));

        // A second concurrent VM targeting the SAME persistent disk (`builder`) is rejected!
        let err = prepare_vm_in_dir(make_plan(), true, Some("builder"), data_dir)
            .err()
            .expect("concurrent writer to same persistent disk must fail")
            .to_string();
        assert!(err.contains("already in use"), "{err}");
        assert!(err.contains("builder"), "{err}");

        // Once the first `builder` VM stops and drops its PreparedVm, reuse succeeds.
        drop(builder);
        let builder_reused =
            prepare_vm_in_dir(make_plan(), true, Some("builder"), data_dir).unwrap();
        assert!(stamp::granted(&builder_reused.work_rootfs));

        drop(builder_reused);
        drop(k3s);
    }

    #[test]
    fn persistent_disk_rejects_stale_pre_zap1_generation_before_boot() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        let kernel = dir.path().join("Image");
        let root = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"synthetic kernel").unwrap();
        std::fs::write(&root, vec![0u8; 2 * 1024 * 1024]).unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();

        // Pre-seed a stale persistent disk carrying pre-ZAP1 hanzo-vm-guest-auth/2.
        let disks_dir = dir.path().join("disks");
        std::fs::create_dir_all(&disks_dir).unwrap();
        let stale_disk = disks_dir.join("builder.ext4");
        std::fs::write(&stale_disk, vec![0u8; 2 * 1024 * 1024]).unwrap();
        std::fs::write(
            format!("{}.guest-auth", stale_disk.display()),
            "hanzo-vm-guest-auth/2\n",
        )
        .unwrap();

        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--disk-size",
            "4",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        let p = plan(&vm, &Config::default(), None).unwrap();
        let err = prepare_vm_in_dir(p, true, Some("builder"), data_dir)
            .err()
            .expect("stale pre-ZAP1 persistent disk must be refused")
            .to_string();
        assert!(err.contains("hanzo-vm-guest-auth/2"), "{err}");
        assert!(err.contains(vm_proto::auth::GUEST_AUTH), "{err}");
        assert!(err.contains("ZAP1"), "{err}");
    }

    #[test]
    fn warm_data_extents_skips_sparse_holes_and_extended_tail() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("sparse.ext4");
        let mut f = std::fs::File::create(&img).unwrap();
        f.write_all(&vec![0xAB; 4096]).unwrap();
        let pre_resize_len = 8 * 1024 * 1024;
        f.set_len(64 * 1024 * 1024).unwrap();
        drop(f);

        let warmed = warm_data_extents(img.to_str().unwrap(), pre_resize_len).unwrap();
        assert!(
            warmed >= 4096,
            "expected data extent to be warmed, got {warmed}"
        );
        assert!(
            warmed <= 1024 * 1024,
            "warm_data_extents read sparse holes or extended tail: {warmed} bytes"
        );
    }

    #[test]
    fn gpu_plan_wiring_exposes_loopback_bridge_and_fails_closed() {
        use clap::Parser;
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("Image");
        let root = dir.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"synthetic kernel").unwrap();
        std::fs::write(&root, vec![0u8; 2 * 1024 * 1024]).unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();

        // --gpu none disables GPU and leaves guest env empty
        let parsed_none = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--disk-size",
            "4",
            "--gpu",
            "none",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm: vm_none, .. } = parsed_none.command else {
            panic!("expected Run");
        };
        let p_none = plan(&vm_none, &Config::default(), None).unwrap();
        assert!(!p_none.gpu_plan.is_enabled());
        assert!(p_none.gpu_plan.guest_env(None).is_empty());

        // --gpu auto + --gpu-bridge-port + --allow-net wires host loopback expose_host when bridge active
        let parsed_auto = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--disk-size",
            "4",
            "--allow-net",
            "--gpu",
            "auto",
            "--gpu-bridge-port",
            "4690",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm: vm_auto, .. } = parsed_auto.command else {
            panic!("expected Run");
        };
        let p_auto = plan(&vm_auto, &Config::default(), None).unwrap();
        if p_auto.gpu_plan.uses_vsock_bridge() {
            assert_eq!(p_auto.gpu_plan.host_bridge_port(), Some(4690));
            let proxy = p_auto.proxy_config.as_ref().expect("proxy enabled");
            assert!(proxy
                .expose_host
                .iter()
                .any(|m| m.host_port == 4690 && m.guest_port == 4690));
            let env = p_auto
                .gpu_plan
                .guest_env(Some(proxy.guest_cidr.gateway_ip()));
            assert_eq!(
                env.get(vm::GUEST_ENV_GPU_BRIDGE).map(String::as_str),
                Some("vsock://2:3691")
            );
            assert_eq!(
                env.get(vm::GUEST_ENV_GPU_BRIDGE_HTTP).map(String::as_str),
                Some("http://100.64.250.1:4690")
            );
        }

        // Port 0 is rejected fail-closed
        let parsed_zero = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--disk-size",
            "4",
            "--gpu",
            "auto",
            "--gpu-bridge-port",
            "0",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm: vm_zero, .. } = parsed_zero.command else {
            panic!("expected Run");
        };
        assert!(plan(&vm_zero, &Config::default(), None).is_err());

        // On macOS, --gpu vfio MUST fail closed
        #[cfg(target_os = "macos")]
        {
            let parsed_vfio = crate::cli::Cli::try_parse_from([
                "hanzo-vm",
                "run",
                "--kernel",
                kernel.to_str().unwrap(),
                "--rootfs",
                root.to_str().unwrap(),
                "--disk-size",
                "4",
                "--gpu",
                "vfio",
                "true",
            ])
            .unwrap();
            let crate::cli::Commands::Run { vm: vm_vfio, .. } = parsed_vfio.command else {
                panic!("expected Run");
            };
            let err = plan(&vm_vfio, &Config::default(), None)
                .err()
                .expect("vfio on macOS must fail closed")
                .to_string();
            assert!(err.contains("vfio"), "{err}");
        }
    }

    #[test]
    fn parse_and_validate_vfs_unix_mounts() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("vol.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let canon = std::fs::canonicalize(&sock).unwrap();

        // Default is rw; explicit :ro and :rw both parse.
        let rw = parse_mount_spec(&format!("vfs+unix:{}:/mnt/v", sock.display())).unwrap();
        assert_eq!(rw.host_path, format!("vfs+unix:{}", canon.display()));
        assert_eq!(rw.guest_path, "/mnt/v");
        assert!(!rw.read_only);

        let ro = parse_mount_spec(&format!("vfs+unix:{}:/mnt/v:ro", sock.display())).unwrap();
        assert!(ro.read_only);

        let exp_rw = parse_mount_spec(&format!("vfs+unix:{}:/mnt/v:rw", sock.display())).unwrap();
        assert!(!exp_rw.read_only);

        // Missing or malformed socket rejected.
        assert!(parse_mount_spec("vfs+unix::/mnt/v").is_err());
        assert!(parse_mount_spec("vfs+unix:/nonexistent/vol.sock:/mnt/v").is_err());
        assert!(parse_mount_spec(&format!("vfs+unix:{}:relative", sock.display())).is_err());

        // Allowed outside CWD, from CWD '/', and without --allow-host-writes.
        assert!(validate_mounts_policy(std::slice::from_ref(&rw), false, false, std::path::Path::new("/")).is_ok());
        assert!(validate_mounts_policy(std::slice::from_ref(&rw), false, false, std::path::Path::new("/srv/app")).is_ok());

        // Host directory guards still apply when paired with a vfs+unix mount.
        let host_rw = MountConfig {
            host_path: "/srv/app/data".to_string(),
            guest_path: "/data".to_string(),
            read_only: false,
            cache_mode: None,
        };
        assert!(validate_mounts_policy(
            &[rw, host_rw],
            false,
            false,
            std::path::Path::new("/srv/app"),
        )
        .is_err());
    }
}
