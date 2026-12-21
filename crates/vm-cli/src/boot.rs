use std::collections::HashMap;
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

use vm::{MountConfig, PortMapping, Sandbox};

use crate::assets;
use crate::attach;
use crate::cli::VmArgs;
use crate::config::Config;
use crate::net;
use crate::stamp;
use crate::stop;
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
    pub cpus: usize,
    pub memory: u64,
    pub disk_size: u64,
    pub proxy_config: Option<vm_proxy::config::ProxyConfig>,
    pub zt_plan: Option<ZtPlan>,
    pub verbose: bool,
    pub forwards: Vec<PortMapping>,
    pub mounts: Vec<MountConfig>,
    /// The guest's only NIC, when it is a TAP instead of the proxy.
    pub net: Option<vm::Tap>,
    /// Extra disks, in the order the guest sees them after the root disk.
    pub attach: Vec<vm::Disk>,
}

/// A plan plus the working copy it will write to.
pub(crate) struct PreparedVm {
    pub plan: Plan,
    pub instance_dir: String,
    pub work_rootfs: String,
    /// Flush guest page cache to disk before stopping. Set for checkpoint
    /// creation, where the disk is cloned after the hard stop and unsynced
    /// writes would silently vanish from the saved image, and for every run
    /// whose disks outlive it: a persistent disk, a writable attached one.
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
    /// The holds on every disk that outlives the run: kept open so that no
    /// other VM takes them, released when the process ends.
    #[allow(dead_code)]
    pub locks: Vec<std::fs::File>,
}

impl PreparedVm {
    /// The working copy a run throws away. A persistent disk and the shared
    /// source image are never it.
    pub(crate) fn scratch(&self) -> Option<String> {
        (!self.persist && self.work_rootfs != self.plan.source_rootfs)
            .then(|| self.work_rootfs.clone())
    }
}

/// Remove what a run leaves behind: its throwaway disk and instance directory.
pub(crate) fn clean(scratch: Option<&str>, instance_dir: &str) {
    if let Some(path) = scratch {
        let _ = std::fs::remove_file(path);
    }
    let _ = std::fs::remove_dir_all(instance_dir);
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

/// Resolve a launch: flags over config over defaults, assets downloaded if
/// missing, the root image chosen. Touches no instance state.
pub(crate) fn plan(vm: &VmArgs, cfg: &Config, from: Option<&str>) -> Result<Plan> {
    trace_boot("plan start");
    let cpus = vm.cpus.or(cfg.cpus).unwrap_or(2);
    let memory = vm.memory.or(cfg.memory).unwrap_or(2048);
    let disk_size = vm.disk_size.or(cfg.disk_size).unwrap_or(4096);
    let allow_net = vm.allow_net || cfg.allow_net.unwrap_or(false);
    let allow_host_writes = vm.allow_host_writes || cfg.allow_host_writes.unwrap_or(false);
    let verbose = vm.verbose;

    // What cannot be combined is refused before anything is read or fetched.
    refuse_config_beside_root(vm, cfg)?;
    let net = net::resolve(vm, cfg)?;
    let attach = attach::resolve(vm, cfg)?;
    let (proxy_config, zt_plan) = build_network_plan(vm, cfg, allow_net)?;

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

    if !mounts.is_empty() || vm.mount_root.is_some() {
        validate_mounts(&mounts, allow_host_writes, vm.mount_root.as_deref())?;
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
            stamp::require(
                &rootfs_path,
                &format!("the root filesystem {}", rootfs_path),
            )?;
            rootfs_path
        }
    };

    attach::refuse_root(&attach, &source, "root image")?;
    validate_source_size(&source, cas_index.is_some(), disk_size)?;
    trace_boot("plan done (config + assets checked)");
    Ok(Plan {
        source_rootfs: source,
        cas_index,
        kernel_path,
        initrd_path,
        cpus,
        memory,
        disk_size,
        proxy_config,
        zt_plan,
        verbose,
        forwards,
        mounts,
        net,
        attach,
    })
}

/// Prepare a VM instance from a plan. `discard` marks a throwaway disk (plain
/// `run`): it is unlinked while the VM holds it open, never read back, and on
/// Linux may live on tmpfs when the data dir cannot reflink.
pub(crate) fn prepare_vm(plan: Plan, discard: bool) -> Result<PreparedVm> {
    prepare_vm_with_persist(plan, discard, None)
}

pub(crate) fn prepare_vm_with_persist(
    plan: Plan,
    discard: bool,
    persist_name: Option<&str>,
) -> Result<PreparedVm> {
    let data_dir = vm::default_data_dir();
    if let Some(name) = persist_name {
        vm::validate_checkpoint_name(name).map_err(|e| anyhow::anyhow!(e))?;
        attach::refuse_root(
            &plan.attach,
            &format!("{}/disks/{}.ext4", data_dir, name),
            "persistent disk",
        )?;
    }
    // Each attached disk is held before anything is created: a disk another
    // VM has is refused here, with nothing left behind.
    let mut locks = Vec::new();
    for disk in &plan.attach {
        locks.push(attach::lock(&disk.path, disk.read_only)?);
    }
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

    let (mut work_rootfs, persist) = if let Some(name) = persist_name {
        let disks_dir = format!("{}/disks", data_dir);
        std::fs::create_dir_all(&disks_dir)?;
        (format!("{}/{}.ext4", disks_dir, name), true)
    } else {
        (format!("{}/rootfs.ext4", instance_dir), false)
    };
    trace_boot("prepare: instance dir ready");

    let target = disk_bytes(disk_size)?;
    let mut skip_resize = false;

    // CAS checkpoints don't need a file copy — the NBD server reads from the chunk store.
    // Persistent disks clone once on first creation and boot in-place on subsequent starts.
    // Ephemeral Linux runs avoid copying the entire rootfs into /dev/shm:
    //   - aarch64 (vm-linux): mounts source_rootfs directly with in-memory 4 KiB CoW overlay
    //   - x86_64 (vm-ch): creates a 256 KiB qcow2 v3 thin overlay backed by source_rootfs
    if plan.cas_index.is_none() {
        if persist && std::path::Path::new(&work_rootfs).exists() {
            locks.push(attach::lock(&work_rootfs, false)?);
            stamp::require(&work_rootfs, &format!("persistent disk {}", work_rootfs))?;
            if verbose {
                eprintln!("hanzo-vm: reusing persistent disk {}", work_rootfs);
            }
        } else if discard
            && !persist
            && try_ephemeral_cow(&plan.source_rootfs, &instance_dir, &mut work_rootfs, target)?
        {
            skip_resize = true;
        } else {
            if verbose {
                eprintln!("hanzo-vm: creating working copy...");
            }
            clone_rootfs(&plan.source_rootfs, &mut work_rootfs, !persist, target)?;
            if persist {
                stamp::grant(&work_rootfs)?;
                locks.push(attach::lock(&work_rootfs, false)?);
            }
            // The clone is a fresh vnode: its pages are cold even when the source
            // is cached, and the guest's root mount pays for that in disk reads.
            // Warm it sequentially while the VM is being configured and started.
            let warm_path = work_rootfs.clone();
            std::thread::spawn(move || {
                if let Ok(f) = std::fs::File::open(&warm_path) {
                    let mut reader = std::io::BufReader::with_capacity(1 << 20, f);
                    let mut sink = std::io::sink();
                    let _ = std::io::copy(&mut reader, &mut sink);
                }
            });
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
    // A disk the guest writes and the host keeps outlives the VM: what the
    // guest has cached must be on it before the VM goes away.
    let sync_before_stop = leaves_disks(persist, &plan.attach);
    Ok(PreparedVm {
        plan,
        instance_dir,
        work_rootfs,
        sync_before_stop,
        discard_disk: discard && !persist,
        persist,
        use_cas,
        locks,
    })
}

/// Zero-copy ephemeral disk setup on Linux.
/// Returns `Ok(true)` when `work_rootfs` is ready without cloning `source`.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn try_ephemeral_cow(
    source: &str,
    _instance_dir: &str,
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

/// Write a minimal valid 256 KiB qcow2 v3 thin overlay pointing at `source` so
/// Cloud Hypervisor boots directly from the shared backing image page cache in
/// ~0.2 ms without copying 150+ MiB into `/dev/shm`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn try_ephemeral_cow(
    source: &str,
    instance_dir: &str,
    work_rootfs: &mut String,
    target_bytes: u64,
) -> Result<bool> {
    let current = std::fs::metadata(source)?.len();
    require_capacity(target_bytes, current)?;
    let backing =
        std::fs::canonicalize(source).unwrap_or_else(|_| std::path::PathBuf::from(source));
    let backing_bytes = backing.to_string_lossy().into_owned().into_bytes();
    const CLUSTER_BITS: u32 = 16;
    const CLUSTER_SIZE: usize = 1 << CLUSTER_BITS; // 64 KiB
    const HEADER_LEN: u32 = 104;
    if HEADER_LEN as usize + backing_bytes.len() > CLUSTER_SIZE {
        return Ok(false);
    }
    let l2_entries = (CLUSTER_SIZE / 8) as u64;
    let l1_size = target_bytes.div_ceil(l2_entries * CLUSTER_SIZE as u64) as u32;
    let refcount_table_off = CLUSTER_SIZE as u64;
    let refcount_block_off = (CLUSTER_SIZE * 2) as u64;
    let l1_table_off = (CLUSTER_SIZE * 3) as u64;
    let mut buf = vec![0u8; CLUSTER_SIZE * 4];

    buf[0..4].copy_from_slice(b"QFI\xfb");
    buf[4..8].copy_from_slice(&3u32.to_be_bytes());
    buf[8..16].copy_from_slice(&(HEADER_LEN as u64).to_be_bytes());
    buf[16..20].copy_from_slice(&(backing_bytes.len() as u32).to_be_bytes());
    buf[20..24].copy_from_slice(&CLUSTER_BITS.to_be_bytes());
    buf[24..32].copy_from_slice(&target_bytes.to_be_bytes());
    buf[32..36].copy_from_slice(&0u32.to_be_bytes()); // crypt_method = none
    buf[36..40].copy_from_slice(&l1_size.to_be_bytes());
    buf[40..48].copy_from_slice(&l1_table_off.to_be_bytes());
    buf[48..56].copy_from_slice(&refcount_table_off.to_be_bytes());
    buf[56..60].copy_from_slice(&1u32.to_be_bytes()); // refcount_table_clusters
    buf[96..100].copy_from_slice(&4u32.to_be_bytes()); // refcount_order (16-bit)
    buf[100..104].copy_from_slice(&HEADER_LEN.to_be_bytes());
    buf[HEADER_LEN as usize..HEADER_LEN as usize + backing_bytes.len()]
        .copy_from_slice(&backing_bytes);
    // refcount_table[0] -> refcount_block_off
    buf[CLUSTER_SIZE..CLUSTER_SIZE + 8].copy_from_slice(&refcount_block_off.to_be_bytes());
    // Mark clusters 0..4 (header, ref_table, ref_block, l1_table) allocated (refcount = 1).
    for i in 0..4usize {
        let off = CLUSTER_SIZE * 2 + i * 2;
        buf[off..off + 2].copy_from_slice(&1u16.to_be_bytes());
    }

    let overlay_path = format!("{}/overlay.qcow2", instance_dir);
    std::fs::write(&overlay_path, &buf)?;
    *work_rootfs = overlay_path;
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn try_ephemeral_cow(
    _source: &str,
    _instance_dir: &str,
    _work_rootfs: &mut String,
    _target_bytes: u64,
) -> Result<bool> {
    Ok(false)
}

/// Clone the base image to the working copy. macOS: APFS clonefile,
/// always free. (`&mut String` matches the Linux variant, which may point
/// the working copy at tmpfs.)
#[cfg(target_os = "macos")]
#[allow(clippy::ptr_arg)]
fn clone_rootfs(source: &str, work_rootfs: &mut String, _discard: bool, _bytes: u64) -> Result<()> {
    clone_file(source, work_rootfs)
}

/// Clone the base image to the working copy. Reflink when the filesystem
/// offers it (XFS/btrfs). Otherwise a throwaway disk goes to tmpfs when it
/// fits: the sparse copy runs at page-cache speed, nothing is ever written
/// back to storage, and teardown frees pages instead of evicting hundreds
/// of MB of freshly written ext4 extents — on ext4 data dirs this is the
/// difference between a steady 0.4 s boot and multi-second writeback
/// stalls. Disks that are read back after the VM stops (checkpoint
/// creation, stdio mode) stay in the instance dir.
#[cfg(target_os = "linux")]
fn clone_rootfs(source: &str, work_rootfs: &mut String, discard: bool, bytes: u64) -> Result<()> {
    if vm::reflink_file(source, work_rootfs).is_ok() {
        return Ok(());
    }
    if discard {
        if let Some(path) = tmpfs_work_path(bytes) {
            if clone_file(source, &path).is_ok() {
                *work_rootfs = path;
                return Ok(());
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    clone_file(source, work_rootfs)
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
        .cpus(prepared.cpus)
        .memory_mb(prepared.memory)
        .console(console)
        .verbose(prepared.verbose)
        .sync_disk(!prepared.discard_disk);

    if let Some(fd) = network_fd {
        builder = builder.network_fd(fd);
    }

    if let Some(tap) = &prepared.net {
        builder = builder.tap(tap.clone());
    }

    for disk in &prepared.attach {
        builder = builder.attach(disk.clone());
    }

    if let Some(uri) = nbd_uri {
        builder = builder.nbd_uri(uri);
    }

    if let Some(initrd) = &prepared.initrd_path {
        builder = builder.initrd(initrd);
    }

    for m in &prepared.mounts {
        builder = builder.mount(m.clone());
    }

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

/// Refuse a guest that did not take the network it was given: the VM is
/// stopped and its disks kept before the refusal is returned.
pub(crate) fn require_net(prepared: &PreparedVm, sandbox: &Sandbox) -> Result<()> {
    let Some(tap) = &prepared.net else {
        return Ok(());
    };
    if let Err(refusal) = net::verify(sandbox, tap) {
        let _ = sandbox.stop();
        let _ = keep_disks(prepared);
        return Err(refusal);
    }
    Ok(())
}

/// A stop request that arrives while the VM is booting, before the command is
/// being watched, stops the VM before the process ends.
pub(crate) fn stop_early(watch: Option<&stop::Watch>, sandbox: &Arc<Sandbox>) {
    if let Some(watch) = watch {
        let sandbox = sandbox.clone();
        watch.early(move || {
            let _ = sandbox.stop();
        });
    }
}

/// Boot the VM and run `command` in it. With a `watch`, SIGTERM and SIGINT end
/// the command gracefully (see [`stop`]); without one they act as they always
/// have.
pub(crate) fn run_command(
    prepared: &PreparedVm,
    command: &[String],
    watch: Option<&stop::Watch>,
) -> Result<RunResult> {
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
    stop_early(watch, &sandbox);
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
    require_net(prepared, &sandbox)?;

    let _fwd = if !prepared.forwards.is_empty() {
        Some(sandbox.start_port_forwarding(&prepared.forwards)?)
    } else {
        None
    };

    // Inject CA cert and secret placeholders when MITM is needed
    let mut env = HashMap::new();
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

    let ran = if std::io::stdin().is_terminal() {
        sandbox.shell(command, &env)
    } else if let Some(watch) = watch {
        supervise(&sandbox, command, &env, watch)
    } else {
        sandbox.exec_with_env(
            command,
            &env,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )
    };
    trace_boot("command done");

    // However the command ended, the disks that outlive the VM are flushed
    // and the VM is stopped before anything else is reported.
    if prepared.sync_before_stop {
        let sync = sync_guest(&sandbox);
        drop(proxy_handle);
        let finished = finish_checkpoint(sync, sandbox.stop());
        let kept = keep_disks(prepared);
        finished?;
        kept?;
    } else {
        drop(proxy_handle);
        let _ = sandbox.stop();
    }
    let exit_code = ran?;
    drop(_zt_guard);
    trace_boot("vm stopped");
    Ok(RunResult {
        exit_code,
        nbd_handle,
    })
}

/// Run `command` in the guest, relaying its output, until it exits. SIGTERM or
/// SIGINT asks it to finish (SIGTERM to its process group, the way a kill
/// request does) and gives it `watch.timeout()`; a command still running then,
/// or a second signal, ends the wait and leaves the command to the VM stop.
/// The status is the command's own unless it was asked to stop: see [`stop`].
fn supervise(
    sandbox: &Sandbox,
    command: &[String],
    env: &HashMap<String, String>,
    watch: &stop::Watch,
) -> Result<i32> {
    use std::sync::mpsc::{self, RecvTimeoutError};

    enum Note {
        Signal,
        Exited(Result<Option<i32>>),
    }
    impl From<stop::Signal> for Note {
        fn from(_: stop::Signal) -> Note {
            Note::Signal
        }
    }

    let exec = sandbox.start_exec(command, env)?;
    let terminator = exec.terminator()?;
    let (tx, rx) = mpsc::channel();
    watch.forward(tx.clone());
    std::thread::Builder::new()
        .name("hanzo-vm-command".into())
        .spawn(move || {
            let done = exec.wait(&mut std::io::stdout(), &mut std::io::stderr());
            let _ = tx.send(Note::Exited(done));
        })
        .context("start the command reader")?;

    let timeout = watch.timeout();
    let mut ended = None;
    let phase = stop::drive(
        stop::Phase::Live,
        timeout,
        |wait| {
            let note = match wait {
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(wait) => rx.recv_timeout(wait),
            };
            match note {
                Ok(Note::Signal) => stop::Event::Signal,
                Ok(Note::Exited(done)) => {
                    ended = Some(done);
                    stop::Event::Exited
                }
                Err(RecvTimeoutError::Timeout) => stop::Event::Tick,
                Err(RecvTimeoutError::Disconnected) => {
                    ended = Some(Err(anyhow::anyhow!(
                        "the command reader ended unexpectedly"
                    )));
                    stop::Event::Exited
                }
            }
        },
        |action| match action {
            stop::Action::Nothing => {}
            stop::Action::Terminate => {
                eprintln!(
                    "hanzo-vm: stop requested; giving the command {}s to finish",
                    timeout.as_secs()
                );
                if let Err(e) = terminator.terminate() {
                    eprintln!("hanzo-vm: could not ask the command to finish: {e}");
                }
            }
            stop::Action::Abandon => {
                eprintln!("hanzo-vm: command still running; stopping the VM under it");
                terminator.abandon();
            }
        },
    );
    // `ended` is empty only when the command was left behind.
    let code = match ended {
        Some(done) => done?.unwrap_or(vm_proto::frame::LOST),
        None => vm_proto::frame::LOST,
    };
    if phase == (stop::Phase::Exited { signalled: true }) {
        eprintln!("hanzo-vm: command exited with {code} after the stop request");
    }
    Ok(phase.status(code))
}

/// How long the guest's `sync` before the VM stops is waited for. A stop
/// request has its own, shorter bound: see [`stop::GRACE`].
const SYNC: std::time::Duration = std::time::Duration::from_secs(300);

/// Ask the guest to write what it holds to its disks, and wait for the answer,
/// but not forever: a guest that cannot finish is reported, and the VM is
/// stopped all the same. The result is the status of `sync`.
pub(crate) fn sync_guest(sandbox: &Sandbox) -> Result<i32> {
    sandbox
        .exec_within(&["sync"], SYNC, &mut std::io::sink(), &mut std::io::sink())?
        .with_context(|| format!("the guest's sync did not finish within {}s", SYNC.as_secs()))
}

/// Whether the run leaves a disk behind that the guest wrote: a persistent
/// root or a writable attached disk.
fn leaves_disks(persist: bool, attach: &[vm::Disk]) -> bool {
    persist || attach.iter().any(|disk| !disk.read_only)
}

/// Make the disks that outlive the VM durable on the host: the persistent root
/// and every writable attached disk, after the VM that wrote them is gone.
/// The VMM's own flushes cover what the guest asked for; this is the host's
/// word that nothing is left in its cache either.
pub(crate) fn keep_disks(prepared: &PreparedVm) -> Result<()> {
    let writable = prepared.attach.iter().filter(|disk| !disk.read_only);
    let root = prepared.persist.then_some(prepared.work_rootfs.as_str());
    for path in root
        .into_iter()
        .chain(writable.map(|disk| disk.path.as_str()))
    {
        std::fs::File::open(path)
            .and_then(|file| file.sync_all())
            .with_context(|| format!("flush {path} to the host's storage"))?;
    }
    Ok(())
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
/// so unit tests can exercise mode/path logic without touching the filesystem.
fn parse_mount_parts(host: &str, guest: &str, mode: Option<&str>) -> Result<MountConfig> {
    if !guest.starts_with('/') {
        bail!("guest path must be absolute (start with /): '{}'", guest);
    }
    let read_only = match mode {
        None | Some("ro") => true,
        Some("rw") => false,
        Some(other) => bail!("invalid mount mode '{}': expected 'ro' or 'rw'", other),
    };
    Ok(MountConfig {
        host_path: host.to_string(),
        guest_path: guest.to_string(),
        read_only,
    })
}

fn parse_mount_spec(s: &str) -> Result<MountConfig> {
    let parts: Vec<&str> = s.splitn(3, ':').collect();
    if parts.len() < 2 {
        bail!("expected HOST:GUEST[:ro|rw] format (e.g. ./src:/workspace:rw)");
    }

    let host_path = std::fs::canonicalize(parts[0])
        .with_context(|| format!("host path does not exist: '{}'", parts[0]))?
        .to_string_lossy()
        .to_string();

    let guest = parts[1];
    let mode = parts.get(2).copied();

    parse_mount_parts(&host_path, guest, mode)
}

/// A root named on the command line is not widened by a file in the project
/// directory: beside `--mount-root`, the mounts, the permission to write them
/// and the disks come from the command line too, and `vm.json` naming any of
/// them is refused.
fn refuse_config_beside_root(vm: &VmArgs, cfg: &Config) -> Result<()> {
    if vm.mount_root.is_none() {
        return Ok(());
    }
    let named: Vec<&str> = [
        ("mounts", cfg.mounts.is_some()),
        ("allow_host_writes", cfg.allow_host_writes.is_some()),
        ("attach", cfg.attach.is_some()),
    ]
    .into_iter()
    .filter_map(|(key, present)| present.then_some(key))
    .collect();
    if !named.is_empty() {
        bail!(
            "--mount-root takes --mount, --allow-host-writes and --attach from the \
             command line only, and vm.json names {}",
            named.join(", ")
        );
    }
    Ok(())
}

/// Mounts stay inside `--mount-root` when it is given, else inside the
/// current directory.
fn validate_mounts(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    mount_root: Option<&std::path::Path>,
) -> Result<()> {
    if let Some(root) = mount_root {
        return validate_mounts_in_root(mounts, allow_host_writes, root);
    }
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let cwd =
        std::fs::canonicalize(&cwd).context("failed to canonicalize current working directory")?;
    validate_mounts_with_cwd(mounts, allow_host_writes, &cwd)
}

fn validate_mounts_with_cwd(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    cwd: &std::path::Path,
) -> Result<()> {
    if cwd == std::path::Path::new("/") {
        bail!(
            "cannot use mounts when the current working directory is '/'. \
             Change to a project directory first."
        );
    }
    contain(
        mounts,
        allow_host_writes,
        cwd,
        "the current working directory",
        "CWD",
    )
}

/// The root is a directory the caller named outright: absolute, and already
/// the path the filesystem resolves it to, so no link or `..` stands between
/// what was typed and what is allowed. `/` passes here and only here.
fn validate_mounts_in_root(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    root: &std::path::Path,
) -> Result<()> {
    if !root.is_absolute() {
        bail!("--mount-root '{}' is not an absolute path", root.display());
    }
    let real = std::fs::canonicalize(root)
        .with_context(|| format!("--mount-root '{}' cannot be used", root.display()))?;
    if real.as_path() != root {
        bail!(
            "--mount-root '{}' is not canonical: it resolves to '{}'",
            root.display(),
            real.display()
        );
    }
    if !real.is_dir() {
        bail!("--mount-root '{}' is not a directory", root.display());
    }
    contain(
        mounts,
        allow_host_writes,
        &real,
        "the mount root",
        "the mount root",
    )
}

/// Every mount lies inside `root` (`name` says what that is, `short` is how
/// the refusal calls it), is not `/` itself, and is read-only unless host
/// writes were allowed.
fn contain(
    mounts: &[MountConfig],
    allow_host_writes: bool,
    root: &std::path::Path,
    name: &str,
    short: &str,
) -> Result<()> {
    for mc in mounts {
        let host = std::path::Path::new(&mc.host_path);

        if host == std::path::Path::new("/") {
            bail!("mounting '/' as a host path is not allowed. Mount a specific subdirectory instead.");
        }

        if !host.starts_with(root) {
            bail!(
                "mount host path '{}' is outside {} '{}'. \
                 Only paths within {} can be mounted.",
                mc.host_path,
                name,
                root.display(),
                short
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

    /// A kernel and a root image that plan() will accept, and the parsed flags.
    fn launch_args(dir: &std::path::Path, extra: &[&str]) -> (VmArgs, String) {
        use clap::Parser;
        let kernel = dir.join("kernel");
        let root = dir.join("root.ext4");
        std::fs::write(&kernel, "synthetic kernel").unwrap();
        std::fs::File::create(&root)
            .unwrap()
            .set_len(8 * MIB)
            .unwrap();
        stamp::grant(root.to_str().unwrap()).unwrap();
        let mut argv = vec![
            "hanzo-vm",
            "run",
            "--kernel",
            kernel.to_str().unwrap(),
            "--rootfs",
            root.to_str().unwrap(),
            "--disk-size",
            "8",
        ];
        argv.extend(extra);
        match crate::cli::Cli::try_parse_from(argv).unwrap().command {
            crate::cli::Commands::Run { vm, .. } => (vm, root.to_str().unwrap().to_string()),
            _ => unreachable!(),
        }
    }

    fn measured_cmdline(plan: &Plan) -> String {
        let log = crate::measure::launch(plan, false, &mut vm_measure::Cache::none()).unwrap();
        log.events()
            .iter()
            .find(|e| e.name == "cmdline")
            .unwrap()
            .source
            .clone()
    }

    #[test]
    fn measure_states_the_network_a_boot_would_give_the_guest() {
        let dir = tempfile::tempdir().unwrap();
        let (plain, _) = launch_args(dir.path(), &[]);
        let plain = plan(&plain, &Config::default(), None).unwrap();
        assert!(plain.net.is_none() && plain.attach.is_empty());
        let unnamed = measured_cmdline(&plain);
        assert_eq!(unnamed, vm::command_line(false, false, None));
        assert!(!unnamed.contains("hanzo.net"));

        if cfg!(target_os = "linux") {
            let spec = "tap=hvtap0,mac=02:aa:bb:cc:dd:ee,ip=10.1.2.3/24,gw=10.1.2.1,dns=10.1.2.2";
            let (named, _) = launch_args(dir.path(), &["--net", spec]);
            let named = plan(&named, &Config::default(), None).unwrap();
            let line = measured_cmdline(&named);
            assert_eq!(
                line,
                format!("{unnamed} hanzo.net=10.1.2.3/24,10.1.2.1,10.1.2.2")
            );
            // The line measured is the line the builder hands the hypervisor.
            let tap = named.net.as_ref().unwrap();
            assert_eq!(line, vm::command_line(false, false, Some(&tap.net)));
        }
    }

    #[test]
    fn a_conflicting_net_is_refused_before_anything_is_read() {
        // Neither image exists: the refusal is of the flags, not of the files.
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--kernel",
            "/nonexistent/kernel",
            "--net",
            "tap=hvtap0,mac=02:aa:bb:cc:dd:ee,ip=10.1.2.3/24,gw=10.1.2.1",
            "--allow-net",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = cli.command else {
            unreachable!()
        };
        let err = plan(&vm, &Config::default(), None)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("cannot be combined with --allow-net"), "{err}");
    }

    #[test]
    fn the_root_image_cannot_be_attached_and_other_disks_can() {
        let dir = tempfile::tempdir().unwrap();
        let (_, root) = launch_args(dir.path(), &[]);
        let data = dir.path().join("data.img");
        std::fs::File::create(&data).unwrap().set_len(MIB).unwrap();
        let data = data.to_str().unwrap();

        let (vm, _) = launch_args(dir.path(), &["--attach", &root]);
        let err = plan(&vm, &Config::default(), None)
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("root image") && err.contains("boots from"),
            "{err}"
        );

        let (vm, _) = launch_args(
            dir.path(),
            &["--attach", data, "--attach", &format!("{root}x:ro")],
        );
        assert!(
            plan(&vm, &Config::default(), None).is_err(),
            "a missing disk"
        );

        if cfg!(target_os = "linux") {
            let (vm, _) = launch_args(dir.path(), &["--attach", data]);
            let planned = plan(&vm, &Config::default(), None).unwrap();
            assert_eq!(planned.attach.len(), 1);
            assert!(!planned.attach[0].read_only);
        }
    }

    #[test]
    fn only_a_writable_attached_disk_asks_for_a_flush() {
        let disk = |read_only| vm::Disk {
            path: "/d/data.img".to_string(),
            read_only,
        };
        assert!(!leaves_disks(false, &[]));
        assert!(!leaves_disks(false, &[disk(true)]));
        assert!(leaves_disks(false, &[disk(true), disk(false)]));
        assert!(leaves_disks(true, &[]));
    }

    #[test]
    fn disks_the_host_keeps_are_flushed_by_the_host_and_a_missing_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (vm, root) = launch_args(dir.path(), &[]);
        let data = dir.path().join("data.img");
        std::fs::File::create(&data).unwrap().set_len(MIB).unwrap();
        let plan = plan(&vm, &Config::default(), None).unwrap();
        let prepared = PreparedVm {
            plan: Plan {
                attach: vec![
                    vm::Disk {
                        path: data.to_str().unwrap().to_string(),
                        read_only: false,
                    },
                    vm::Disk {
                        path: "/nonexistent/read-only".into(),
                        read_only: true,
                    },
                ],
                ..plan
            },
            instance_dir: String::new(),
            work_rootfs: root,
            sync_before_stop: true,
            discard_disk: false,
            persist: true,
            use_cas: false,
            locks: Vec::new(),
        };
        // The persistent root and the writable disk are flushed; the
        // read-only one is not touched, so its absence is not the host's concern.
        keep_disks(&prepared).unwrap();
        std::fs::remove_file(&data).unwrap();
        let err = format!("{:#}", keep_disks(&prepared).err().unwrap());
        assert!(err.contains("data.img"), "{err}");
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
        assert_eq!(mc.guest_path, "/workspace");
    }

    #[test]
    fn mount_ro_suffix() {
        let mc = parse_mount_parts("/some/host", "/workspace", Some("ro")).unwrap();
        assert!(mc.read_only);
    }

    #[test]
    fn mount_rw_suffix() {
        let mc = parse_mount_parts("/some/host", "/workspace", Some("rw")).unwrap();
        assert!(!mc.read_only);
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
        }];
        let err = validate_mounts_with_cwd(&mounts, false, std::path::Path::new("/")).unwrap_err();
        assert!(err.to_string().contains("current working directory is '/'"));
    }

    fn mount_of(host: &str, read_only: bool) -> Vec<MountConfig> {
        vec![MountConfig {
            host_path: host.to_string(),
            guest_path: "/data".to_string(),
            read_only,
        }]
    }

    fn refused_in_root(mounts: &[MountConfig], allow: bool, root: &std::path::Path) -> String {
        format!(
            "{:#}",
            validate_mounts_in_root(mounts, allow, root).expect_err("refused")
        )
    }

    #[test]
    fn mount_root_slash_allows_an_absolute_host_path() {
        use clap::Parser;
        let slash = std::path::Path::new("/");
        validate_mounts_in_root(&mount_of("/usr", true), false, slash).unwrap();
        // The flag moves the root; the current directory stays out of it.
        let parsed = crate::cli::Cli::try_parse_from([
            "hanzo-vm",
            "run",
            "--mount-root",
            "/",
            "--mount",
            "/usr:/data",
            "true",
        ])
        .unwrap();
        let crate::cli::Commands::Run { vm, .. } = parsed.command else {
            panic!("expected Run");
        };
        assert_eq!(vm.mount_root.as_deref(), Some(slash));
        validate_mounts(&mount_of("/usr", true), false, vm.mount_root.as_deref()).unwrap();
    }

    #[test]
    fn a_mount_root_holds_every_mount_inside_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let inside = root.join("data");
        std::fs::create_dir(&inside).unwrap();
        validate_mounts_in_root(&mount_of(inside.to_str().unwrap(), true), false, &root).unwrap();
        validate_mounts_in_root(&mount_of(root.to_str().unwrap(), true), false, &root).unwrap();

        let outside = refused_in_root(&mount_of("/usr", true), false, &root);
        assert!(outside.contains("outside the mount root"), "{outside}");
        let parent = root.parent().unwrap().to_str().unwrap().to_string();
        let above = refused_in_root(&mount_of(&parent, true), false, &root);
        assert!(above.contains("outside the mount root"), "{above}");
    }

    #[test]
    fn a_mount_root_still_needs_host_writes_for_a_writable_mount() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let host = root.to_str().unwrap();
        let refused = refused_in_root(&mount_of(host, false), false, &root);
        assert!(refused.contains("--allow-host-writes"), "{refused}");
        validate_mounts_in_root(&mount_of(host, false), true, &root).unwrap();
        let slash = std::path::Path::new("/");
        let refused = refused_in_root(&mount_of("/usr", false), false, slash);
        assert!(refused.contains("--allow-host-writes"), "{refused}");
    }

    #[test]
    fn the_whole_filesystem_is_never_a_mount() {
        let slash = std::path::Path::new("/");
        let refused = refused_in_root(&mount_of("/", true), true, slash);
        assert!(refused.contains("mounting '/'"), "{refused}");
    }

    #[test]
    fn a_mount_root_must_be_absolute_and_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        std::fs::write(root.join("file"), b"x").unwrap();
        let mounts = mount_of(root.to_str().unwrap(), true);

        let relative = refused_in_root(&mounts, false, std::path::Path::new("usr"));
        assert!(relative.contains("not an absolute path"), "{relative}");
        let dots = root.join("real").join("..").join("real");
        let dotted = refused_in_root(&mounts, false, &dots);
        assert!(dotted.contains("not canonical"), "{dotted}");
        let link = refused_in_root(&mounts, false, &root.join("link"));
        assert!(link.contains("not canonical"), "{link}");
        let file = refused_in_root(&mounts, false, &root.join("file"));
        assert!(file.contains("not a directory"), "{file}");
        let missing = refused_in_root(&mounts, false, &root.join("absent"));
        assert!(missing.contains("cannot be used"), "{missing}");
    }

    #[test]
    fn beside_a_mount_root_vm_json_cannot_add_mounts_writes_or_disks() {
        use clap::Parser;
        let vm_of = |extra: &[&str]| {
            let mut argv = vec!["hanzo-vm", "run"];
            argv.extend(extra);
            argv.push("true");
            match crate::cli::Cli::try_parse_from(argv).unwrap().command {
                crate::cli::Commands::Run { vm, .. } => vm,
                _ => unreachable!(),
            }
        };
        let rooted = vm_of(&["--mount-root", "/"]);
        let plain = vm_of(&[]);
        for key in ["mounts", "allow_host_writes", "attach"] {
            let json = match key {
                "allow_host_writes" => format!(r#"{{"{key}":true}}"#),
                _ => format!(r#"{{"{key}":["/x"]}}"#),
            };
            let cfg: Config = serde_json::from_str(&json).unwrap();
            let err = refuse_config_beside_root(&rooted, &cfg)
                .unwrap_err()
                .to_string();
            assert!(err.contains(key), "{key}: {err}");
            // Without a root named on the command line, the file is as before.
            refuse_config_beside_root(&plain, &cfg).unwrap();
        }
        let both: Config =
            serde_json::from_str(r#"{"mounts":["/x"],"attach":["/y"],"cpus":2}"#).unwrap();
        let err = refuse_config_beside_root(&rooted, &both)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mounts, attach"), "{err}");
        // Settings that expose no host path are the file's to make.
        let cpus: Config = serde_json::from_str(r#"{"cpus":2,"memory":512}"#).unwrap();
        refuse_config_beside_root(&rooted, &cpus).unwrap();
    }

    #[test]
    fn without_a_mount_root_the_current_directory_still_rules() {
        let cwd = std::env::current_dir().unwrap();
        let cwd = std::fs::canonicalize(cwd).unwrap();
        validate_mounts(&mount_of(cwd.to_str().unwrap(), true), false, None).unwrap();
        let err = validate_mounts(&mount_of("/", true), false, None).unwrap_err();
        assert!(err.to_string().contains("mounting '/'"));
        let outside = validate_mounts_with_cwd(
            &mount_of("/tmp", true),
            false,
            std::path::Path::new("/Users/testuser/project"),
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            outside,
            "mount host path '/tmp' is outside the current working directory \
             '/Users/testuser/project'. Only paths within CWD can be mounted."
        );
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
}
