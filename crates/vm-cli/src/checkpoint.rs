use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use vm::default_data_dir;
use vm_store::{
    configured_upload_concurrency, publish_portable, restore_portable, CompatSpec,
    HttpQuasarAuthority, LocalChunkStore, PublishRequest, QuasarAuthority, RestoreRequest,
    S3ChunkStore, S3QuasarAuthority, SealingKey, SuspendKind,
};

use crate::boot;
use crate::cli::VmArgs;
use crate::config::load_config;
use crate::measure;
use crate::stamp;

pub(crate) struct PushArgs {
    pub name: String,
    pub owner: String,
    pub workload: Option<String>,
    pub disk: Option<PathBuf>,
    pub snapshot_dir: Option<PathBuf>,
    pub image_digest: Option<String>,
    pub holder: Option<String>,
    pub credential_epoch: u64,
    pub concurrency: Option<usize>,
    pub json: bool,
}

pub(crate) struct PullArgs {
    pub name: String,
    pub owner: String,
    pub workload: Option<String>,
    pub restore_dir: Option<PathBuf>,
    pub image_digest: Option<String>,
    pub holder: Option<String>,
    pub credential_epoch: u64,
    pub concurrency: Option<usize>,
    pub json: bool,
}

pub(crate) fn create(
    name: String,
    vm_args: &VmArgs,
    from: Option<&str>,
    command: Vec<String>,
) -> Result<i32> {
    let cfg = load_config(vm_args.config.as_deref())?;

    let command = if !command.is_empty() {
        command
    } else {
        vec!["/bin/sh".to_string()]
    };

    vm::validate_checkpoint_name(&name).map_err(|e| anyhow::anyhow!(e))?;

    let data_dir = vm::default_data_dir();
    let checkpoints_dir = format!("{}/checkpoints", data_dir);
    // Check both formats
    if checkpoint_exists(&checkpoints_dir, &name) {
        bail!("checkpoint '{}' already exists, delete it first", name);
    }

    let mut prepared = boot::prepare_vm(boot::plan(vm_args, &cfg, from)?, false)?;
    prepared.sync_before_stop = true;
    let result = boot::run_command(&prepared, &command)?;

    std::fs::create_dir_all(&checkpoints_dir)?;
    eprintln!("hanzo-vm: saving checkpoint '{}'...", name);

    let saved = if let Some(ref nbd_handle) = result.nbd_handle {
        let index_path = format!("{}/{}.idx", checkpoints_dir, name);
        nbd_handle.save_checkpoint(&index_path)?;
        index_path
    } else {
        let ext4_path = format!("{}/{}.ext4", checkpoints_dir, name);
        save_ext4_checkpoint(&prepared.work_rootfs, &ext4_path)?;
        ext4_path
    };
    // The source was stamped to get this far, and the checkpoint holds its guest.
    stamp::grant(&saved)?;
    // Measure it here, where the slow path has already been paid, so the boots
    // that start from it read a digest instead of gigabytes.
    measure::warm(&saved);
    eprintln!("hanzo-vm: checkpoint '{}' saved", name);

    drop(result.nbd_handle);
    let _ = std::fs::remove_dir_all(&prepared.instance_dir);
    Ok(result.exit_code)
}

pub(crate) fn list() -> Result<()> {
    let data_dir = default_data_dir();
    let checkpoints_dir = format!("{}/checkpoints", data_dir);

    let entries = match std::fs::read_dir(&checkpoints_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("No checkpoints found.");
            return Ok(());
        }
        Err(e) => bail!("Failed to read checkpoints directory: {}", e),
    };

    let mut checkpoints: Vec<(String, u64, std::time::SystemTime, bool)> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str());
        let is_cas = ext == Some("idx");
        if !is_cas && ext != Some("ext4") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_string();
        let meta = entry.metadata()?;
        let disk_usage = if is_cas {
            // Count non-ZERO chunks × 64KB for actual referenced data size
            vm_store::ChunkIndex::load(path.to_str().unwrap_or("")).map(|idx| {
                let non_zero = (0..idx.num_chunks())
                    .filter(|&i| idx.get_hash(i).map(|h| h != "ZERO").unwrap_or(false))
                    .count();
                (non_zero as u64) * 64 * 1024
            })?
        } else {
            meta.blocks() * 512
        };
        checkpoints.push((name, disk_usage, meta.modified()?, is_cas));
    }

    if checkpoints.is_empty() {
        eprintln!("No checkpoints found.");
        return Ok(());
    }

    checkpoints.sort_by_key(|(_, _, t, _)| *t);

    println!("{:<20} {:>10} CREATED", "NAME", "SIZE");
    for (name, size, mtime, is_cas) in &checkpoints {
        let size_str = if *is_cas {
            if *size >= 1024 * 1024 {
                format!("{} MB (cas)", size / (1024 * 1024))
            } else {
                format!("{} KB (cas)", size / 1024)
            }
        } else if *size >= 1024 * 1024 * 1024 {
            format!("{:.1} GB", *size as f64 / (1024.0 * 1024.0 * 1024.0))
        } else {
            format!("{} MB", size / (1024 * 1024))
        };
        let elapsed = mtime
            .elapsed()
            .unwrap_or(std::time::Duration::ZERO)
            .as_secs();
        let age = if elapsed < 60 {
            "just now".to_string()
        } else if elapsed < 3600 {
            format!("{}m ago", elapsed / 60)
        } else if elapsed < 86400 {
            format!("{}h ago", elapsed / 3600)
        } else {
            format!("{}d ago", elapsed / 86400)
        };
        println!("{:<20} {:>10} {}", name, size_str, age);
    }

    Ok(())
}

pub(crate) fn delete(name: &str) -> Result<()> {
    vm::validate_checkpoint_name(name).map_err(|e| anyhow::anyhow!(e))?;

    let data_dir = default_data_dir();
    let checkpoints_dir = format!("{}/checkpoints", data_dir);

    // Try .idx (CAS) first, then .ext4 (legacy)
    let idx_path = format!("{}/{}.idx", checkpoints_dir, name);
    let ext4_path = format!("{}/{}.ext4", checkpoints_dir, name);

    if std::path::Path::new(&idx_path).exists() {
        std::fs::remove_file(&idx_path)?;
        stamp::revoke(&idx_path);
    } else if std::path::Path::new(&ext4_path).exists() {
        std::fs::remove_file(&ext4_path)?;
        stamp::revoke(&ext4_path);
    } else {
        bail!("Checkpoint '{}' not found", name);
    }

    eprintln!("hanzo-vm: checkpoint '{}' deleted", name);
    Ok(())
}

fn save_ext4_checkpoint(src: &str, dst: &str) -> Result<()> {
    if std::fs::symlink_metadata(dst).is_ok() {
        bail!("checkpoint file already exists at {}", dst);
    }
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => boot::clone_file(src, dst),
        Err(e) => Err(anyhow::Error::new(e).context(format!("failed to move {} -> {}", src, dst))),
    }
}

/// Check if a checkpoint exists in either format.
fn checkpoint_exists(checkpoints_dir: &str, name: &str) -> bool {
    std::path::Path::new(&format!("{}/{}.idx", checkpoints_dir, name)).exists()
        || std::path::Path::new(&format!("{}/{}.ext4", checkpoints_dir, name)).exists()
}

fn default_holder_id() -> String {
    let raw = std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_else(|| "hanzo-vm-host".to_string());
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() {
        format!("host-{}", std::process::id())
    } else {
        format!("{cleaned}-{}", std::process::id())
    }
}

fn resolve_quasar(s3: &S3ChunkStore) -> Box<dyn QuasarAuthority> {
    if let Some(http) = HttpQuasarAuthority::from_env() {
        Box::new(http)
    } else {
        Box::new(S3QuasarAuthority::new(s3.clone()))
    }
}

fn default_image_digest(data_dir: &str) -> String {
    let version = std::fs::read_to_string(format!("{data_dir}/VERSION")).unwrap_or_default();
    let kernel_len = std::fs::metadata(format!("{data_dir}/Image"))
        .map(|m| m.len())
        .unwrap_or(0);
    let mut h = blake3::Hasher::new();
    h.update(b"hanzo-vm-image-v1\0");
    h.update(version.trim().as_bytes());
    h.update(&kernel_len.to_le_bytes());
    h.finalize().to_hex().to_string()
}

pub(crate) fn push(args: PushArgs) -> Result<()> {
    vm::validate_checkpoint_name(&args.name).map_err(|e| anyhow::anyhow!(e))?;
    let data_dir = default_data_dir();
    let disk_path = if let Some(p) = args.disk {
        p
    } else {
        let ck = PathBuf::from(format!("{data_dir}/checkpoints/{}.ext4", args.name));
        let pd = PathBuf::from(format!("{data_dir}/disks/{}.ext4", args.name));
        if ck.exists() {
            ck
        } else if pd.exists() {
            pd
        } else {
            bail!(
                "checkpoint disk not found at {} or {}; pass --disk <PATH>",
                ck.display(),
                pd.display()
            );
        }
    };

    let s3 = S3ChunkStore::from_env()
        .context("HANZO_VM_S3_ENDPOINT must be set for portable checkpoint push")?;
    let key = SealingKey::from_env()?;
    let local = LocalChunkStore::open(&format!("{data_dir}/cas"))?;
    let quasar = resolve_quasar(&s3);

    let workload_id = args.workload.unwrap_or_else(|| args.name.clone());
    let holder_id = args.holder.unwrap_or_else(default_holder_id);
    let image_digest = args
        .image_digest
        .unwrap_or_else(|| default_image_digest(&data_dir));
    let concurrency = args
        .concurrency
        .unwrap_or_else(configured_upload_concurrency);

    // Claim the next sequential fencing round before uploading/certifying.
    let current = quasar.current_round(&args.owner, &workload_id)?;
    let token = quasar.acquire_round(
        &args.owner,
        &workload_id,
        current + 1,
        &holder_id,
        args.credential_epoch,
    )?;

    let req = PublishRequest {
        owner: args.owner,
        workload_id,
        holder_id,
        credential_epoch: args.credential_epoch,
        image_digest,
        compat: CompatSpec::current_host(2, 1024 * 1024 * 1024),
        disk_path,
        snapshot_dir: args.snapshot_dir,
        concurrency,
    };

    let (cert, stats) = publish_portable(&req, &token, &local, &s3, quasar.as_ref(), &key)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&vm_store::portable::stats_as_json(&stats))?
        );
    } else {
        let label = match stats.kind {
            SuspendKind::DiskOnly => "disk-only",
            SuspendKind::FullSuspend => "full-suspend",
        };
        eprintln!(
            "hanzo-vm: pushed portable {} checkpoint '{}' (gen={}, round={}, digest={}, bytes={}, {}ms)",
            label,
            args.name,
            cert.generation,
            cert.round,
            &cert.manifest_digest[..16],
            stats.bytes_transferred,
            stats.duration_ms
        );
    }
    Ok(())
}

pub(crate) fn pull(args: PullArgs) -> Result<()> {
    vm::validate_checkpoint_name(&args.name).map_err(|e| anyhow::anyhow!(e))?;
    let data_dir = default_data_dir();

    let s3 = S3ChunkStore::from_env()
        .context("HANZO_VM_S3_ENDPOINT must be set for portable checkpoint pull")?;
    let key = SealingKey::from_env()?;
    let local = LocalChunkStore::open(&format!("{data_dir}/cas"))?;
    let quasar = resolve_quasar(&s3);

    let workload_id = args.workload.unwrap_or_else(|| args.name.clone());
    let holder_id = args.holder.unwrap_or_else(default_holder_id);
    let concurrency = args
        .concurrency
        .unwrap_or_else(configured_upload_concurrency);

    if let Some(ref restore_dir) = args.restore_dir {
        // The restored memory holds the run token and the vsock socket sits
        // beside it: the directory is this user's alone.
        vm::private_dir(restore_dir)
            .with_context(|| format!("failed to prepare {}", restore_dir.display()))?;
    }

    let output_disk_path = if let Some(ref restore_dir) = args.restore_dir {
        restore_dir.join("disk.ext4")
    } else {
        let checkpoints_dir = format!("{data_dir}/checkpoints");
        std::fs::create_dir_all(&checkpoints_dir)?;
        PathBuf::from(format!("{checkpoints_dir}/{}.ext4", args.name))
    };

    let req = RestoreRequest {
        owner: args.owner,
        workload_id,
        holder_id,
        credential_epoch: args.credential_epoch,
        expected_image_digest: args.image_digest,
        target_compat: CompatSpec::current_host(2, 1024 * 1024 * 1024),
        output_disk_path: output_disk_path.clone(),
        output_snapshot_dir: args.restore_dir.clone(),
        concurrency,
    };

    let restored = restore_portable(&req, &local, &s3, quasar.as_ref(), &key)?;
    if args.restore_dir.is_none() {
        if let Some(p) = output_disk_path.to_str() {
            measure::warm(p);
        }
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&vm_store::portable::stats_as_json(&restored.stats))?
        );
    } else {
        let label = match restored.stats.kind {
            SuspendKind::DiskOnly => "disk-only",
            SuspendKind::FullSuspend => "full-suspend",
        };
        eprintln!(
            "hanzo-vm: pulled portable {} checkpoint '{}' (gen={}, fenced_round={}, cache_hits={}, remote_chunks={}, bytes={}, {}ms)",
            label,
            args.name,
            restored.stats.generation,
            restored.stats.round,
            restored.stats.chunks_cache_hit,
            restored.stats.chunks_transferred,
            restored.stats.bytes_transferred,
            restored.stats.duration_ms
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn save_ext4_checkpoint_moves_in_place_same_fs() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("work.ext4");
        let dst = dir.path().join("saved.ext4");

        let mut f = std::fs::File::create(&src).unwrap();
        f.write_all(b"header").unwrap();
        f.set_len(32 * 1024 * 1024).unwrap();
        drop(f);

        let src_meta = std::fs::metadata(&src).unwrap();
        let src_ino = src_meta.ino();
        let src_blocks = src_meta.blocks();
        save_ext4_checkpoint(src.to_str().unwrap(), dst.to_str().unwrap()).unwrap();

        assert!(!src.exists());
        let dst_meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(dst_meta.ino(), src_ino);
        assert_eq!(dst_meta.len(), 32 * 1024 * 1024);
        assert_eq!(dst_meta.blocks(), src_blocks);
        assert!(dst_meta.blocks() * 512 < 1024 * 1024);
    }

    #[test]
    fn save_ext4_checkpoint_refuses_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("work.ext4");
        let dst = dir.path().join("existing.ext4");
        std::fs::write(&src, b"new").unwrap();
        std::fs::write(&dst, b"old").unwrap();

        assert!(save_ext4_checkpoint(src.to_str().unwrap(), dst.to_str().unwrap()).is_err());
        assert_eq!(std::fs::read(&dst).unwrap(), b"old");
        assert!(src.exists());

        let dangling = dir.path().join("dangling.ext4");
        std::os::unix::fs::symlink(dir.path().join("missing"), &dangling).unwrap();
        assert!(save_ext4_checkpoint(src.to_str().unwrap(), dangling.to_str().unwrap()).is_err());
        assert!(src.exists());
    }
}
