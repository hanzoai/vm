//! Live native S3 + Quasar integration tests for portable encrypted suspend,
//! lineage verification, racing second-host fencing, and empty-vs-warm cache restore.
//!
//! Run against local Hanzo S3 with an isolated scratch prefix:
//!   HANZO_VM_S3_ENDPOINT=http://127.0.0.1:9005 \
//!   HANZO_VM_S3_BUCKET=oca95588b94408293-smoke \
//!   HANZO_VM_S3_ACCESS_KEY=... HANZO_VM_S3_SECRET_KEY=... \
//!   cargo test --locked -p vm-store --test portable_s3_live -- --ignored --nocapture

use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, Barrier};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use vm_store::cas::CHUNK_SIZE;
use vm_store::portable::{
    collect_manifest_keys, publish_portable, restore_portable, CompatSpec, PublishRequest,
    RestoreRequest, SealingKey,
};
use vm_store::quasar::{QuasarAuthority, S3QuasarAuthority, SuspendKind};
use vm_store::{CasBackend, ChunkIndex, LocalChunkStore, S3ChunkStore, S3Config, Tiered};

fn live_config() -> S3Config {
    let mut cfg = S3Config::from_env().expect("set HANZO_VM_S3_ENDPOINT to run live S3 tests");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    cfg.prefix = format!("vm-qualify-portable-{}-{}", std::process::id(), ts);
    cfg
}

struct LiveCleanup {
    s3: S3ChunkStore,
    quasar: S3QuasarAuthority,
    owner: String,
    workload: String,
    max_round: u64,
    max_gen: u64,
    chunk_hashes: HashSet<String>,
    obj_keys: HashSet<String>,
}

impl Drop for LiveCleanup {
    fn drop(&mut self) {
        for h in &self.chunk_hashes {
            let _ = self.s3.delete_object(h);
        }
        for k in &self.obj_keys {
            let _ = self.s3.delete_object(k);
        }
        self.quasar
            .cleanup_records(&self.owner, &self.workload, self.max_round, self.max_gen);
    }
}

#[test]
#[ignore = "requires live S3 endpoint configured via HANZO_VM_S3_* env vars"]
fn live_portable_s3_full_suspend_fenced_racing_restore_and_lineage() {
    let cfg = live_config();
    let s3 = S3ChunkStore::new(cfg.clone());
    let quasar = S3QuasarAuthority::new(s3.clone());
    let key = SealingKey::from_passphrase_or_hex("hanzo-vm-live-test-seal-key-v1").unwrap();

    let owner = "org-qualify".to_string();
    let workload = format!("vm-portable-{}", std::process::id());
    let mut cleanup = LiveCleanup {
        s3: s3.clone(),
        quasar: quasar.clone(),
        owner: owner.clone(),
        workload: workload.clone(),
        max_round: 10,
        max_gen: 5,
        chunk_hashes: HashSet::new(),
        obj_keys: HashSet::new(),
    };

    // 1. Create a sparse disk + synthetic Cloud Hypervisor snapshot directory on Host A.
    let host_a = tempfile::tempdir().unwrap();
    let disk_path = host_a.path().join("disk.ext4");
    let mut disk_bytes = vec![0u8; 8 * CHUNK_SIZE];
    disk_bytes[0..32].copy_from_slice(b"GEN1-EXT4-SUPERBLOCK-MARKER-0001");
    disk_bytes[3 * CHUNK_SIZE..3 * CHUNK_SIZE + 16].copy_from_slice(b"GEN1-USER-DATA!!");
    fs::write(&disk_path, &disk_bytes).unwrap();

    let snap_dir = host_a.path().join("snap");
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(
        snap_dir.join("config.json"),
        serde_json::to_vec(&serde_json::json!({
            "cpus": { "boot_vcpus": 2, "max_vcpus": 2 },
            "disks": [{ "path": disk_path.to_string_lossy(), "readonly": false }],
            "vsock": { "cid": 3, "socket": "/tmp/host-a-only/vsock.sock" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        snap_dir.join("state.json"),
        b"{\"vcpu_state\":\"paused-gen1\"}",
    )
    .unwrap();
    let mut mem_bytes = vec![0u8; 6 * CHUNK_SIZE];
    mem_bytes[CHUNK_SIZE..CHUNK_SIZE + 20].copy_from_slice(b"LIVE-RAM-SECRET-PAGE");
    fs::write(snap_dir.join("memory-ranges"), &mem_bytes).unwrap();

    let compat = CompatSpec {
        format_version: 1,
        arch: "x86_64".into(),
        vmm: "cloud-hypervisor".into(),
        vcpus: 2,
        memory_bytes: 1024 * 1024 * 1024,
    };
    let image_digest = blake3::hash(b"hanzo-os-v2.1.0").to_hex().to_string();
    let local_a = LocalChunkStore::open(host_a.path().join("cas").to_str().unwrap()).unwrap();

    // Acquire round 1 on Host A and publish generation 1 (FullSuspend).
    let tok_a = quasar
        .acquire_round(&owner, &workload, 1, "host-a", 1)
        .unwrap();
    let req1 = PublishRequest {
        owner: owner.clone(),
        workload_id: workload.clone(),
        holder_id: "host-a".into(),
        credential_epoch: 1,
        image_digest: image_digest.clone(),
        compat: compat.clone(),
        disk_path: disk_path.clone(),
        snapshot_dir: Some(snap_dir.clone()),
        concurrency: 8,
    };
    let (cert1, stats1) =
        publish_portable(&req1, &tok_a, &local_a, &s3, &quasar, &key).expect("publish gen1");
    assert_eq!(cert1.generation, 1);
    assert_eq!(cert1.round, 1);
    assert_eq!(stats1.kind, SuspendKind::FullSuspend);
    assert!(
        stats1.chunks_skipped_zero > 0,
        "sparse zero chunks should be skipped"
    );
    cleanup
        .obj_keys
        .insert(format!("manifests/{}.sealed", cert1.manifest_digest));

    // 2. Publish generation 2 on Host A (modifying only 1 disk chunk -> dedup skips unchanged chunks).
    disk_bytes[3 * CHUNK_SIZE..3 * CHUNK_SIZE + 16].copy_from_slice(b"GEN2-UPDATED!!!!");
    fs::write(&disk_path, &disk_bytes).unwrap();
    let (cert2, stats2) =
        publish_portable(&req1, &tok_a, &local_a, &s3, &quasar, &key).expect("publish gen2");
    assert_eq!(cert2.generation, 2);
    assert_eq!(
        cert2.parent_manifest_digest.as_deref(),
        Some(cert1.manifest_digest.as_str())
    );
    assert!(
        stats2.chunks_skipped_dedup > 0,
        "gen2 should deduplicate unchanged chunks"
    );
    cleanup
        .obj_keys
        .insert(format!("manifests/{}.sealed", cert2.manifest_digest));

    // Simulate out-of-order / stale head.json overwrite (rolling head.json back to gen1)
    // and prove S3QuasarAuthority still resolves authoritative gen2 from immutable gens/ records!
    let stale_head = serde_json::json!({
        "highest_round": 1,
        "highest_credential_epoch": 1,
        "latest_generation": 1,
        "latest_certified": cert1,
    });
    s3.put_object(
        &format!("quasar/{owner}/{workload}/head.json"),
        &serde_json::to_vec(&stale_head).unwrap(),
    )
    .unwrap();
    let resolved_head = quasar.head(&owner, &workload).unwrap().unwrap();
    assert_eq!(
        resolved_head.generation, 2,
        "out-of-order stale head.json must never lose acknowledged gen2"
    );

    // 3. Racing second-host restores against live S3: 6 concurrent contenders race for round 2!
    let contenders = 6;
    let barrier = Arc::new(Barrier::new(contenders));
    let mut handles = Vec::new();
    for i in 0..contenders {
        let s3_c = s3.clone();
        let q_c = quasar.clone();
        let key_c = key.clone();
        let owner_c = owner.clone();
        let wl_c = workload.clone();
        let img_c = image_digest.clone();
        let compat_c = compat.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let tmp = tempfile::tempdir().unwrap();
            let local = LocalChunkStore::open(tmp.path().join("cas").to_str().unwrap()).unwrap();
            let rreq = RestoreRequest {
                owner: owner_c,
                workload_id: wl_c,
                holder_id: format!("host-b-racer-{i}"),
                credential_epoch: 2,
                expected_image_digest: Some(img_c),
                target_compat: compat_c,
                output_disk_path: tmp.path().join("restored-disk.ext4"),
                output_snapshot_dir: Some(tmp.path().join("restored-snap")),
                concurrency: 8,
            };
            b.wait();
            restore_portable(&rreq, &local, &s3_c, &q_c, &key_c).map(|r| {
                // Verify restored disk + memory + rebound config inside winning thread while tempdir lives!
                let restored_disk = fs::read(&r.restored_disk_path).unwrap();
                assert_eq!(restored_disk, disk_bytes_copy(&r.manifest.disk.disk_size));
                let rebound_cfg: serde_json::Value = serde_json::from_slice(
                    &fs::read(
                        r.restored_snapshot_dir
                            .as_ref()
                            .unwrap()
                            .join("config.json"),
                    )
                    .unwrap(),
                )
                .unwrap();
                let dpath = rebound_cfg["disks"][0]["path"].as_str().unwrap();
                assert!(
                    !dpath.contains("host-a"),
                    "host-a path leaked into config.json"
                );
                assert!(dpath.ends_with("restored-disk.ext4"));
                let vpath = rebound_cfg["vsock"]["socket"].as_str().unwrap();
                assert!(!vpath.contains("host-a-only"));
                r
            })
        }));
    }

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
    assert_eq!(
        winners.len(),
        1,
        "live S3 racing restores must have strictly ONE winner"
    );
    let winner = &winners[0];
    assert_eq!(winner.fencing_token.round, 2);
    assert_eq!(
        winner.stats.chunks_cache_hit, 0,
        "empty cache must hydrate from S3"
    );
    assert!(winner.stats.bytes_transferred > 0);
    let (chunks, objs) = collect_manifest_keys(&winner.manifest, &winner.certified.manifest_digest);
    cleanup.chunk_hashes.extend(chunks);
    cleanup.obj_keys.extend(objs);

    // 4. Previous writer (Host A, round 1) is now FENCED and cannot publish gen3!
    assert!(
        publish_portable(&req1, &tok_a, &local_a, &s3, &quasar, &key).is_err(),
        "fenced Host A must be blocked from publishing"
    );

    // 5. Stale credential epoch (1 < 2) cannot restore at round 3!
    let host_c = tempfile::tempdir().unwrap();
    let local_c = LocalChunkStore::open(host_c.path().join("cas").to_str().unwrap()).unwrap();
    let stale_req = RestoreRequest {
        owner: owner.clone(),
        workload_id: workload.clone(),
        holder_id: "host-stale-cred".into(),
        credential_epoch: 1,
        expected_image_digest: Some(image_digest.clone()),
        target_compat: compat.clone(),
        output_disk_path: host_c.path().join("stale.ext4"),
        output_snapshot_dir: Some(host_c.path().join("stale-snap")),
        concurrency: 8,
    };
    assert!(
        restore_portable(&stale_req, &local_c, &s3, &quasar, &key).is_err(),
        "stale credential epoch must be rejected"
    );

    // 6. Warm-cache vs empty-cache restore comparison (round 3 on Host A's warm local cache).
    let warm_req = RestoreRequest {
        owner: owner.clone(),
        workload_id: workload.clone(),
        holder_id: "host-warm".into(),
        credential_epoch: 3,
        expected_image_digest: Some(image_digest.clone()),
        target_compat: compat.clone(),
        output_disk_path: host_a.path().join("warm-restored.ext4"),
        output_snapshot_dir: Some(host_a.path().join("warm-snap")),
        concurrency: 8,
    };
    let warm = restore_portable(&warm_req, &local_a, &s3, &quasar, &key).unwrap();
    assert_eq!(warm.fencing_token.round, 3);
    assert!(
        warm.stats.chunks_cache_hit > 0,
        "warm restore must hit local CAS cache"
    );
    assert_eq!(
        warm.stats.chunks_transferred, 0,
        "warm restore should fetch 0 remote chunks"
    );

    // 7. Corrupt parent manifest detection: tamper with gen1 manifest in S3 and prove gen2 restore rejects it!
    s3.put_object(
        &format!("manifests/{}.sealed", cert1.manifest_digest),
        b"corrupt",
    )
    .unwrap();
    let bad_parent_req = RestoreRequest {
        owner: owner.clone(),
        workload_id: workload.clone(),
        holder_id: "host-parent-check".into(),
        credential_epoch: 4,
        expected_image_digest: Some(image_digest),
        target_compat: compat,
        output_disk_path: host_c.path().join("bad-parent.ext4"),
        output_snapshot_dir: Some(host_c.path().join("bad-parent-snap")),
        concurrency: 8,
    };
    let err = restore_portable(&bad_parent_req, &local_c, &s3, &quasar, &key)
        .expect_err("corrupt parent manifest must fail restore");
    assert!(
        format!("{err:#}").contains("parent"),
        "expected parent lineage error, got: {err:#}"
    );

    // 8. Measure sequential (concurrency=1) vs bounded concurrent (concurrency=8) dirty flush latency against live S3!
    let mut bench_chunks = Vec::new();
    for conc in [1usize, 8usize] {
        let tdir = tempfile::tempdir().unwrap();
        let tier = Tiered::required(
            Box::new(LocalChunkStore::open(tdir.path().to_str().unwrap()).unwrap()),
            Box::new(s3.clone()),
        );
        let n = 24usize;
        let backend = CasBackend::new(Box::new(tier), ChunkIndex::new((n * CHUNK_SIZE) as u64))
            .with_concurrency(conc);
        for i in 0..n {
            let mut blk = vec![((i * 17 + conc) & 0xFF) as u8; CHUNK_SIZE];
            blk[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            blk[8..16].copy_from_slice(&(conc as u64).to_le_bytes());
            bench_chunks.push(blake3::hash(&blk).to_hex().to_string());
            backend.write((i * CHUNK_SIZE) as u64, &blk).unwrap();
        }
        let t0 = Instant::now();
        backend.flush().unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!(
            "LIVE_S3_FLUSH_BENCH concurrency={conc} chunks={n} total_bytes={} elapsed_ms={elapsed_ms:.2}",
            n * CHUNK_SIZE
        );
    }
    cleanup.chunk_hashes.extend(bench_chunks);

    println!(
        "LIVE_PORTABLE_SUMMARY empty_cache_ms={} empty_cache_bytes={} warm_cache_ms={} warm_cache_bytes={} warm_hits={}",
        winner.stats.duration_ms,
        winner.stats.bytes_transferred,
        warm.stats.duration_ms,
        warm.stats.bytes_transferred,
        warm.stats.chunks_cache_hit,
    );
}

fn disk_bytes_copy(size: &u64) -> Vec<u8> {
    let mut disk_bytes = vec![0u8; *size as usize];
    disk_bytes[0..32].copy_from_slice(b"GEN1-EXT4-SUPERBLOCK-MARKER-0001");
    disk_bytes[3 * CHUNK_SIZE..3 * CHUNK_SIZE + 16].copy_from_slice(b"GEN2-UPDATED!!!!");
    disk_bytes
}
