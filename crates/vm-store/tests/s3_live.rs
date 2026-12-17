//! Live S3 integration tests for verified chunk archival and failure handling.
//!
//! Run against a real S3-compatible endpoint with an isolated scratch prefix:
//!   HANZO_VM_S3_ENDPOINT=http://127.0.0.1:9005 \
//!   HANZO_VM_S3_BUCKET=my-smoke-bucket \
//!   HANZO_VM_S3_ACCESS_KEY=... HANZO_VM_S3_SECRET_KEY=... \
//!   cargo test --locked -p vm-store --test s3_live -- --ignored --nocapture

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use vm_store::cas::CHUNK_SIZE;
use vm_store::{
    CasBackend, ChunkIndex, ChunkStore, LocalChunkStore, S3ChunkStore, S3Config, Tiered,
};

type HmacSha256 = Hmac<Sha256>;

fn live_config() -> S3Config {
    let mut cfg = S3Config::from_env().expect("set HANZO_VM_S3_ENDPOINT to run live S3 tests");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    cfg.prefix = format!("vm-qualify-smoke-{}-{}", std::process::id(), ts);
    cfg
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn civil(z: u64) -> (i64, u32, u32) {
    let z = z as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn sign(cfg: &S3Config, method: &str, key: &str, payload_sha: &str) -> Vec<(String, String)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (y, m, d) = civil(now / 86_400);
    let t = now % 86_400;
    let date = format!("{y:04}{m:02}{d:02}");
    let stamp = format!("{date}T{:02}{:02}{:02}Z", t / 3600, (t % 3600) / 60, t % 60);
    let host = cfg
        .endpoint
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.endpoint)
        .to_string();
    let canonical = format!(
        "{method}\n{key}\n\nhost:{host}\nx-amz-content-sha256:{payload_sha}\nx-amz-date:{stamp}\n\n\
         host;x-amz-content-sha256;x-amz-date\n{payload_sha}"
    );
    let scope = format!("{date}/{}/s3/aws4_request", cfg.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let mut k = hmac_sha256(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date.as_bytes(),
    );
    k = hmac_sha256(&k, cfg.region.as_bytes());
    k = hmac_sha256(&k, b"s3");
    k = hmac_sha256(&k, b"aws4_request");
    let sig = hex(&hmac_sha256(&k, to_sign.as_bytes()));
    vec![
        ("x-amz-date".into(), stamp),
        ("x-amz-content-sha256".into(), payload_sha.to_string()),
        (
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}",
                cfg.access_key
            ),
        ),
    ]
}

struct CleanupGuard {
    cfg: S3Config,
    hashes: Vec<String>,
}

impl CleanupGuard {
    fn new(cfg: S3Config) -> Self {
        Self {
            cfg,
            hashes: Vec::new(),
        }
    }

    fn track(&mut self, hash: impl Into<String>) {
        self.hashes.push(hash.into());
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for hash in &self.hashes {
            let key = format!("/{}/{}/{}", self.cfg.bucket, self.cfg.prefix, hash);
            let url = format!("{}{}", self.cfg.endpoint, key);
            let mut req = ureq::delete(&url);
            for (k, v) in sign(&self.cfg, "DELETE", &key, EMPTY_SHA) {
                req = req.header(&k, &v);
            }
            let _ = req.call();
        }
    }
}

fn raw_put(cfg: &S3Config, hash: &str, body: &[u8]) {
    let key = format!("/{}/{}/{}", cfg.bucket, cfg.prefix, hash);
    let url = format!("{}{}", cfg.endpoint, key);
    let payload = hex(&Sha256::digest(body));
    let mut req = ureq::put(&url);
    for (k, v) in sign(cfg, "PUT", &key, &payload) {
        req = req.header(&k, &v);
    }
    let resp = req.send(body).expect("raw S3 PUT failed");
    assert!(
        (200..300).contains(&resp.status().as_u16()),
        "raw S3 PUT unexpected status {}",
        resp.status()
    );
}

#[test]
#[ignore = "requires live S3 endpoint configured via HANZO_VM_S3_* env vars"]
fn live_s3_roundtrip_tamper_detection_and_required_archive_retry() {
    let cfg = live_config();
    let mut cleanup = CleanupGuard::new(cfg.clone());
    let s3 = S3ChunkStore::new(cfg.clone());

    // 1. Full 64KB chunk + short tail chunk roundtrip.
    let full_chunk = vec![0x5Au8; CHUNK_SIZE];
    let short_chunk = b"hanzo-vm-live-s3-short-tail".to_vec();
    let full_hash = s3.put(&full_chunk).expect("put full chunk");
    cleanup.track(full_hash.clone());
    let short_hash = s3.put(&short_chunk).expect("put short chunk");
    cleanup.track(short_hash.clone());

    assert_eq!(
        s3.get(&full_hash).unwrap().as_deref(),
        Some(full_chunk.as_slice())
    );
    assert_eq!(
        s3.get(&short_hash).unwrap().as_deref(),
        Some(short_chunk.as_slice())
    );

    // Missing chunk returns Ok(None).
    let missing_hash = blake3::hash(b"never-uploaded-chunk-payload")
        .to_hex()
        .to_string();
    assert_eq!(s3.get(&missing_hash).unwrap(), None);

    // 2. Tampered S3 object fails BLAKE3 verification on read.
    let expected_hash = blake3::hash(b"authentic-payload").to_hex().to_string();
    raw_put(&cfg, &expected_hash, b"tampered-payload");
    cleanup.track(expected_hash.clone());
    let tamper_err = s3
        .get(&expected_hash)
        .expect_err("tampered chunk must fail verification");
    assert!(
        format!("{tamper_err:#}").contains("digest mismatch"),
        "expected digest mismatch error, got: {tamper_err:#}"
    );

    // 3. Required archive failure keeps dirty writes un-published and retryable.
    let tmp_bad = tempfile::tempdir().unwrap();
    let mut bad_cfg = cfg.clone();
    bad_cfg.endpoint = "http://127.0.0.1:1".to_string();
    let bad_tier = Tiered::required(
        Box::new(LocalChunkStore::open(tmp_bad.path().to_str().unwrap()).unwrap()),
        Box::new(S3ChunkStore::new(bad_cfg)),
    );
    let backend_bad = CasBackend::new(Box::new(bad_tier), ChunkIndex::new((2 * CHUNK_SIZE) as u64));
    let offset = (CHUNK_SIZE - 8) as u64;
    let payload = b"cross-chunk-live";
    backend_bad.write(offset, payload).unwrap();
    let bad_idx = tmp_bad.path().join("failed.idx");
    assert!(
        backend_bad.save_index(bad_idx.to_str().unwrap()).is_err(),
        "required archive against unreachable endpoint must fail save_index"
    );
    assert!(
        !bad_idx.exists(),
        "failed save_index must not publish index file"
    );
    let mut check = vec![0u8; payload.len()];
    backend_bad.read(offset, &mut check).unwrap();
    assert_eq!(
        &check, payload,
        "dirty writes must survive failed archive flush"
    );

    // 4. Required archive against live S3 succeeds, and empty-cache restore pulls from S3.
    let tmp_write = tempfile::tempdir().unwrap();
    let live_tier = Tiered::required(
        Box::new(LocalChunkStore::open(tmp_write.path().to_str().unwrap()).unwrap()),
        Box::new(S3ChunkStore::new(cfg.clone())),
    );
    let backend_live = CasBackend::new(
        Box::new(live_tier),
        ChunkIndex::new((2 * CHUNK_SIZE) as u64),
    );
    backend_live.write(offset, payload).unwrap();
    let ok_idx = tmp_write.path().join("ok.idx");
    backend_live
        .save_index(ok_idx.to_str().unwrap())
        .expect("live S3 required save_index");
    let saved = ChunkIndex::load(ok_idx.to_str().unwrap()).unwrap();
    for i in 0..saved.num_chunks() {
        if let Some(h) = saved.get_hash(i) {
            if h != "ZERO" {
                cleanup.track(h.to_string());
            }
        }
    }

    // Restore on a brand-new empty local cache dir — must hydrate from live S3.
    let tmp_restore = tempfile::tempdir().unwrap();
    let restore_tier = Tiered::new(
        Box::new(LocalChunkStore::open(tmp_restore.path().to_str().unwrap()).unwrap()),
        Box::new(S3ChunkStore::new(cfg.clone())),
    );
    let restored = CasBackend::new(Box::new(restore_tier), saved);
    let mut restored_buf = vec![0u8; payload.len()];
    restored
        .read(offset, &mut restored_buf)
        .expect("empty-cache read from live S3");
    assert_eq!(&restored_buf, payload);
    assert!(
        std::fs::read_dir(tmp_restore.path().join("chunks"))
            .unwrap()
            .count()
            >= 2,
        "chunks fetched from S3 should populate local cache"
    );
}
