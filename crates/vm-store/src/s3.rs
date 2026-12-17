//! Optional content-addressed archive for changed disk chunks.
//! The backing file, index and parent chain remain host-local.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::cas::{read_verified, validate_hash, ChunkStore, CHUNK_SIZE};

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Where the archive lives, and who may write to it.
///
/// Read from the environment because that is where every other S3 consumer in
/// the estate reads it from, under the names rclone and the AWS SDKs both
/// already use — one spelling, so a host configured for one is configured for
/// all of them.
#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    /// Key prefix inside the bucket. Chunks land at `{prefix}/{hash}`.
    pub prefix: String,
}

impl S3Config {
    /// Reads the environment, returning None when no endpoint is set — which is
    /// "this host has no archive", not an error. A vm that never archives must
    /// not fail to start because nobody configured one.
    pub fn from_env() -> Option<Self> {
        let endpoint = env_any(&["HANZO_VM_S3_ENDPOINT", "S3_ENDPOINT", "AWS_ENDPOINT_URL"])?;
        Some(S3Config {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket: env_any(&["HANZO_VM_S3_BUCKET", "S3_BUCKET"]).unwrap_or_else(|| "vm".into()),
            region: env_any(&["HANZO_VM_S3_REGION", "AWS_REGION"])
                .unwrap_or_else(|| "us-east-1".into()),
            access_key: env_any(&["HANZO_VM_S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID"])
                .unwrap_or_default(),
            secret_key: env_any(&["HANZO_VM_S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY"])
                .unwrap_or_default(),
            prefix: env_any(&["HANZO_VM_S3_PREFIX"])
                .map(|p| p.trim_matches('/').to_string())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "chunks".into()),
        })
    }
}

fn env_any(keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// One chunk store backed by an S3-compatible endpoint.
#[derive(Clone)]
pub struct S3ChunkStore {
    cfg: S3Config,
    agent: ureq::Agent,
}

impl S3ChunkStore {
    pub fn new(cfg: S3Config) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .timeout_connect(Some(Duration::from_secs(10)))
            .build()
            .into();
        S3ChunkStore { cfg, agent }
    }

    pub fn from_env() -> Option<Self> {
        S3Config::from_env().map(Self::new)
    }

    pub fn config(&self) -> &S3Config {
        &self.cfg
    }

    fn url(&self, hash: &str) -> String {
        format!(
            "{}/{}/{}/{}",
            self.cfg.endpoint, self.cfg.bucket, self.cfg.prefix, hash
        )
    }

    fn key(&self, hash: &str) -> String {
        format!("/{}/{}/{}", self.cfg.bucket, self.cfg.prefix, hash)
    }

    fn object_key(&self, rel_key: &str) -> String {
        let rel = rel_key.trim_start_matches('/');
        if self.cfg.prefix.is_empty() {
            format!("/{}/{}", self.cfg.bucket, rel)
        } else {
            format!("/{}/{}/{}", self.cfg.bucket, self.cfg.prefix, rel)
        }
    }

    fn object_url(&self, rel_key: &str) -> String {
        format!("{}{}", self.cfg.endpoint, self.object_key(rel_key))
    }

    /// SigV4 signing supporting optional extra headers (e.g. `if-none-match`).
    fn sign_with_headers(
        &self,
        method: &str,
        key: &str,
        payload_sha: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (date, stamp) = (ymd(now), iso8601(now));
        let host = self
            .cfg
            .endpoint
            .split("://")
            .nth(1)
            .unwrap_or(&self.cfg.endpoint)
            .to_string();

        let mut hdrs: Vec<(String, String)> = vec![
            ("host".into(), host),
            ("x-amz-content-sha256".into(), payload_sha.to_string()),
            ("x-amz-date".into(), stamp.clone()),
        ];
        for (k, v) in extra {
            hdrs.push((k.to_ascii_lowercase(), (*v).to_string()));
        }
        hdrs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut canonical_headers = String::new();
        let mut signed_names = Vec::with_capacity(hdrs.len());
        for (k, v) in &hdrs {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v.trim());
            canonical_headers.push('\n');
            signed_names.push(k.as_str());
        }
        let signed_headers = signed_names.join(";");

        let canonical =
            format!("{method}\n{key}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha}");
        let scope = format!("{date}/{}/s3/aws4_request", self.cfg.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );

        let mut k = hmac(
            format!("AWS4{}", self.cfg.secret_key).as_bytes(),
            date.as_bytes(),
        )?;
        k = hmac(&k, self.cfg.region.as_bytes())?;
        k = hmac(&k, b"s3")?;
        k = hmac(&k, b"aws4_request")?;
        let sig = hex(&hmac(&k, to_sign.as_bytes())?);

        let mut out: Vec<(String, String)> =
            hdrs.into_iter().filter(|(k, _)| k != "host").collect();
        out.push((
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
                self.cfg.access_key
            ),
        ));
        Ok(out)
    }

    fn sign(&self, method: &str, key: &str, payload_sha: &str) -> Result<Vec<(String, String)>> {
        self.sign_with_headers(method, key, payload_sha, &[])
    }

    /// Put an arbitrary object under `{prefix}/{rel_key}`.
    pub fn put_object(&self, rel_key: &str, data: &[u8]) -> Result<()> {
        let payload = hex(&Sha256::digest(data));
        let mut req = self.agent.put(&self.object_url(rel_key));
        for (k, v) in self.sign("PUT", &self.object_key(rel_key), &payload)? {
            req = req.header(&k, &v);
        }
        match req.send(data) {
            Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(()),
            Ok(resp) => bail!("unexpected S3 PUT {rel_key} status {}", resp.status()),
            Err(e) => bail!("s3 put {rel_key}: {e}"),
        }
    }

    /// Atomically create an object only if it does not exist (`If-None-Match: *`).
    /// Returns `Ok(true)` if created, `Ok(false)` on 412 PreconditionFailed, or `Err` on transport/auth failure.
    pub fn put_object_if_absent(&self, rel_key: &str, data: &[u8]) -> Result<bool> {
        let payload = hex(&Sha256::digest(data));
        let mut req = self.agent.put(&self.object_url(rel_key));
        for (k, v) in self.sign_with_headers(
            "PUT",
            &self.object_key(rel_key),
            &payload,
            &[("if-none-match", "*")],
        )? {
            req = req.header(&k, &v);
        }
        match req.send(data) {
            Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(true),
            Ok(resp) if resp.status().as_u16() == 412 => Ok(false),
            Ok(resp) => bail!(
                "unexpected S3 conditional PUT {rel_key} status {}",
                resp.status()
            ),
            Err(ureq::Error::StatusCode(412)) => Ok(false),
            Err(e) => bail!("s3 conditional put {rel_key}: {e}"),
        }
    }

    /// Fetch an arbitrary object under `{prefix}/{rel_key}`. Returns `Ok(None)` on 404.
    pub fn get_object(&self, rel_key: &str) -> Result<Option<Vec<u8>>> {
        let mut req = self.agent.get(&self.object_url(rel_key));
        for (k, v) in self.sign("GET", &self.object_key(rel_key), EMPTY_SHA256)? {
            req = req.header(&k, &v);
        }
        match req.call() {
            Ok(mut resp) => {
                anyhow::ensure!(
                    resp.status().as_u16() == 200,
                    "unexpected S3 GET {rel_key} status {}",
                    resp.status()
                );
                let bytes = resp
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024 * 1024)
                    .read_to_vec()
                    .with_context(|| format!("s3 get {rel_key}: read body"))?;
                Ok(Some(bytes))
            }
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => bail!("s3 get {rel_key}: {e}"),
        }
    }

    /// Delete an object under `{prefix}/{rel_key}`. Treats 404 as already deleted.
    pub fn delete_object(&self, rel_key: &str) -> Result<()> {
        let mut req = self.agent.delete(&self.object_url(rel_key));
        for (k, v) in self.sign("DELETE", &self.object_key(rel_key), EMPTY_SHA256)? {
            req = req.header(&k, &v);
        }
        match req.call() {
            Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(()),
            Ok(resp) => bail!("unexpected S3 DELETE {rel_key} status {}", resp.status()),
            Err(ureq::Error::StatusCode(404)) => Ok(()),
            Err(e) => bail!("s3 delete {rel_key}: {e}"),
        }
    }
}

impl ChunkStore for S3ChunkStore {
    fn put(&self, data: &[u8]) -> Result<String> {
        anyhow::ensure!((1..=CHUNK_SIZE).contains(&data.len()), "invalid chunk size");
        let hash = blake3::hash(data).to_hex().to_string();
        let payload = hex(&Sha256::digest(data));
        let mut req = self.agent.put(&self.url(&hash));
        for (k, v) in self.sign("PUT", &self.key(&hash), &payload)? {
            req = req.header(&k, &v);
        }
        match req.send(data) {
            Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(hash),
            Ok(resp) => bail!("unexpected S3 PUT status {}", resp.status()),
            Err(e) => bail!("s3 put {hash}: {e}"),
        }
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        validate_hash(hash)?;
        let mut req = self.agent.get(&self.url(hash));
        for (k, v) in self.sign("GET", &self.key(hash), EMPTY_SHA256)? {
            req = req.header(&k, &v);
        }
        match req.call() {
            Ok(resp) => {
                anyhow::ensure!(
                    resp.status().as_u16() == 200,
                    "unexpected S3 GET status {}",
                    resp.status()
                );
                read_verified(resp.into_body().into_reader(), hash)
                    .context("s3 get: verify chunk")
                    .map(Some)
            }
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => bail!("s3 get {hash}: {e}"),
        }
    }
}

/// Local first, remote behind it.
///
/// Cache verified downloads locally. Changed chunks require a successful
/// archive acknowledgement only in required mode.
pub struct Tiered {
    near: Box<dyn ChunkStore>,
    far: Box<dyn ChunkStore>,
    require_archive: bool,
}

impl Tiered {
    pub fn new(near: Box<dyn ChunkStore>, far: Box<dyn ChunkStore>) -> Self {
        Tiered {
            near,
            far,
            require_archive: false,
        }
    }

    /// Require archive acknowledgement for newly written chunks. This does
    /// not copy the backing file or make a local checkpoint portable.
    pub fn required(near: Box<dyn ChunkStore>, far: Box<dyn ChunkStore>) -> Self {
        Tiered {
            near,
            far,
            require_archive: true,
        }
    }
}

impl ChunkStore for Tiered {
    fn put(&self, data: &[u8]) -> Result<String> {
        let hash = self.near.put(data)?;
        let archived = self.far.put(data).and_then(|remote| {
            anyhow::ensure!(
                remote == hash,
                "archive returned the wrong hash for chunk {hash}"
            );
            Ok(())
        });
        if self.require_archive {
            archived.context("required chunk archive write failed")?;
        } else if let Err(e) = archived {
            tracing::warn!(%hash, error = %e, "chunk stored locally only");
        }
        Ok(hash)
    }

    fn cache(&self, data: &[u8]) -> Result<String> {
        // The original backing file still owns these bytes. A guest read
        // should not wait for a synchronous S3 PUT.
        self.near.cache(data)
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        if let Some(d) = self.near.get(hash)? {
            return Ok(Some(d));
        }
        match self.far.get(hash)? {
            Some(d) => {
                // Populate on the way past, so this is the only time this chunk
                // costs the network.
                if let Err(e) = self.near.cache(&d) {
                    tracing::warn!(%hash, error = %e, "chunk fetched but not cached locally");
                }
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }
}

fn hmac(key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let mut m = HmacSha256::new_from_slice(key).context("hmac key")?;
    m.update(msg);
    Ok(m.finalize().into_bytes().to_vec())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// YYYYMMDD and ISO8601-basic, from a unix second. Written here rather than
/// pulled from a date crate because SigV4 needs exactly these two shapes and
/// nothing else in this crate needs a calendar.
fn ymd(secs: u64) -> String {
    let (y, m, d) = civil(secs / 86_400);
    format!("{y:04}{m:02}{d:02}")
}

fn iso8601(secs: u64) -> String {
    let (y, m, d) = civil(secs / 86_400);
    let t = secs % 86_400;
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        t / 3600,
        (t % 3600) / 60,
        t % 60
    )
}

/// Days since the epoch to a civil date. Howard Hinnant's algorithm.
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

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingArchive(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl ChunkStore for FailingArchive {
        fn put(&self, data: &[u8]) -> Result<String> {
            anyhow::ensure!(
                !self.0.load(std::sync::atomic::Ordering::Relaxed),
                "offline"
            );
            Ok(blake3::hash(data).to_hex().to_string())
        }

        fn get(&self, _: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    #[test]
    fn required_archive_failure_keeps_all_writes_for_retry() {
        use crate::{CasBackend, ChunkIndex, LocalChunkStore};
        let tmp = tempfile::tempdir().unwrap();
        let local = || Box::new(LocalChunkStore::open(tmp.path().to_str().unwrap()).unwrap());
        let down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let remote = || Box::new(FailingArchive(down.clone()));
        assert!(Tiered::new(local(), remote()).put(b"best effort").is_ok());
        let tier = Tiered::required(local(), remote());
        assert!(tier.cache(b"backing").is_ok());
        assert!(tier.put(b"dirty").is_err());
        let index = ChunkIndex::new((2 * CHUNK_SIZE) as u64);
        let backend = CasBackend::new(Box::new(tier), index);
        let offset = (CHUNK_SIZE - 1) as u64;
        backend.write(offset, b"xy").unwrap();
        let path = tmp.path().join("checkpoint.idx");
        assert!(backend.save_index(path.to_str().unwrap()).is_err());
        assert!(!path.exists());
        down.store(false, std::sync::atomic::Ordering::Relaxed);
        backend.save_index(path.to_str().unwrap()).unwrap();
        let saved = ChunkIndex::load(path.to_str().unwrap()).unwrap();
        let restored = CasBackend::new(local(), saved);
        let mut buf = [0; 2];
        restored.read(offset, &mut buf).unwrap();
        assert_eq!(&buf, b"xy");
    }

    #[test]
    fn civil_dates_round_trip_known_days() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_000), (2022, 1, 8));
        assert_eq!(ymd(1_700_000_000), "20231114");
        assert_eq!(iso8601(1_700_000_000), "20231114T221320Z");
    }

    #[test]
    fn no_endpoint_means_no_archive_rather_than_an_error() {
        for k in ["HANZO_VM_S3_ENDPOINT", "S3_ENDPOINT", "AWS_ENDPOINT_URL"] {
            std::env::remove_var(k);
        }
        assert!(S3Config::from_env().is_none());
    }
}
