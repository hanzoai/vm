//! Optional content-addressed archive for changed disk chunks.
//! The backing file, index and parent chain remain host-local.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::cas::{read_verified, validate_hash, ChunkStore, CHUNK_SIZE};

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_S3_ATTEMPTS: usize = 4;
const INITIAL_RETRY_BACKOFF_MS: u64 = 100;

/// Metadata for one object returned by `S3ChunkStore::list_objects`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3ObjectInfo {
    /// Key relative to `S3Config::prefix` (without leading slash).
    pub rel_key: String,
    pub size: u64,
    pub last_modified_unix_secs: Option<u64>,
}

fn is_transient_ureq(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::StatusCode(code) => *code == 429 || (500..=599).contains(code),
        ureq::Error::Timeout(_)
        | ureq::Error::Io(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed => true,
        _ => false,
    }
}

fn is_transient_status(code: u16) -> bool {
    code == 429 || (500..=599).contains(&code)
}

fn retry_s3<T, F>(mut op: F) -> Result<T>
where
    F: FnMut() -> std::result::Result<T, (anyhow::Error, bool)>,
{
    let mut attempt = 1usize;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err((err, retryable)) => {
                if !retryable || attempt >= MAX_S3_ATTEMPTS {
                    return Err(err);
                }
                let shift = (attempt - 1).min(4) as u32;
                let delay = Duration::from_millis(INITIAL_RETRY_BACKOFF_MS << shift);
                std::thread::sleep(delay);
                attempt += 1;
            }
        }
    }
}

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

    /// SigV4 signing supporting optional canonical query string and extra headers.
    fn sign_with_query_and_headers(
        &self,
        method: &str,
        key: &str,
        canonical_query: &str,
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

        let canonical = format!(
            "{method}\n{key}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha}"
        );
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

    /// SigV4 signing supporting optional extra headers (e.g. `if-none-match`).
    fn sign_with_headers(
        &self,
        method: &str,
        key: &str,
        payload_sha: &str,
        extra: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>> {
        self.sign_with_query_and_headers(method, key, "", payload_sha, extra)
    }

    fn sign(&self, method: &str, key: &str, payload_sha: &str) -> Result<Vec<(String, String)>> {
        self.sign_with_headers(method, key, payload_sha, &[])
    }

    /// Put an arbitrary object under `{prefix}/{rel_key}` with transient retry.
    pub fn put_object(&self, rel_key: &str, data: &[u8]) -> Result<()> {
        let payload = hex(&Sha256::digest(data));
        retry_s3(|| {
            let hdrs = self
                .sign("PUT", &self.object_key(rel_key), &payload)
                .map_err(|e| (e, false))?;
            let mut req = self.agent.put(&self.object_url(rel_key));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.send(data) {
                Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(()),
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    Err((
                        anyhow::anyhow!("unexpected S3 PUT {rel_key} status {code}"),
                        is_transient_status(code),
                    ))
                }
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((anyhow::anyhow!("s3 put {rel_key}: {e}"), retryable))
                }
            }
        })
    }

    /// Atomically create an object only if it does not exist (`If-None-Match: *`).
    /// Returns `Ok(true)` if created, `Ok(false)` on 412 PreconditionFailed, or `Err` on transport/auth failure.
    ///
    /// A failed attempt may still have stored the object, so a 412 on a retry can be
    /// our own write. The stored bytes decide: callers that need a single winner must
    /// send bytes no other writer sends.
    pub fn put_object_if_absent(&self, rel_key: &str, data: &[u8]) -> Result<bool> {
        let payload = hex(&Sha256::digest(data));
        let mut attempts = 0usize;
        let created = retry_s3(|| {
            attempts += 1;
            let hdrs = self
                .sign_with_headers(
                    "PUT",
                    &self.object_key(rel_key),
                    &payload,
                    &[("if-none-match", "*")],
                )
                .map_err(|e| (e, false))?;
            let mut req = self.agent.put(&self.object_url(rel_key));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.send(data) {
                Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(true),
                Ok(resp) if resp.status().as_u16() == 412 => Ok(false),
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    Err((
                        anyhow::anyhow!("unexpected S3 conditional PUT {rel_key} status {code}"),
                        is_transient_status(code),
                    ))
                }
                Err(ureq::Error::StatusCode(412)) => Ok(false),
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((
                        anyhow::anyhow!("s3 conditional put {rel_key}: {e}"),
                        retryable,
                    ))
                }
            }
        })?;
        if created || attempts == 1 {
            return Ok(created);
        }
        Ok(self.get_object(rel_key)?.as_deref() == Some(data))
    }

    /// Fetch an arbitrary object under `{prefix}/{rel_key}`. Returns `Ok(None)` on 404.
    pub fn get_object(&self, rel_key: &str) -> Result<Option<Vec<u8>>> {
        retry_s3(|| {
            let hdrs = self
                .sign("GET", &self.object_key(rel_key), EMPTY_SHA256)
                .map_err(|e| (e, false))?;
            let mut req = self.agent.get(&self.object_url(rel_key));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.call() {
                Ok(mut resp) => {
                    let code = resp.status().as_u16();
                    if code != 200 {
                        return Err((
                            anyhow::anyhow!("unexpected S3 GET {rel_key} status {code}"),
                            is_transient_status(code),
                        ));
                    }
                    let bytes = resp
                        .body_mut()
                        .with_config()
                        .limit(64 * 1024 * 1024)
                        .read_to_vec()
                        .with_context(|| format!("s3 get {rel_key}: read body"))
                        .map_err(|e| (e, true))?;
                    Ok(Some(bytes))
                }
                Err(ureq::Error::StatusCode(404)) => Ok(None),
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((anyhow::anyhow!("s3 get {rel_key}: {e}"), retryable))
                }
            }
        })
    }

    /// Delete an object under `{prefix}/{rel_key}`. Treats 404 as already deleted.
    pub fn delete_object(&self, rel_key: &str) -> Result<()> {
        retry_s3(|| {
            let hdrs = self
                .sign("DELETE", &self.object_key(rel_key), EMPTY_SHA256)
                .map_err(|e| (e, false))?;
            let mut req = self.agent.delete(&self.object_url(rel_key));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.call() {
                Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(()),
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    Err((
                        anyhow::anyhow!("unexpected S3 DELETE {rel_key} status {code}"),
                        is_transient_status(code),
                    ))
                }
                Err(ureq::Error::StatusCode(404)) => Ok(()),
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((anyhow::anyhow!("s3 delete {rel_key}: {e}"), retryable))
                }
            }
        })
    }

    /// List objects under `{prefix}/{sub_prefix}` via S3 ListObjectsV2 pagination.
    pub fn list_objects(&self, sub_prefix: &str) -> Result<Vec<S3ObjectInfo>> {
        let base_prefix = if self.cfg.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.cfg.prefix)
        };
        let full_prefix = format!("{base_prefix}{}", sub_prefix.trim_start_matches('/'));
        let bucket_path = format!("/{}", self.cfg.bucket);
        let mut out = Vec::new();
        let mut token: Option<String> = None;

        loop {
            let mut params: Vec<(&str, String)> = vec![("list-type", "2".to_string())];
            if let Some(ref tok) = token {
                params.push(("continuation-token", tok.clone()));
            }
            if !full_prefix.is_empty() {
                params.push(("prefix", full_prefix.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));
            let canonical_query = params
                .iter()
                .map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let url = format!("{}{bucket_path}?{canonical_query}", self.cfg.endpoint);

            let xml = retry_s3(|| {
                let hdrs = self
                    .sign_with_query_and_headers(
                        "GET",
                        &bucket_path,
                        &canonical_query,
                        EMPTY_SHA256,
                        &[],
                    )
                    .map_err(|e| (e, false))?;
                let mut req = self.agent.get(&url);
                for (k, v) in hdrs {
                    req = req.header(&k, &v);
                }
                match req.call() {
                    Ok(mut resp) => {
                        let code = resp.status().as_u16();
                        if code != 200 {
                            return Err((
                                anyhow::anyhow!("unexpected S3 ListObjectsV2 status {code}"),
                                is_transient_status(code),
                            ));
                        }
                        let body = resp
                            .body_mut()
                            .with_config()
                            .limit(32 * 1024 * 1024)
                            .read_to_string()
                            .context("s3 list: read body")
                            .map_err(|e| (e, true))?;
                        Ok(body)
                    }
                    Err(e) => {
                        let retryable = is_transient_ureq(&e);
                        Err((anyhow::anyhow!("s3 list: {e}"), retryable))
                    }
                }
            })?;

            let (page, next) = parse_list_v2_xml(&xml, &base_prefix);
            out.extend(page);
            match next {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
        }
        Ok(out)
    }
}

impl ChunkStore for S3ChunkStore {
    fn put(&self, data: &[u8]) -> Result<String> {
        anyhow::ensure!((1..=CHUNK_SIZE).contains(&data.len()), "invalid chunk size");
        let hash = blake3::hash(data).to_hex().to_string();
        let payload = hex(&Sha256::digest(data));
        retry_s3(|| {
            let hdrs = self
                .sign("PUT", &self.key(&hash), &payload)
                .map_err(|e| (e, false))?;
            let mut req = self.agent.put(&self.url(&hash));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.send(data) {
                Ok(resp) if (200..300).contains(&resp.status().as_u16()) => Ok(hash.clone()),
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    Err((
                        anyhow::anyhow!("unexpected S3 PUT status {code}"),
                        is_transient_status(code),
                    ))
                }
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((anyhow::anyhow!("s3 put {hash}: {e}"), retryable))
                }
            }
        })
    }

    fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        validate_hash(hash)?;
        retry_s3(|| {
            let hdrs = self
                .sign("GET", &self.key(hash), EMPTY_SHA256)
                .map_err(|e| (e, false))?;
            let mut req = self.agent.get(&self.url(hash));
            for (k, v) in hdrs {
                req = req.header(&k, &v);
            }
            match req.call() {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if code != 200 {
                        return Err((
                            anyhow::anyhow!("unexpected S3 GET status {code}"),
                            is_transient_status(code),
                        ));
                    }
                    read_verified(resp.into_body().into_reader(), hash)
                        .context("s3 get: verify chunk")
                        .map(Some)
                        .map_err(|e| (e, false))
                }
                Err(ureq::Error::StatusCode(404)) => Ok(None),
                Err(e) => {
                    let retryable = is_transient_ureq(&e);
                    Err((anyhow::anyhow!("s3 get {hash}: {e}"), retryable))
                }
            }
        })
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

/// Inverse of `civil`: days since 1970-01-01 from a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    // Expect "YYYY-MM-DDTHH:MM:SS..." ending in 'Z'
    let s = s.trim();
    if s.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let mo: u32 = s[5..7].parse().ok()?;
    let d: u32 = s[8..10].parse().ok()?;
    let h: u64 = s[11..13].parse().ok()?;
    let mi: u64 = s[14..16].parse().ok()?;
    let sec: u64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + h * 3600 + mi * 60 + sec)
}

fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_list_v2_xml(xml: &str, base_prefix: &str) -> (Vec<S3ObjectInfo>, Option<String>) {
    let mut items = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        rest = &rest[start + "<Contents>".len()..];
        let Some(end) = rest.find("</Contents>") else {
            break;
        };
        let block = &rest[..end];
        rest = &rest[end + "</Contents>".len()..];
        if let Some(raw_key) = xml_tag(block, "Key") {
            let key = xml_unescape(raw_key);
            let rel = key.strip_prefix(base_prefix).unwrap_or(&key).to_string();
            let size = xml_tag(block, "Size")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let last_modified_unix_secs =
                xml_tag(block, "LastModified").and_then(parse_rfc3339_utc);
            items.push(S3ObjectInfo {
                rel_key: rel,
                size,
                last_modified_unix_secs,
            });
        }
    }
    let truncated = xml_tag(xml, "IsTruncated").is_some_and(|v| v.trim() == "true");
    let next = if truncated {
        xml_tag(xml, "NextContinuationToken").map(xml_unescape)
    } else {
        None
    };
    (items, next)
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
        assert_eq!(
            parse_rfc3339_utc("2023-11-14T22:13:20.123Z"),
            Some(1_700_000_000)
        );
    }

    #[test]
    fn list_v2_xml_parses_objects_and_pagination_token() {
        let xml = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok%2B1</NextContinuationToken><Contents><Key>chunks/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Key><LastModified>2026-12-26T12:00:00.000Z</LastModified><Size>65536</Size></Contents></ListBucketResult>"#;
        let (objs, next) = parse_list_v2_xml(xml, "chunks/");
        assert_eq!(objs.len(), 1);
        assert_eq!(objs[0].rel_key, "a".repeat(64));
        assert_eq!(objs[0].size, 65536);
        assert!(objs[0].last_modified_unix_secs.is_some());
        assert_eq!(next.as_deref(), Some("tok%2B1"));
    }

    #[test]
    fn no_endpoint_means_no_archive_rather_than_an_error() {
        for k in ["HANZO_VM_S3_ENDPOINT", "S3_ENDPOINT", "AWS_ENDPOINT_URL"] {
            std::env::remove_var(k);
        }
        assert!(S3Config::from_env().is_none());
    }
}
