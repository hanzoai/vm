//! HTTP/TLS transport and `WWW-Authenticate` Bearer/Basic token exchange for OCI Registry v2.
//!
//! Legacy clients use `https://` (`MLKEM1024` preferred + WebPKI roots +
//! `/etc/hanzo/pq-zap-tls/ca.crt` / `HANZO_PQ_CA_CERT`), handles `401 Unauthorized`
//! Bearer token exchange with optional [`CriAuthConfig`] credentials, and streams
//! layer blobs directly to disk while verifying SHA-256 digests.
//! The opt-in Cloud pull uses a separate PQ-only client, no mirrors or exchange.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider};

use crate::cri::oci::PullControl;
use crate::cri::types::CriAuthConfig;

pub(crate) mod cloud;

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_RECV_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_GLOBAL_TIMEOUT: Duration = Duration::from_secs(300);
/// What a transfer must gain within one budget to be given another.
const LEAST_GAIN: u64 = 1024 * 1024;
const DEFAULT_HANZO_PQ_CA_CERT: &str = "/etc/hanzo/pq-zap-tls/ca.crt";

#[cfg(test)]
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host.split(':').next().unwrap_or(host));
    matches!(bare, "127.0.0.1" | "localhost" | "::1")
}

pub(crate) fn ensure_allowed_oci_url(url: &str) -> Result<()> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        ensure!(
            !host.is_empty(),
            "invalid OCI registry URL '{url}': missing host"
        );
        return Ok(());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        #[cfg(test)]
        if !host.is_empty() && is_loopback_host(host) {
            return Ok(());
        }
        let _ = host;
        bail!(
            "plaintext http:// OCI registry URL '{url}' is forbidden; https:// Pure-PQ TLS 1.3 is required"
        );
    }
    bail!(
        "unsupported OCI registry URL '{url}'; https:// Pure-PQ TLS 1.3 is required"
    )
}

fn oci_https_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let mut groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
        for &g in rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS {
            if g.name() != rustls::NamedGroup::MLKEM1024 {
                groups.push(g);
            }
        }
        provider.kx_groups = groups;
        Arc::new(provider)
    }))
}

pub(crate) fn build_http_agent() -> Result<ureq::Agent> {
    let certs = load_trust_root_certs();
    let root_certs = if certs.is_empty() {
        RootCerts::WebPki
    } else {
        RootCerts::new_with_certs(&certs)
    };
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(oci_https_crypto_provider())
        .root_certs(root_certs)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_connect(Some(DEFAULT_CONNECT_TIMEOUT))
        .timeout_recv_response(Some(DEFAULT_RECV_RESPONSE_TIMEOUT))
        .timeout_global(Some(DEFAULT_GLOBAL_TIMEOUT))
        .max_idle_connections_per_host(8)
        .build();
    Ok(config.new_agent())
}

pub(crate) fn build_https_strict_agent(
    connect_timeout: Duration,
    global_timeout: Duration,
) -> Result<ureq::Agent> {
    let certs = load_trust_root_certs();
    let root_certs = if certs.is_empty() {
        RootCerts::WebPki
    } else {
        RootCerts::new_with_certs(&certs)
    };
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(oci_https_crypto_provider())
        .root_certs(root_certs)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(connect_timeout))
        .timeout_global(Some(global_timeout))
        .build();
    Ok(config.new_agent())
}

fn load_trust_root_certs() -> Vec<Certificate<'static>> {
    let mut certs = Vec::new();
    let mut sys_candidates: Vec<PathBuf> = Vec::new();
    if let Ok(env_ca) = std::env::var("SSL_CERT_FILE") {
        if !env_ca.trim().is_empty() {
            sys_candidates.push(PathBuf::from(env_ca));
        }
    }
    sys_candidates.extend([
        PathBuf::from("/etc/ssl/certs/ca-certificates.crt"),
        PathBuf::from("/etc/pki/tls/certs/ca-bundle.crt"),
        PathBuf::from("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
        PathBuf::from("/etc/ssl/ca-bundle.pem"),
        PathBuf::from("/etc/ssl/cert.pem"),
    ]);
    for path in sys_candidates {
        if path.is_file() {
            let before = certs.len();
            append_pem_certs_from_path(&path, &mut certs);
            if certs.len() > before {
                break;
            }
        }
    }

    let mut extra_candidates: Vec<PathBuf> = Vec::new();
    let pq_ca = std::env::var("HANZO_PQ_CA_CERT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_HANZO_PQ_CA_CERT));
    extra_candidates.push(pq_ca);
    extra_candidates.push(PathBuf::from(DEFAULT_HANZO_PQ_CA_CERT));
    if let Ok(env_ca) = std::env::var("HANZO_OCI_CA_PATH") {
        if !env_ca.trim().is_empty() {
            extra_candidates.push(PathBuf::from(env_ca));
        }
    }
    extra_candidates.extend([
        PathBuf::from("/etc/ssl/hanzo-pq-ca"),
        PathBuf::from("/etc/ssl/hanzo-pq-ca.crt"),
        PathBuf::from("/etc/ssl/hanzo-pq-ca.pem"),
    ]);
    for path in extra_candidates {
        append_pem_certs_from_path(&path, &mut certs);
    }
    certs
}

fn append_pem_certs_from_path(path: &Path, out: &mut Vec<Certificate<'static>>) {
    if path.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    append_pem_certs_from_file(&p, out);
                }
            }
        }
    } else if path.is_file() {
        append_pem_certs_from_file(path, out);
    }
}

fn append_pem_certs_from_file(path: &Path, out: &mut Vec<Certificate<'static>>) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    for item in ureq::tls::parse_pem(&bytes) {
        if let Ok(PemItem::Certificate(cert)) = item {
            if !out.iter().any(|existing| existing.der() == cert.der()) {
                out.push(cert.to_owned());
            }
        }
    }
}

pub(crate) fn initial_bearer_token(auth: Option<&CriAuthConfig>) -> Option<String> {
    let a = auth?;
    if !a.registry_token.is_empty() {
        return Some(a.registry_token.clone());
    }
    if !a.identity_token.is_empty() && a.username.is_empty() && a.password.is_empty() {
        return Some(a.identity_token.clone());
    }
    None
}

pub(crate) fn basic_auth_header(auth: Option<&CriAuthConfig>) -> Option<String> {
    let a = auth?;
    if !a.auth.trim().is_empty() {
        return Some(format!("Basic {}", a.auth.trim()));
    }
    if !a.username.is_empty() || !a.password.is_empty() {
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", a.username, a.password));
        return Some(format!("Basic {encoded}"));
    }
    None
}

// Keep the verified layers already unpacked when a registry gateway fails.
// Back off for 1, 2, 4 and 8 seconds, respecting longer Retry-After values.
// An unsupported date or a delay beyond our deadline leaves retry to kubelet.
fn retry_delay(attempt: u32, retry_after: Option<&str>) -> Option<Duration> {
    if attempt >= 4 {
        return None;
    }
    let seconds = retry_after.unwrap_or("0").trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(seconds.max(1 << attempt)))
}

fn gateway_failure(status: u16) -> bool {
    matches!(status, 502..=504 | 524)
}

fn disconnected(err: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        err.kind(),
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe
    )
}

fn timed_out(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::TimedOut
        || err
            .get_ref()
            .and_then(|e| e.downcast_ref::<ureq::Error>())
            .is_some_and(|e| matches!(e, ureq::Error::Timeout(_)))
}

// Where a 206 response starts: `bytes 512-1023/1024` is 512.
fn range_start(header: Option<&str>) -> Option<u64> {
    header?
        .trim()
        .strip_prefix("bytes ")?
        .split_once('-')?
        .0
        .parse()
        .ok()
}

// One budget per object, shared by headers, authentication and the stream. A blob that
// is still arriving when it ends is given another, and resumes.
struct Retries {
    started: Instant,
    attempt: u32,
    ctrl: PullControl,
}

impl Retries {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_control(PullControl::default_uncancelled())
    }

    fn with_control(ctrl: PullControl) -> Self {
        Self {
            started: Instant::now(),
            attempt: 0,
            ctrl,
        }
    }

    fn remaining(&self) -> Duration {
        DEFAULT_GLOBAL_TIMEOUT
            .saturating_sub(self.started.elapsed())
            .min(self.ctrl.remaining())
    }

    fn next(&mut self, after: Option<&str>) -> Option<Duration> {
        if self.ctrl.is_cancelled() {
            return None;
        }
        let delay = retry_delay(self.attempt, after)?;
        if delay >= self.remaining() {
            return None;
        }
        self.attempt += 1;
        Some(delay)
    }

    fn sleep(&self, delay: Duration) -> Result<()> {
        self.ctrl.sleep(delay)
    }

    fn get(
        &mut self,
        request: impl Fn(Duration) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        loop {
            self.ctrl.check()?;
            let remaining = self.remaining();
            ensure!(!remaining.is_zero(), "OCI registry GET timed out");
            let result = request(remaining);
            let delay = match &result {
                Ok(resp) if gateway_failure(resp.status().as_u16()) => self.next(
                    resp.headers()
                        .get("retry-after")
                        .and_then(|h| h.to_str().ok()),
                ),
                Err(ureq::Error::Io(e)) if disconnected(e) => self.next(None),
                _ => None,
            };
            let Some(delay) = delay else {
                return Ok(result?);
            };
            drop(result);
            self.sleep(delay)?;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn get_with_auth_retry(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    from: u64,
    auth: Option<&CriAuthConfig>,
    bearer_token: &mut Option<String>,
    mirror_base: Option<&str>,
    retries: &mut Retries,
) -> Result<ureq::http::Response<ureq::Body>> {
    ensure_allowed_oci_url(url)?;
    if let Some(a) = auth.filter(|a| cloud::marked(a)) {
        ensure!(
            mirror_base.is_none() && !a.registry_token.is_empty(),
            "Cloud OCI forbids mirror authentication"
        );
        return cloud::get(agent, url, accept, from, a);
    }
    let send = |retries: &mut Retries, token: Option<&str>, basic: Option<&str>| {
        retries
            .get(|remaining| {
                let mut req = agent
                    .get(url)
                    .config()
                    .timeout_global(Some(remaining))
                    .build();
                if !accept.is_empty() {
                    req = req.header("Accept", accept);
                }
                if from > 0 {
                    req = req.header("Range", &format!("bytes={from}-"));
                }
                if let Some(t) = token {
                    req = req.header("Authorization", &format!("Bearer {t}"));
                } else if let Some(b) = basic {
                    req = req.header("Authorization", b);
                }
                req.call()
            })
            .with_context(|| format!("HTTP GET {url}"))
    };

    let resp = send(retries, bearer_token.as_deref(), None)?;
    if resp.status().as_u16() != 401 {
        return Ok(resp);
    }

    let www_auth = resp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    drop(resp);

    let challenge = parse_www_authenticate(&www_auth)
        .with_context(|| format!("401 Unauthorized on {url} (WWW-Authenticate: '{www_auth}')"))?;

    match challenge.scheme.as_str() {
        "bearer" => {
            let token = exchange_bearer_token(agent, &challenge, auth, mirror_base, retries)?;
            *bearer_token = Some(token.clone());
            send(retries, Some(&token), None)
        }
        "basic" => {
            let basic = basic_auth_header(auth).ok_or_else(|| {
                anyhow::anyhow!("registry {url} requires Basic auth but no CriAuthConfig provided")
            })?;
            send(retries, None, Some(&basic))
        }
        other => bail!("unsupported registry auth scheme '{other}' on {url}"),
    }
}

pub(crate) fn fetch_json_bytes(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    auth: Option<&CriAuthConfig>,
    bearer_token: &mut Option<String>,
    mirror_base: Option<&str>,
    ctrl: &PullControl,
) -> Result<(Vec<u8>, String, String)> {
    ctrl.check()?;
    let resp = get_with_auth_retry(
        agent,
        url,
        accept,
        0,
        auth,
        bearer_token,
        mirror_base,
        &mut Retries::with_control(ctrl.clone()),
    )?;
    let status = resp.status().as_u16();
    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = resp
        .into_body()
        .with_config()
        .limit(MAX_MANIFEST_BYTES)
        .read_to_vec()
        .with_context(|| format!("reading response body from {url}"))?;
    ensure!(
        (200..300).contains(&status),
        "OCI registry GET {url} failed with HTTP {status}: {}",
        String::from_utf8_lossy(&bytes[..bytes.len().min(512)])
    );
    let digest = if header_digest.starts_with("sha256:") {
        header_digest
    } else {
        format!("sha256:{:x}", Sha256::digest(&bytes))
    };
    Ok((bytes, digest, content_type))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn download_and_verify_blob(
    agent: &ureq::Agent,
    url: &str,
    expected_digest: &str,
    dest_file: &Path,
    auth: Option<&CriAuthConfig>,
    bearer_token: &mut Option<String>,
    mirror_base: Option<&str>,
    ctrl: &PullControl,
) -> Result<u64> {
    let mut retries = Retries::with_control(ctrl.clone());
    let mut out = File::create(dest_file)
        .with_context(|| format!("creating temp blob {}", dest_file.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    'download: loop {
        ctrl.check()?;
        let resp = get_with_auth_retry(
            agent,
            url,
            "",
            total,
            auth,
            bearer_token,
            mirror_base,
            &mut retries,
        )?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let snippet = resp
                .into_body()
                .with_config()
                .limit(4096)
                .read_to_string()
                .unwrap_or_default();
            bail!("OCI blob GET {url} failed with HTTP {status}: {snippet}");
        }

        // A registry may ignore Range and send the whole blob with HTTP 200: start over,
        // within the budget there is.
        let restarted = total > 0 && status != 206;
        if restarted {
            out.set_len(0)?;
            out.rewind()?;
            hasher = Sha256::new();
            total = 0;
        } else if status == 206 {
            let start = range_start(
                resp.headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok()),
            );
            ensure!(
                start == Some(total),
                "OCI blob GET {url} resumed at {start:?}, not {total}"
            );
        }

        let from = total;
        let length = resp.body().content_length().map(|n| from + n);
        let mut reader = resp.into_body().into_reader();
        loop {
            ctrl.check()?;
            let read = match reader.read(&mut buf) {
                Ok(0) if length.is_some_and(|len| total < len) => {
                    Err(std::io::ErrorKind::UnexpectedEof.into())
                }
                other => other,
            };
            if let Err(e) = &read {
                let (cut, late) = (disconnected(e), timed_out(e));
                if (cut || late) && !restarted && total - from >= LEAST_GAIN {
                    retries = Retries::with_control(ctrl.clone());
                    continue 'download;
                }
                if let Some(delay) = cut.then(|| retries.next(None)).flatten() {
                    drop(reader);
                    retries.sleep(delay)?;
                    continue 'download;
                }
            }
            let n = read?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        out.flush()?;

        let actual = format!("sha256:{:x}", hasher.finalize());
        ensure!(
            actual == expected_digest,
            "OCI layer blob digest mismatch: expected {expected_digest}, got {actual}"
        );
        return Ok(total);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthChallenge {
    pub(crate) scheme: String,
    pub(crate) params: BTreeMap<String, String>,
}

pub(crate) fn parse_www_authenticate(header: &str) -> Result<AuthChallenge> {
    let trimmed = header.trim();
    ensure!(!trimmed.is_empty(), "missing WWW-Authenticate header");
    let (scheme, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((s, r)) => (s.to_ascii_lowercase(), r.trim()),
        None => (trimmed.to_ascii_lowercase(), ""),
    };

    let mut params = BTreeMap::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    s.push(bytes[i] as char);
                    i += 1;
                }
            }
            s
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[val_start..i].trim().to_string()
        };
        if !key.is_empty() {
            params.insert(key, val);
        }
    }

    Ok(AuthChallenge { scheme, params })
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// Rewrite a `WWW-Authenticate` Bearer `realm` origin to `mirror_base`, preserving
/// path and query parameters so token exchange stays local to the mirror endpoint.
pub fn rewrite_realm_for_mirror(realm: &str, mirror_base: &str) -> Option<String> {
    let base = mirror_base.trim().trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let realm = realm.trim();
    let (_, rest) = realm.split_once("://")?;
    let (host, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if host.is_empty() {
        return None;
    }
    Some(format!("{base}{suffix}"))
}

fn build_bearer_token_request(
    agent: &ureq::Agent,
    token_url: &str,
    challenge: &AuthChallenge,
    basic_auth: Option<&str>,
    remaining: Duration,
) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
    let mut req = agent
        .get(token_url)
        .config()
        .timeout_global(Some(remaining))
        .build();
    if let Some(service) = challenge.params.get("service") {
        req = req.query("service", service);
    }
    if let Some(scope) = challenge.params.get("scope") {
        req = req.query("scope", scope);
    }
    if let Some(basic) = basic_auth {
        req = req.header("Authorization", basic);
    }
    req
}

fn read_bearer_token_response(resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Vec<u8>)> {
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .with_config()
        .limit(1024 * 1024)
        .read_to_vec()
        .context("reading Bearer token response")?;
    Ok((status, body))
}

fn parse_bearer_token_body(token_url: &str, status: u16, body: &[u8]) -> Result<String> {
    ensure!(
        (200..300).contains(&status),
        "Bearer token exchange at {token_url} failed with HTTP {status}: {}",
        String::from_utf8_lossy(&body[..body.len().min(256)])
    );
    let parsed: TokenResponse =
        serde_json::from_slice(body).context("parsing Bearer token JSON response")?;
    parsed
        .token
        .filter(|t| !t.is_empty())
        .or_else(|| parsed.access_token.filter(|t| !t.is_empty()))
        .ok_or_else(|| anyhow::anyhow!("Bearer token response from {token_url} contained no token"))
}

fn exchange_bearer_token_at(
    agent: &ureq::Agent,
    token_url: &str,
    challenge: &AuthChallenge,
    basic_auth: Option<&str>,
    retries: &mut Retries,
    use_retries: bool,
) -> Result<String> {
    let send = |retries: &mut Retries, basic: Option<&str>| -> Result<(u16, Vec<u8>)> {
        let resp = if use_retries {
            retries
                .get(|remaining| {
                    build_bearer_token_request(agent, token_url, challenge, basic, remaining).call()
                })
                .with_context(|| format!("requesting Bearer token from {token_url}"))?
        } else {
            let remaining = retries.remaining();
            ensure!(!remaining.is_zero(), "OCI pull request deadline exceeded");
            build_bearer_token_request(agent, token_url, challenge, basic, remaining)
                .call()
                .with_context(|| format!("requesting Bearer token from mirror {token_url}"))?
        };
        read_bearer_token_response(resp)
    };

    let (mut status, mut body) = send(retries, basic_auth)?;

    // If credentials from imagePullSecrets are stale/unrecognized (401/403), retry once
    // anonymously so public repositories (e.g. oci.hanzo.ai/hanzoai/*) still pull cleanly,
    // matching containerd/Docker behavior. Preserve the original error if anonymous also fails.
    if basic_auth.is_some() && matches!(status, 401 | 403) && !retries.remaining().is_zero() {
        if let Ok((anon_status, anon_body)) = send(retries, None) {
            if (200..300).contains(&anon_status) {
                status = anon_status;
                body = anon_body;
            }
        }
    }

    parse_bearer_token_body(token_url, status, &body)
}

fn exchange_bearer_token(
    agent: &ureq::Agent,
    challenge: &AuthChallenge,
    auth: Option<&CriAuthConfig>,
    mirror_base: Option<&str>,
    retries: &mut Retries,
) -> Result<String> {
    let realm = challenge
        .params
        .get("realm")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Bearer challenge missing realm parameter"))?;
    let basic = basic_auth_header(auth);

    if let Some(local_realm) = mirror_base
        .and_then(|base| rewrite_realm_for_mirror(realm, base))
        .filter(|rewritten| rewritten != realm)
    {
        ensure_allowed_oci_url(&local_realm)?;
        if !retries.remaining().is_zero() {
            match exchange_bearer_token_at(
                agent,
                &local_realm,
                challenge,
                basic.as_deref(),
                retries,
                false,
            ) {
                Ok(token) => return Ok(token),
                Err(err) => {
                    tracing::debug!(
                        local_realm = %local_realm,
                        advertised_realm = %realm,
                        error = %err,
                        "mirror Bearer token exchange failed, falling back to advertised realm"
                    );
                }
            }
        }
    }

    ensure_allowed_oci_url(realm)?;
    exchange_bearer_token_at(agent, realm, challenge, basic.as_deref(), retries, true)
}

pub(crate) fn registries_yaml_path() -> PathBuf {
    for var in ["HANZO_OCI_REGISTRIES_FILE", "HANZO_REGISTRIES_YAML"] {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                return PathBuf::from(val);
            }
        }
    }
    PathBuf::from("/etc/hanzo/registries.yaml")
}

/// Load registry auth credentials for `host` from `HANZO_OCI_REGISTRIES_FILE`,
/// `HANZO_REGISTRIES_YAML`, or `/etc/hanzo/registries.yaml` (`configs.<host>.auth`).
pub(crate) fn load_registries_yaml_auth(host: &str) -> Option<CriAuthConfig> {
    let content = fs::read_to_string(registries_yaml_path()).ok()?;
    parse_registries_yaml_auth(&content, host)
}

pub(crate) fn parse_registries_yaml_auth(content: &str, host: &str) -> Option<CriAuthConfig> {
    let target = host.trim();
    if target.is_empty() {
        return None;
    }
    let unquote = |s: &str| -> String {
        let t = s.trim();
        if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
            t[1..t.len() - 1].to_string()
        } else {
            t.to_string()
        }
    };
    let mut in_configs = false;
    let mut configs_indent = 0usize;
    let mut in_host = false;
    let mut host_indent = 0usize;
    let mut in_auth = false;
    let mut auth_indent = 0usize;
    let mut auth = CriAuthConfig::default();
    let mut found_any = false;

    for raw in content.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if !in_configs {
            if trimmed == "configs:" {
                in_configs = true;
                configs_indent = indent;
            }
            continue;
        }
        if indent <= configs_indent {
            break;
        }
        if !in_host {
            if let Some(key) = trimmed.strip_suffix(':') {
                if unquote(key) == target {
                    in_host = true;
                    host_indent = indent;
                }
            }
            continue;
        }
        if indent <= host_indent {
            break;
        }
        if !in_auth {
            if trimmed == "auth:" {
                in_auth = true;
                auth_indent = indent;
            }
            continue;
        }
        if indent <= auth_indent {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = unquote(v);
            if val.is_empty() {
                continue;
            }
            match key {
                "username" => {
                    auth.username = val;
                    found_any = true;
                }
                "password" => {
                    auth.password = val;
                    found_any = true;
                }
                "auth" => {
                    auth.auth = val;
                    found_any = true;
                }
                "identitytoken" | "identity_token" => {
                    auth.identity_token = val;
                    found_any = true;
                }
                _ => {}
            }
        }
    }
    found_any.then_some(auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_retries_only_transient_gateway_responses() {
        for status in [502, 503, 504, 524] {
            assert!(gateway_failure(status));
        }
        for status in [200, 401, 403, 404, 429, 500] {
            assert!(!gateway_failure(status));
        }
        assert_eq!(retry_delay(1, Some("12")), Some(Duration::from_secs(12)));
        assert_eq!(retry_delay(2, Some("0")), Some(Duration::from_secs(4)));
        assert_eq!(retry_delay(0, Some("unknown")), None);
        let mut retries = Retries::new();
        assert_eq!(retries.next(Some("300")), None);
        for attempt in 0..4 {
            assert_eq!(retries.next(None), Some(Duration::from_secs(1 << attempt)));
        }
        assert_eq!(retries.next(None), None);
    }

    // Answers each connection with a status, headers and body, then closes it, and
    // returns the Range each request asked for.
    fn spawn_blob_server(
        responses: Vec<(String, Vec<u8>)>,
    ) -> (String, std::thread::JoinHandle<Vec<Option<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut ranges = Vec::new();
            for (head, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    request.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
                ranges.push(
                    request
                        .lines()
                        .find_map(|l| l.strip_prefix("range: ").map(str::to_string)),
                );
                let _ = write!(stream, "HTTP/1.1 {head}\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
            ranges
        });
        (format!("http://{addr}/v2/a/blobs/b"), handle)
    }

    fn pull(url: &str, blob: &[u8]) -> (Result<u64>, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("blob");
        let got = download_and_verify_blob(
            &build_http_agent().unwrap(),
            url,
            &format!("sha256:{:x}", Sha256::digest(blob)),
            &dest,
            None,
            &mut None,
            None,
            &PullControl::default_uncancelled(),
        );
        (got, fs::read(&dest).unwrap())
    }

    #[test]
    fn a_cut_blob_resumes_where_it_stopped() {
        let blob: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let (url, srv) = spawn_blob_server(vec![
            ("200 OK\r\nContent-Length: 3000".into(), blob[..1000].to_vec()),
            (
                "206 Partial Content\r\nContent-Length: 2000\r\nContent-Range: bytes 1000-2999/3000"
                    .into(),
                blob[1000..].to_vec(),
            ),
        ]);
        let (got, file) = pull(&url, &blob);
        assert_eq!(got.unwrap(), 3000);
        assert_eq!(file, blob);
        assert_eq!(srv.join().unwrap(), [None, Some("bytes=1000-".into())]);
    }

    #[test]
    fn a_registry_that_ignores_range_starts_the_blob_over() {
        let blob = vec![7u8; 3000];
        let whole = "200 OK\r\nContent-Length: 3000";
        let (url, srv) = spawn_blob_server(vec![
            (whole.into(), blob[..1000].to_vec()),
            (whole.into(), blob.clone()),
        ]);
        let (got, file) = pull(&url, &blob);
        assert_eq!(got.unwrap(), 3000);
        assert_eq!(file, blob);
        srv.join().unwrap();
    }

    #[test]
    fn a_resume_from_another_offset_is_refused() {
        let blob = vec![7u8; 3000];
        let whole = "200 OK\r\nContent-Length: 3000";
        let other = "206 Partial Content\r\nContent-Range: bytes 500-2999/3000";
        let (url, srv) = spawn_blob_server(vec![
            (whole.into(), blob[..1000].to_vec()),
            (other.into(), blob[500..].to_vec()),
        ]);
        assert!(pull(&url, &blob).0.is_err());
        srv.join().unwrap();
    }

    #[test]
    fn a_spent_budget_is_told_from_other_failures() {
        let spent = ureq::Error::Timeout(ureq::Timeout::Global).into_io();
        assert!(timed_out(&spent) && !disconnected(&spent));
        assert!(!timed_out(&std::io::ErrorKind::UnexpectedEof.into()));
        assert_eq!(range_start(Some("bytes 512-1023/1024")), Some(512));
        assert_eq!(range_start(Some("bytes */1024")), None);
        assert_eq!(range_start(None), None);
    }

    #[test]
    fn parses_registries_yaml_auth_quoted_and_unquoted() {
        let yaml = r#"
mirrors:
  "oci.hanzo.ai":
    endpoint:
      - "https://oci.hanzo.ai"
configs:
  "oci.hanzo.ai":
    tls:
      insecure_skip_verify: false
    auth:
      username: "robot"
      password: 'secret-value'
  ghcr.io:
    auth:
      auth: "dXNlcjpwYXNz"
"#;
        let a = parse_registries_yaml_auth(yaml, "oci.hanzo.ai").unwrap();
        assert_eq!(a.username, "robot");
        assert_eq!(a.password, "secret-value");
        let b = parse_registries_yaml_auth(yaml, "ghcr.io").unwrap();
        assert_eq!(b.auth, "dXNlcjpwYXNz");
        assert!(parse_registries_yaml_auth(yaml, "docker.io").is_none());
    }

    #[test]
    fn parses_bearer_www_authenticate_header() {
        let ch = parse_www_authenticate(
            r#"Bearer realm="https://auth.docker.io/token", service="registry.docker.io", scope="repository:library/alpine:pull""#,
        )
        .unwrap();
        assert_eq!(ch.scheme, "bearer");
        assert_eq!(
            ch.params.get("realm").map(String::as_str),
            Some("https://auth.docker.io/token")
        );
        assert_eq!(
            ch.params.get("service").map(String::as_str),
            Some("registry.docker.io")
        );
        assert_eq!(
            ch.params.get("scope").map(String::as_str),
            Some("repository:library/alpine:pull")
        );
    }

    fn spawn_mock_token_server(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, std::thread::JoinHandle<Vec<bool>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut saw_auth = Vec::new();
            for (status_line, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                saw_auth.push(req_str.contains("authorization: basic "));
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
            saw_auth
        });
        (format!("http://{addr}/v2/token"), handle)
    }

    #[test]
    fn bearer_token_exchange_falls_back_to_anonymous_on_stale_basic_401() {
        let (realm, srv) = spawn_mock_token_server(vec![
            (
                "401 Unauthorized",
                r#"{"errors":[{"code":"UNAUTHORIZED","message":""}]}"#,
            ),
            ("200 OK", r#"{"token":"anon-public-token"}"#),
        ]);
        let mut params = BTreeMap::new();
        params.insert("realm".to_string(), realm);
        params.insert("service".to_string(), "registry".to_string());
        params.insert("scope".to_string(), "repository:hanzoai/edge:pull".to_string());
        let challenge = AuthChallenge {
            scheme: "bearer".to_string(),
            params,
        };
        let auth = CriAuthConfig {
            username: "stale".to_string(),
            password: "expired".to_string(),
            ..Default::default()
        };
        let agent = build_http_agent().unwrap();
        let mut retries = Retries::new();
        let token =
            exchange_bearer_token(&agent, &challenge, Some(&auth), None, &mut retries).unwrap();
        assert_eq!(token, "anon-public-token");
        let saw_auth = srv.join().unwrap();
        assert_eq!(saw_auth, vec![true, false]);
    }

    #[test]
    fn bearer_token_exchange_fails_when_private_repo_rejects_both_basic_and_anon() {
        let (realm, srv) = spawn_mock_token_server(vec![
            (
                "401 Unauthorized",
                r#"{"errors":[{"code":"UNAUTHORIZED","message":"bad creds"}]}"#,
            ),
            (
                "401 Unauthorized",
                r#"{"errors":[{"code":"UNAUTHORIZED","message":"private repo"}]}"#,
            ),
        ]);
        let mut params = BTreeMap::new();
        params.insert("realm".to_string(), realm);
        params.insert("service".to_string(), "registry".to_string());
        params.insert("scope".to_string(), "repository:hanzoai/edge:pull".to_string());
        let challenge = AuthChallenge {
            scheme: "bearer".to_string(),
            params,
        };
        let auth = CriAuthConfig {
            username: "stale".to_string(),
            password: "expired".to_string(),
            ..Default::default()
        };
        let agent = build_http_agent().unwrap();
        let mut retries = Retries::new();
        let err = exchange_bearer_token(&agent, &challenge, Some(&auth), None, &mut retries)
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("HTTP 401") && msg.contains("bad creds"), "got: {msg}");
        let saw_auth = srv.join().unwrap();
        assert_eq!(saw_auth, vec![true, false]);
    }
}
