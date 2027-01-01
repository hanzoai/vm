//! Real OCI Distribution v2 / Docker Registry v2 image pull orchestrator.
//!
//! Zero `containerd`, zero `ttrpc`, zero `protobuf`, zero `gRPC`, zero `unsafe`.
//! Parses OCI image references, resolves multi-arch OCI Image Indexes / Docker Manifest Lists
//! for `linux/{amd64|arm64}`, verifies SHA-256 digests of manifests/configs/layers, and
//! unpacks layers via [`crate::cri::layers`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::cri::layers::unpack_oci_layer;
pub use crate::cri::registry::rewrite_realm_for_mirror;
use crate::cri::registry::{
    build_http_agent, download_and_verify_blob, ensure_allowed_oci_url, fetch_json_bytes,
    initial_bearer_token, registries_yaml_path,
};
#[cfg(test)]
use crate::cri::registry::is_loopback_host;
use crate::cri::types::CriAuthConfig;

const DEFAULT_OCI_PULL_CONCURRENCY: usize = 4;
const MAX_OCI_PULL_CONCURRENCY: usize = 8;
pub(crate) const DEFAULT_OCI_PULL_TIMEOUT_SECS: u64 = 600;
pub(crate) const DEFAULT_OCI_PULL_PROGRESS_TIMEOUT_SECS: u64 = 60;

fn oci_pull_concurrency() -> usize {
    std::env::var("HANZO_OCI_PULL_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_OCI_PULL_CONCURRENCY))
        .unwrap_or(DEFAULT_OCI_PULL_CONCURRENCY)
}

pub(crate) fn oci_pull_timeout() -> Duration {
    std::env::var("HANZO_OCI_PULL_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(10, 3600)))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_OCI_PULL_TIMEOUT_SECS))
}

pub(crate) fn oci_pull_progress_timeout() -> Duration {
    std::env::var("HANZO_OCI_PULL_PROGRESS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(5, 600)))
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_OCI_PULL_PROGRESS_TIMEOUT_SECS))
}

#[derive(Debug)]
struct PullCancelled;

impl std::fmt::Display for PullCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OCI image pull cancelled")
    }
}

impl std::error::Error for PullCancelled {}

fn is_pull_cancelled(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<PullCancelled>())
}

/// Shared cancellation, overall wall-clock deadline, and per-stream stall budget for an OCI pull.
#[derive(Clone)]
pub(crate) struct PullControl {
    cancel: Arc<AtomicBool>,
    parent: Option<Arc<AtomicBool>>,
    deadline: Instant,
    progress_timeout: Duration,
}

impl PullControl {
    pub(crate) fn new(
        cancel: Arc<AtomicBool>,
        timeout: Duration,
        progress_timeout: Duration,
    ) -> Self {
        Self {
            cancel,
            parent: None,
            deadline: Instant::now() + timeout,
            progress_timeout,
        }
    }

    pub(crate) fn default_uncancelled() -> Self {
        Self::new(
            Arc::new(AtomicBool::new(false)),
            oci_pull_timeout(),
            oci_pull_progress_timeout(),
        )
    }

    pub(crate) fn child(&self) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            parent: Some(Arc::clone(&self.cancel)),
            deadline: self.deadline,
            progress_timeout: self.progress_timeout,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
            || self
                .parent
                .as_ref()
                .is_some_and(|p| p.load(Ordering::Acquire))
    }

    pub(crate) fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub(crate) fn progress_timeout(&self) -> Duration {
        self.progress_timeout
    }

    pub(crate) fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(anyhow::Error::new(PullCancelled));
        }
        ensure!(!self.remaining().is_zero(), "OCI image pull timed out");
        Ok(())
    }

    pub(crate) fn sleep(&self, duration: Duration) -> Result<()> {
        let until = (Instant::now() + duration).min(self.deadline);
        loop {
            self.check()?;
            let rem = until.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Ok(());
            }
            std::thread::sleep(rem.min(Duration::from_millis(100)));
        }
    }
}

trait OciTransport: Sync {
    fn fetch_json_bytes(
        &self,
        api_path: &str,
        accept: &str,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<(Vec<u8>, String, String)>;

    fn download_and_verify_blob(
        &self,
        api_path: &str,
        expected_digest: &str,
        dest_file: &Path,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<u64>;
}

struct HttpOciTransport<'a> {
    agent: &'a ureq::Agent,
    base_url: &'a str,
    auth: Option<&'a CriAuthConfig>,
    mirror_base: Option<&'a str>,
}

impl OciTransport for HttpOciTransport<'_> {
    fn fetch_json_bytes(
        &self,
        api_path: &str,
        accept: &str,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<(Vec<u8>, String, String)> {
        let url = format!("{}{api_path}", self.base_url);
        fetch_json_bytes(
            self.agent,
            &url,
            accept,
            self.auth,
            bearer_token,
            self.mirror_base,
            ctrl,
        )
    }

    fn download_and_verify_blob(
        &self,
        api_path: &str,
        expected_digest: &str,
        dest_file: &Path,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<u64> {
        let url = format!("{}{api_path}", self.base_url);
        download_and_verify_blob(
            self.agent,
            &url,
            expected_digest,
            dest_file,
            self.auth,
            bearer_token,
            self.mirror_base,
            ctrl,
        )
    }
}

struct ZapOciTransport<'a> {
    client: &'a crate::cri::oci_zap::OciZapClient,
    auth: Option<&'a CriAuthConfig>,
}

impl OciTransport for ZapOciTransport<'_> {
    fn fetch_json_bytes(
        &self,
        api_path: &str,
        accept: &str,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<(Vec<u8>, String, String)> {
        self.client
            .fetch_json_bytes_with_control(api_path, accept, self.auth, bearer_token, ctrl)
    }

    fn download_and_verify_blob(
        &self,
        api_path: &str,
        expected_digest: &str,
        dest_file: &Path,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<u64> {
        self.client.download_and_verify_blob_with_control(
            api_path,
            expected_digest,
            dest_file,
            self.auth,
            bearer_token,
            ctrl,
        )
    }
}

struct OciPullCtx<'a, T: OciTransport> {
    transport: &'a T,
    repository: &'a str,
}

/// Accept header covering OCI Image Index, Docker Manifest List, OCI Manifest, and Docker v2 Manifest.
pub const MANIFEST_ACCEPT_HEADER: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Parsed OCI image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciImageRef {
    pub registry: String,
    pub api_host: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
    pub scheme: String,
}

impl OciImageRef {
    pub fn manifest_reference(&self) -> &str {
        if let Some(ref d) = self.digest {
            d.as_str()
        } else if let Some(ref t) = self.tag {
            t.as_str()
        } else {
            "latest"
        }
    }

    pub fn display_repo(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    pub fn display_tag(&self) -> Option<String> {
        self.tag
            .as_ref()
            .map(|t| format!("{}/{}:{t}", self.registry, self.repository))
    }

    pub fn display_normalized(&self) -> String {
        match (&self.tag, &self.digest) {
            (Some(t), Some(d)) => format!("{}/{}:{t}@{d}", self.registry, self.repository),
            (Some(t), None) => format!("{}/{}:{t}", self.registry, self.repository),
            (None, Some(d)) => format!("{}/{}@{d}", self.registry, self.repository),
            (None, None) => format!("{}/{}:latest", self.registry, self.repository),
        }
    }

    fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.api_host)
    }
}

/// Extracted runtime defaults from an OCI / Docker image config blob (`config.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciImageConfig {
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub os: String,
}

/// Output of a completed OCI Distribution v2 pull and rootfs extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledOciImage {
    pub image_id: String,
    pub short_id: String,
    pub manifest_digest: String,
    pub index_digest: Option<String>,
    pub normalized_ref: String,
    pub display_repo: String,
    pub config: OciImageConfig,
    pub size_bytes: u64,
    pub rootfs_dir: PathBuf,
}

/// Current host architecture in OCI/Go naming (`amd64`, `arm64`, `riscv64`, ...).
pub fn current_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        "powerpc64" => "ppc64le",
        other => other,
    }
}

/// Parse an OCI image reference (`[registry[:port]/]repo[:tag][@digest]`).
pub fn parse_image_ref(raw: &str) -> Result<OciImageRef> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "image reference must not be empty");
    ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "image reference must not contain whitespace: '{trimmed}'"
    );

    let (explicit_scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (Some("http"), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (Some("https"), r)
    } else if let Some((sch, _)) = trimmed.split_once("://") {
        anyhow::bail!(
            "unsupported OCI image reference scheme '{sch}://' in '{raw}'; https:// Pure-PQ TLS 1.3 is required"
        );
    } else {
        (None, trimmed)
    };

    let (before_digest, digest) = if let Some((left, d)) = rest.split_once('@') {
        ensure!(
            d.starts_with("sha256:") && d.len() == 7 + 64,
            "invalid image digest '{d}'"
        );
        (left, Some(d.to_string()))
    } else {
        (rest, None)
    };

    let (raw_registry, repo_and_tag) = match before_digest.split_once('/') {
        None => ("docker.io", before_digest),
        Some((first, tail)) => {
            if first.contains('.') || first.contains(':') || first == "localhost" {
                (first, tail)
            } else {
                ("docker.io", before_digest)
            }
        }
    };
    ensure!(
        !repo_and_tag.is_empty(),
        "image repository must not be empty in '{raw}'"
    );

    let (raw_repo, tag) = match repo_and_tag.rsplit_once(':') {
        Some((repo_part, tag_part)) if !tag_part.contains('/') => {
            ensure!(!tag_part.is_empty(), "empty image tag in '{raw}'");
            (repo_part, Some(tag_part.to_string()))
        }
        _ => (repo_and_tag, None),
    };
    ensure!(
        !raw_repo.is_empty() && !raw_repo.contains(".."),
        "invalid image repository '{raw_repo}'"
    );

    let (registry, api_host, repository) = match raw_registry {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => {
            let repo = if raw_repo.contains('/') {
                raw_repo.to_string()
            } else {
                format!("library/{raw_repo}")
            };
            ("docker.io".to_string(), "registry-1.docker.io".to_string(), repo)
        }
        other => (other.to_string(), other.to_string(), raw_repo.to_string()),
    };

    let tag = if tag.is_none() && digest.is_none() {
        Some("latest".to_string())
    } else {
        tag
    };

    let scheme = match explicit_scheme {
        Some("https") => "https".to_string(),
        Some("http") => {
            #[cfg(test)]
            if is_loopback_host(&api_host) {
                "http".to_string()
            } else {
                anyhow::bail!(
                    "plaintext http:// OCI image reference '{raw}' is forbidden; https:// Pure-PQ TLS 1.3 is required"
                );
            }
            #[cfg(not(test))]
            {
                anyhow::bail!(
                    "plaintext http:// OCI image reference '{raw}' is forbidden; https:// Pure-PQ TLS 1.3 is required"
                );
            }
        }
        Some(other) => {
            anyhow::bail!(
                "unsupported OCI image reference scheme '{other}://' in '{raw}'; https:// Pure-PQ TLS 1.3 is required"
            );
        }
        None => {
            #[cfg(test)]
            if is_loopback_host(&api_host) {
                "http".to_string()
            } else {
                "https".to_string()
            }
            #[cfg(not(test))]
            {
                "https".to_string()
            }
        }
    };

    Ok(OciImageRef {
        registry,
        api_host,
        repository,
        tag,
        digest,
        scheme,
    })
}

/// Resolve ordered mirror base URLs for `registry` (without the upstream fallback).
///
/// Precedence:
/// 1. `HANZO_OCI_MIRRORS` env var (comma-separated `host=endpoint` entries).
/// 2. `mirrors:` section of `HANZO_OCI_REGISTRIES_FILE` / `HANZO_REGISTRIES_YAML` /
///    `/etc/hanzo/registries.yaml`.
pub fn resolve_registry_mirrors(registry: &str) -> Result<Vec<String>> {
    let target = registry.trim();
    if target.is_empty() {
        return Ok(Vec::new());
    }
    let mut endpoints = Vec::new();
    if let Ok(raw) = std::env::var("HANZO_OCI_MIRRORS") {
        for ep in parse_env_mirrors(&raw, target)? {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
    }
    if let Ok(content) = fs::read_to_string(registries_yaml_path()) {
        for ep in parse_registries_yaml_mirrors(&content, target)? {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
    }
    Ok(endpoints)
}

fn resolve_registry_endpoints(parsed: &OciImageRef) -> Result<Vec<String>> {
    let mut endpoints = resolve_registry_mirrors(&parsed.registry)?;
    if parsed.api_host != parsed.registry {
        for ep in resolve_registry_mirrors(&parsed.api_host)? {
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
    }
    let upstream = parsed.base_url();
    ensure_allowed_oci_url(&upstream)?;
    if !endpoints.contains(&upstream) {
        endpoints.push(upstream);
    }
    Ok(endpoints)
}

fn parse_env_mirrors(raw: &str, registry: &str) -> Result<Vec<String>> {
    let target = registry.trim();
    if target.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let Some((host, endpoint)) = entry.split_once('=') else {
            continue;
        };
        if !host.trim().eq_ignore_ascii_case(target) {
            continue;
        }
        if let Some(ep) = normalize_mirror_endpoint(endpoint)? {
            if !out.contains(&ep) {
                out.push(ep);
            }
        }
    }
    Ok(out)
}

fn parse_registries_yaml_mirrors(content: &str, registry: &str) -> Result<Vec<String>> {
    let target = registry.trim();
    if target.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut in_mirrors = false;
    let mut mirrors_indent = 0usize;
    let mut host_level_indent: Option<usize> = None;
    let mut in_host = false;
    let mut host_indent = 0usize;
    let mut in_endpoint = false;
    let mut endpoint_indent = 0usize;

    let mut push_ep = |raw: &str| -> Result<()> {
        if let Some(ep) = normalize_mirror_endpoint(raw)? {
            if !out.contains(&ep) {
                out.push(ep);
            }
        }
        Ok(())
    };

    for raw in content.lines() {
        let line = strip_yaml_comment(raw);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if !in_mirrors {
            if trimmed == "mirrors:" {
                in_mirrors = true;
                mirrors_indent = indent;
            }
            continue;
        }
        if indent <= mirrors_indent {
            break;
        }
        let expected_host_indent = *host_level_indent.get_or_insert(indent);

        if !in_host {
            if indent == expected_host_indent {
                if let Some(key) = trimmed.strip_suffix(':') {
                    if unquote_yaml(key).eq_ignore_ascii_case(target) {
                        in_host = true;
                        host_indent = indent;
                    }
                }
            }
            continue;
        }
        if indent <= host_indent {
            break;
        }

        if in_endpoint {
            if indent >= endpoint_indent {
                if let Some(item) = trimmed.strip_prefix('-') {
                    push_ep(item)?;
                    continue;
                }
            }
            in_endpoint = false;
        }

        if trimmed == "endpoint:" {
            in_endpoint = true;
            endpoint_indent = indent;
        } else if let Some(rest) = trimmed.strip_prefix("endpoint:") {
            let rest = rest.trim();
            if rest.starts_with('[') && rest.ends_with(']') {
                for item in rest[1..rest.len() - 1].split(',') {
                    push_ep(item)?;
                }
            } else if !rest.is_empty() {
                push_ep(rest)?;
            }
        }
    }

    Ok(out)
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1].is_ascii_whitespace()) =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn unquote_yaml(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn normalize_mirror_endpoint(raw: &str) -> Result<Option<String>> {
    let ep = unquote_yaml(raw).trim().trim_end_matches('/');
    if ep.is_empty() {
        return Ok(None);
    }
    ensure_allowed_oci_url(ep)
        .with_context(|| format!("invalid OCI registry mirror endpoint '{ep}'"))?;
    Ok(Some(ep.to_string()))
}

/// Pull an OCI image from a Registry v2 endpoint, verify all SHA-256 digests,
/// unpack all layers with OCI whiteouts into `<images_dir>/<short_hex>/rootfs`,
/// and persist parsed `config.json` and `manifest.json`.
pub fn pull_oci_image(
    images_dir: &Path,
    raw_ref: &str,
    auth: Option<&CriAuthConfig>,
) -> Result<PulledOciImage> {
    pull_oci_image_for_arch(images_dir, raw_ref, auth, current_oci_arch())
}

pub(crate) fn pull_oci_image_with_control(
    images_dir: &Path,
    raw_ref: &str,
    auth: Option<&CriAuthConfig>,
    ctrl: &PullControl,
) -> Result<PulledOciImage> {
    pull_oci_image_for_arch_with_control(images_dir, raw_ref, auth, current_oci_arch(), ctrl)
}

/// Same as [`pull_oci_image`], with an explicit target OCI architecture (`amd64` / `arm64`).
pub fn pull_oci_image_for_arch(
    images_dir: &Path,
    raw_ref: &str,
    auth: Option<&CriAuthConfig>,
    target_arch: &str,
) -> Result<PulledOciImage> {
    let ctrl = PullControl::default_uncancelled();
    pull_oci_image_for_arch_with_control(images_dir, raw_ref, auth, target_arch, &ctrl)
}

fn pull_oci_image_for_arch_with_control(
    images_dir: &Path,
    raw_ref: &str,
    auth: Option<&CriAuthConfig>,
    target_arch: &str,
    ctrl: &PullControl,
) -> Result<PulledOciImage> {
    ctrl.check()?;
    let parsed = parse_image_ref(raw_ref)?;
    if crate::cri::registry::cloud::credential(&parsed, auth)?.is_some() {
        let agent = crate::cri::registry::cloud::agent()?;
        return pull_oci_image_from_endpoint(
            &agent,
            images_dir,
            &parsed,
            &parsed.base_url(),
            None,
            auth,
            target_arch,
            ctrl,
        );
    }

    match crate::cri::oci_zap::plan_internal_zap_pull(&parsed.registry, &parsed.api_host)? {
        crate::cri::oci_zap::InternalZapPlan::UseZap(zap_cfg) => {
            ctrl.check()?;
            match crate::cri::oci_zap::OciZapClient::connect(&zap_cfg) {
                Ok(zap_client) => {
                    let transport = ZapOciTransport {
                        client: &zap_client,
                        auth,
                    };
                    return pull_oci_image_with_transport(
                        &transport,
                        images_dir,
                        &parsed,
                        auth,
                        target_arch,
                        ctrl,
                    );
                }
                Err(crate::cri::oci_zap::ZapConnectError::Fatal(err)) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Pure-PQ ZAP OCI pull for '{}' failed closed",
                            parsed.display_normalized()
                        )
                    });
                }
                Err(crate::cri::oci_zap::ZapConnectError::Unreachable(err)) => {
                    if zap_cfg.zap_only {
                        return Err(err).with_context(|| {
                            format!(
                                "Pure-PQ ZAP OCI registry unreachable for '{}' \
                                 (HANZO_ZAP_ONLY=1 / .zt fabric forbids HTTPS fallback)",
                                parsed.display_normalized()
                            )
                        });
                    }
                    tracing::warn!(
                        registry = %parsed.registry,
                        addrs = ?zap_cfg.addrs,
                        error = %err,
                        "internal Pure-PQ ZAP OCI endpoint unreachable, falling back to HTTPS"
                    );
                }
            }
        }
        crate::cri::oci_zap::InternalZapPlan::UseHttps => {}
    }

    let agent = build_http_agent()?;
    let upstream = parsed.base_url();
    let endpoints = resolve_registry_endpoints(&parsed)?;

    let mut last_err: Option<anyhow::Error> = None;
    for (idx, endpoint) in endpoints.iter().enumerate() {
        ctrl.check()?;
        let mirror_base = (endpoint != &upstream).then_some(endpoint.as_str());
        match pull_oci_image_from_endpoint(
            &agent,
            images_dir,
            &parsed,
            endpoint,
            mirror_base,
            auth,
            target_arch,
            ctrl,
        ) {
            Ok(pulled) => return Ok(pulled),
            Err(err) => {
                if ctrl.is_cancelled() || ctrl.remaining().is_zero() {
                    return Err(err);
                }
                if idx + 1 < endpoints.len() {
                    tracing::warn!(
                        registry = %parsed.registry,
                        endpoint = %endpoint,
                        next_endpoint = %endpoints[idx + 1],
                        error = %err,
                        "OCI pull via mirror endpoint failed, falling back to next endpoint"
                    );
                }
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no OCI registry endpoints resolved")))
}

#[allow(clippy::too_many_arguments)]
fn pull_oci_image_from_endpoint(
    agent: &ureq::Agent,
    images_dir: &Path,
    parsed: &OciImageRef,
    base_url: &str,
    mirror_base: Option<&str>,
    auth: Option<&CriAuthConfig>,
    target_arch: &str,
    ctrl: &PullControl,
) -> Result<PulledOciImage> {
    ensure_allowed_oci_url(base_url)?;
    let transport = HttpOciTransport {
        agent,
        base_url,
        auth,
        mirror_base,
    };
    pull_oci_image_with_transport(&transport, images_dir, parsed, auth, target_arch, ctrl)
}

fn pull_oci_image_with_transport<T: OciTransport>(
    transport: &T,
    images_dir: &Path,
    parsed: &OciImageRef,
    auth: Option<&CriAuthConfig>,
    target_arch: &str,
    ctrl: &PullControl,
) -> Result<PulledOciImage> {
    ctrl.check()?;
    let mut bearer_token = initial_bearer_token(auth);

    let manifest_path = format!(
        "/v2/{}/manifests/{}",
        parsed.repository,
        parsed.manifest_reference()
    );
    let (mut manifest_bytes, _, content_type) = transport
        .fetch_json_bytes(
            &manifest_path,
            MANIFEST_ACCEPT_HEADER,
            &mut bearer_token,
            ctrl,
        )
        .with_context(|| format!("fetching OCI manifest for '{}'", parsed.display_normalized()))?;

    if let Some(ref expected) = parsed.digest {
        verify_sha256_bytes(&manifest_bytes, expected, "manifest")?;
    }
    let top_digest = format!("sha256:{:x}", Sha256::digest(&manifest_bytes));

    let mut parsed_value: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).context("parsing OCI manifest JSON")?;
    let (index_digest, manifest_digest) = if is_manifest_index(&content_type, &parsed_value) {
        let index: OciImageIndex = serde_json::from_value(parsed_value)
            .context("parsing OCI Image Index / Manifest List")?;
        let selected = select_platform_manifest(&index.manifests, "linux", target_arch)
            .with_context(|| {
                format!(
                    "no linux/{target_arch} manifest in OCI index for '{}'",
                    parsed.display_normalized()
                )
            })?;
        let child_path = format!("/v2/{}/manifests/{}", parsed.repository, selected.digest);
        let (child_bytes, _, _) = transport
            .fetch_json_bytes(
                &child_path,
                MANIFEST_ACCEPT_HEADER,
                &mut bearer_token,
                ctrl,
            )
            .with_context(|| format!("fetching child manifest {}", selected.digest))?;
        verify_sha256_bytes(&child_bytes, &selected.digest, "child manifest")?;
        let child_digest = selected.digest.clone();
        manifest_bytes = child_bytes;
        parsed_value =
            serde_json::from_slice(&manifest_bytes).context("parsing child OCI manifest JSON")?;
        (Some(top_digest), child_digest)
    } else {
        (None, top_digest)
    };

    let manifest: OciImageManifest =
        serde_json::from_value(parsed_value).context("parsing OCI image manifest")?;
    ensure!(
        !manifest.config.digest.is_empty(),
        "OCI manifest missing config digest"
    );

    let config_path = format!("/v2/{}/blobs/{}", parsed.repository, manifest.config.digest);
    let (config_bytes, _, _) = transport
        .fetch_json_bytes(
            &config_path,
            "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json, */*",
            &mut bearer_token,
            ctrl,
        )
        .with_context(|| format!("fetching OCI config blob {}", manifest.config.digest))?;
    verify_sha256_bytes(&config_bytes, &manifest.config.digest, "image config blob")?;
    let image_config = parse_oci_config_blob(&config_bytes)?;

    let image_id = manifest.config.digest.clone();
    let hex = image_id
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow::anyhow!("unsupported config digest algorithm: '{image_id}'"))?;
    ensure!(hex.len() >= 24, "config digest hex too short: '{image_id}'");
    let short_id = hex[..24].to_string();

    fs::create_dir_all(images_dir)
        .with_context(|| format!("creating images dir {}", images_dir.display()))?;
    crate::cri::layers::set_dir_0755(images_dir);
    // Unique per call: two references to one image may pull at once.
    static PULL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = PULL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let staging_dir = images_dir.join(format!(".pull-{short_id}-{}-{seq}", std::process::id()));
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    let staging_rootfs = staging_dir.join("rootfs");
    fs::create_dir_all(&staging_rootfs)?;
    crate::cri::layers::set_dir_0755(&staging_dir);
    crate::cri::layers::set_dir_0755(&staging_rootfs);

    let mut total_bytes = manifest_bytes.len() as u64 + config_bytes.len() as u64;
    let pull_ctx = OciPullCtx {
        transport,
        repository: &parsed.repository,
    };
    let unpack_result: Result<()> = (|| {
        let layer_bytes = download_and_unpack_layers(
            &pull_ctx,
            &manifest.layers,
            &staging_dir,
            &staging_rootfs,
            &mut bearer_token,
            ctrl,
        )?;
        total_bytes += layer_bytes;

        let cfg_json = serde_json::to_vec_pretty(&image_config)?;
        fs::write(staging_dir.join("config.json"), cfg_json)?;
        fs::write(staging_dir.join("manifest.json"), &manifest_bytes)?;
        Ok(())
    })();

    if let Err(err) = unpack_result {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let final_dir = images_dir.join(&short_id);
    publish_image(&staging_dir, &final_dir)?;

    Ok(PulledOciImage {
        image_id,
        short_id,
        manifest_digest,
        index_digest,
        normalized_ref: parsed.display_normalized(),
        display_repo: parsed.display_repo(),
        config: image_config,
        size_bytes: total_bytes,
        rootfs_dir: final_dir.join("rootfs"),
    })
}

/// Download OCI layers with bounded concurrency (`HANZO_OCI_PULL_CONCURRENCY`, default 4,
/// clamped `1..=8`) while unpacking them in strict OCI layer order (`0, 1, 2, ...`).
fn download_and_unpack_layers<T: OciTransport>(
    ctx: &OciPullCtx<'_, T>,
    layers: &[OciDescriptor],
    staging_dir: &Path,
    staging_rootfs: &Path,
    bearer_token: &mut Option<String>,
    ctrl: &PullControl,
) -> Result<u64> {
    if layers.is_empty() {
        return Ok(0);
    }

    let layer_ctrl = ctrl.child();
    let concurrency = oci_pull_concurrency().min(layers.len());
    if concurrency <= 1 {
        let mut total_bytes = 0u64;
        for (idx, layer) in layers.iter().enumerate() {
            layer_ctrl.check()?;
            let blob_path = format!("/v2/{}/blobs/{}", ctx.repository, layer.digest);
            let tmp_blob = staging_dir.join(format!("layer-{idx}.blob"));
            let layer_bytes = ctx
                .transport
                .download_and_verify_blob(
                    &blob_path,
                    &layer.digest,
                    &tmp_blob,
                    bearer_token,
                    &layer_ctrl,
                )
                .with_context(|| format!("downloading layer {idx} ({})", layer.digest))?;
            total_bytes += layer_bytes;

            layer_ctrl.check()?;
            unpack_oci_layer(&tmp_blob, &layer.media_type, staging_rootfs)
                .with_context(|| format!("unpacking layer {idx} ({})", layer.digest))?;
            let _ = fs::remove_file(&tmp_blob);
        }
        return Ok(total_bytes);
    }

    let initial_token = bearer_token.clone();
    let next_job = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<Result<(usize, u64)>>();

    std::thread::scope(|scope| {
        for _ in 0..concurrency {
            let tx = tx.clone();
            let mut worker_token = initial_token.clone();
            let next_job = &next_job;
            let worker_ctrl = layer_ctrl.clone();
            scope.spawn(move || {
                while !worker_ctrl.is_cancelled() && !worker_ctrl.remaining().is_zero() {
                    let idx = next_job.fetch_add(1, Ordering::Relaxed);
                    if idx >= layers.len() {
                        break;
                    }
                    let layer = &layers[idx];
                    let blob_path = format!("/v2/{}/blobs/{}", ctx.repository, layer.digest);
                    let tmp_blob = staging_dir.join(format!("layer-{idx}.blob"));
                    match ctx
                        .transport
                        .download_and_verify_blob(
                            &blob_path,
                            &layer.digest,
                            &tmp_blob,
                            &mut worker_token,
                            &worker_ctrl,
                        )
                        .with_context(|| format!("downloading layer {idx} ({})", layer.digest))
                    {
                        Ok(bytes) => {
                            if tx.send(Ok((idx, bytes))).is_err() {
                                let _ = fs::remove_file(&tmp_blob);
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = fs::remove_file(&tmp_blob);
                            let _ = tx.send(Err(err));
                            worker_ctrl.cancel();
                            break;
                        }
                    }
                }
            });
        }
        drop(tx);

        let mut ready: BTreeMap<usize, u64> = BTreeMap::new();
        let mut next_unpack = 0usize;
        let mut total_bytes = 0u64;
        let mut first_err: Option<anyhow::Error> = None;
        let mut cancel_err: Option<anyhow::Error> = None;

        'pipeline: while next_unpack < layers.len() {
            if let Err(err) = ctrl.check() {
                layer_ctrl.cancel();
                cancel_err.get_or_insert(err);
                break;
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Ok((idx, bytes))) => {
                    if layer_ctrl.is_cancelled() {
                        let _ = fs::remove_file(staging_dir.join(format!("layer-{idx}.blob")));
                        continue;
                    }
                    total_bytes += bytes;
                    ready.insert(idx, bytes);
                    while ready.remove(&next_unpack).is_some() {
                        if let Err(err) = ctrl.check() {
                            layer_ctrl.cancel();
                            cancel_err.get_or_insert(err);
                            break 'pipeline;
                        }
                        let tmp_blob = staging_dir.join(format!("layer-{next_unpack}.blob"));
                        if layer_ctrl.is_cancelled() {
                            let _ = fs::remove_file(&tmp_blob);
                            break;
                        }
                        let layer = &layers[next_unpack];
                        let res = unpack_oci_layer(&tmp_blob, &layer.media_type, staging_rootfs)
                            .with_context(|| {
                                format!("unpacking layer {next_unpack} ({})", layer.digest)
                            });
                        let _ = fs::remove_file(&tmp_blob);
                        if let Err(err) = res {
                            layer_ctrl.cancel();
                            first_err = Some(err);
                            break 'pipeline;
                        }
                        next_unpack += 1;
                    }
                }
                Ok(Err(err)) => {
                    layer_ctrl.cancel();
                    if is_pull_cancelled(&err) {
                        cancel_err.get_or_insert(err);
                    } else {
                        first_err = Some(err);
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        drop(rx);

        if let Some(err) = first_err.or(cancel_err) {
            return Err(err);
        }
        if next_unpack < layers.len() {
            ctrl.check()?;
        }
        ensure!(
            next_unpack == layers.len(),
            "OCI layer pipeline exited after {next_unpack}/{} layers",
            layers.len()
        );
        Ok(total_bytes)
    })
}

// Tags can share a digest. Rename cannot replace a nonempty directory, so the
// first complete rootfs wins even when another process pulls a different tag.
fn publish_image(staging: &Path, dest: &Path) -> Result<()> {
    use std::io::ErrorKind;

    if let Err(err) = fs::rename(staging, dest) {
        let _ = fs::remove_dir_all(staging);
        if !matches!(
            err.kind(),
            ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
        ) || !dest.join("rootfs").is_dir()
        {
            return Err(err).with_context(|| format!("publishing image {}", dest.display()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OCI manifest / index / config JSON parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OciImageIndex {
    #[serde(default)]
    manifests: Vec<OciIndexDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciIndexDescriptor {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OciImageManifest {
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OciDescriptor {
    #[serde(default)]
    media_type: String,
    digest: String,
}

#[derive(Debug, Deserialize)]
struct RawOciConfigBlob {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    config: Option<RawOciConfigInner>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawOciConfigInner {
    #[serde(default, deserialize_with = "null_as_default")]
    entrypoint: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    cmd: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    env: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    working_dir: String,
    #[serde(default, deserialize_with = "null_as_default")]
    user: String,
    #[serde(default, deserialize_with = "null_as_default")]
    labels: BTreeMap<String, String>,
}

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn is_manifest_index(content_type: &str, value: &serde_json::Value) -> bool {
    let mt = value
        .get("mediaType")
        .and_then(|v| v.as_str())
        .unwrap_or(content_type);
    if mt.contains("image.index") || mt.contains("manifest.list") {
        return true;
    }
    value
        .get("manifests")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| !arr.is_empty())
        && value.get("layers").is_none()
}

fn select_platform_manifest<'a>(
    manifests: &'a [OciIndexDescriptor],
    target_os: &str,
    target_arch: &str,
) -> Option<&'a OciIndexDescriptor> {
    let mut best: Option<&OciIndexDescriptor> = None;
    for desc in manifests {
        if desc
            .annotations
            .get("vnd.docker.reference.type")
            .is_some_and(|v| v == "attestation-manifest")
        {
            continue;
        }
        let Some(ref p) = desc.platform else {
            continue;
        };
        if p.os == target_os && p.architecture == target_arch {
            if target_arch == "arm64" && p.variant.as_deref() == Some("v8") {
                return Some(desc);
            }
            if best.is_none() {
                best = Some(desc);
            }
        }
    }
    best
}

fn parse_oci_config_blob(bytes: &[u8]) -> Result<OciImageConfig> {
    let raw: RawOciConfigBlob =
        serde_json::from_slice(bytes).context("parsing OCI image config JSON")?;
    let inner = raw.config;
    Ok(OciImageConfig {
        entrypoint: inner.as_ref().map(|c| c.entrypoint.clone()).unwrap_or_default(),
        cmd: inner.as_ref().map(|c| c.cmd.clone()).unwrap_or_default(),
        env: inner.as_ref().map(|c| c.env.clone()).unwrap_or_default(),
        working_dir: inner
            .as_ref()
            .map(|c| c.working_dir.clone())
            .unwrap_or_default(),
        user: inner.as_ref().map(|c| c.user.clone()).unwrap_or_default(),
        labels: inner.as_ref().map(|c| c.labels.clone()).unwrap_or_default(),
        architecture: raw.architecture,
        os: raw.os,
    })
}

fn verify_sha256_bytes(bytes: &[u8], expected: &str, label: &str) -> Result<()> {
    let actual = format!("sha256:{:x}", Sha256::digest(bytes));
    ensure!(
        actual == expected,
        "OCI {label} SHA-256 mismatch: expected {expected}, got {actual}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    #[test]
    fn parallel_tags_publish_one_complete_rootfs() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("digest");
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for tag in ["a", "b"] {
                let staging = dir.path().join(tag);
                fs::create_dir_all(staging.join("rootfs")).unwrap();
                fs::write(staging.join("rootfs/tag"), tag).unwrap();
                fs::write(staging.join("config.json"), tag).unwrap();
                let (start, dest) = (&start, &dest);
                scope.spawn(move || {
                    start.wait();
                    publish_image(&staging, dest).unwrap();
                    assert!(!staging.exists());
                });
            }
        });
        let winner = fs::read(dest.join("rootfs/tag")).unwrap();
        let late = dir.path().join("late");
        fs::create_dir_all(late.join("rootfs")).unwrap();
        publish_image(&late, &dest).unwrap();
        assert_eq!(fs::read(dest.join("rootfs/tag")).unwrap(), winner);
        assert_eq!(fs::read(dest.join("config.json")).unwrap(), winner);
        assert!(!late.exists());
    }

    #[test]
    fn failed_publish_preserves_an_incomplete_destination() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("digest");
        let staging = dir.path().join("pull");
        fs::create_dir_all(staging.join("rootfs")).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("config.json"), "existing").unwrap();
        assert!(publish_image(&staging, &dest).is_err());
        assert_eq!(fs::read(dest.join("config.json")).unwrap(), b"existing");
        assert!(!staging.exists());
    }

    #[test]
    fn parses_bare_docker_hub_and_private_registry_refs() {
        let bare = parse_image_ref("alpine:latest").unwrap();
        assert_eq!(bare.registry, "docker.io");
        assert_eq!(bare.api_host, "registry-1.docker.io");
        assert_eq!(bare.repository, "library/alpine");
        assert_eq!(bare.tag.as_deref(), Some("latest"));
        assert_eq!(bare.scheme, "https");

        let bare_no_tag = parse_image_ref("busybox").unwrap();
        assert_eq!(bare_no_tag.repository, "library/busybox");
        assert_eq!(bare_no_tag.tag.as_deref(), Some("latest"));

        let priv_reg = parse_image_ref("factory.hanzo.ai:8443/hanzoai/vm:2.2.2").unwrap();
        assert_eq!(priv_reg.registry, "factory.hanzo.ai:8443");
        assert_eq!(priv_reg.repository, "hanzoai/vm");
        assert_eq!(priv_reg.scheme, "https");

        let local = parse_image_ref("127.0.0.1:5000/test/app:v1").unwrap();
        assert_eq!(local.scheme, "http");
    }

    fn build_gzip_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, *path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn pulls_multi_arch_oci_image_with_bearer_auth_sha256_and_whiteouts() {
        let layer1 = build_gzip_tar(&[
            ("etc/app.conf", b"version=1\n"),
            ("etc/obsolete.conf", b"remove-me\n"),
            ("var/cache/old.txt", b"stale\n"),
            ("usr/local/bin/hello", b"#!/bin/sh\necho hi\n"),
        ]);
        let layer1_digest = format!("sha256:{:x}", Sha256::digest(&layer1));

        let layer2 = build_gzip_tar(&[
            ("etc/app.conf", b"version=2\n"),
            ("etc/.wh.obsolete.conf", b""),
            ("var/cache/.wh..wh..opq", b""),
            ("var/cache/fresh.txt", b"fresh\n"),
        ]);
        let layer2_digest = format!("sha256:{:x}", Sha256::digest(&layer2));

        let arch = current_oci_arch().to_string();
        let config_json = serde_json::to_vec(&serde_json::json!({
            "architecture": arch,
            "os": "linux",
            "config": {
                "Entrypoint": ["/usr/local/bin/hello"],
                "Cmd": ["--serve"],
                "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "APP_ENV=prod"],
                "WorkingDir": "/app",
                "User": "1000:1000"
            }
        }))
        .unwrap();
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_json));

        let arch_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len(),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer1_digest,
                    "size": layer1.len(),
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer2_digest,
                    "size": layer2.len(),
                }
            ]
        }))
        .unwrap();
        let arch_manifest_digest = format!("sha256:{:x}", Sha256::digest(&arch_manifest));

        let other_arch = if arch == "arm64" { "amd64" } else { "arm64" };
        let index_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "size": 123,
                    "platform": { "architecture": other_arch, "os": "linux" }
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": arch_manifest_digest,
                    "size": arch_manifest.len(),
                    "platform": { "architecture": arch, "os": "linux" }
                }
            ]
        }))
        .unwrap();
        let expected_index_digest = format!("sha256:{:x}", Sha256::digest(&index_json));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("hanzo:s3cr3t")
        );
        let token_val = "tok-oci-v2-verified";
        let m_dig = arch_manifest_digest.clone();
        let c_dig = config_digest.clone();
        let l1_dig = layer1_digest.clone();
        let l2_dig = layer2_digest.clone();

        let server = std::thread::spawn(move || {
            let mut served_l1 = false;
            let mut served_l2 = false;
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                let mut auth_hdr = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim().to_string();
                        }
                    }
                }
                let mut s = stream;
                if path.starts_with("/token") {
                    assert_eq!(auth_hdr, expected_basic);
                    let body = format!(r#"{{"token":"{token_val}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                    continue;
                }
                if auth_hdr != format!("Bearer {token_val}") {
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"mock-reg\",scope=\"repository:hanzo/demo:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                    continue;
                }
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzo/demo/manifests/v1" {
                    ("application/vnd.oci.image.index.v1+json", &index_json)
                } else if path == format!("/v2/hanzo/demo/manifests/{m_dig}") {
                    ("application/vnd.oci.image.manifest.v1+json", &arch_manifest)
                } else if path == format!("/v2/hanzo/demo/blobs/{c_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &config_json)
                } else if path == format!("/v2/hanzo/demo/blobs/{l1_dig}") {
                    served_l1 = true;
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer1)
                } else if path == format!("/v2/hanzo/demo/blobs/{l2_dig}") {
                    served_l2 = true;
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer2)
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                if served_l1 && served_l2 {
                    break;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let auth = CriAuthConfig {
            username: "hanzo".into(),
            password: "s3cr3t".into(),
            ..Default::default()
        };
        let pulled =
            pull_oci_image(tmp.path(), &format!("{addr}/hanzo/demo:v1"), Some(&auth)).unwrap();
        server.join().unwrap();

        assert_eq!(pulled.image_id, config_digest);
        assert_eq!(pulled.manifest_digest, arch_manifest_digest);
        assert_eq!(pulled.index_digest.as_deref(), Some(expected_index_digest.as_str()));
        assert_eq!(pulled.config.entrypoint, vec!["/usr/local/bin/hello"]);
        assert_eq!(pulled.config.cmd, vec!["--serve"]);
        assert_eq!(pulled.config.working_dir, "/app");
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/app.conf")).unwrap(),
            "version=2\n"
        );
        assert!(!pulled.rootfs_dir.join("etc/obsolete.conf").exists());
        assert!(!pulled.rootfs_dir.join("var/cache/old.txt").exists());
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("var/cache/fresh.txt")).unwrap(),
            "fresh\n"
        );
    }

    #[test]
    fn rejects_corrupted_layer_digest() {
        let good_layer = build_gzip_tar(&[("hello.txt", b"hello\n")]);
        let bad_digest =
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let config_json = serde_json::to_vec(&serde_json::json!({
            "architecture": current_oci_arch(),
            "os": "linux",
            "config": {}
        }))
        .unwrap();
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_json));
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": bad_digest,
                "size": good_layer.len(),
            }]
        }))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_dig = config_digest.clone();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                let mut s = stream;
                let body: &[u8] = if path == "/v2/tampered/img/manifests/latest" {
                    &manifest
                } else if path == format!("/v2/tampered/img/blobs/{cfg_dig}") {
                    &config_json
                } else if path == format!("/v2/tampered/img/blobs/{bad_digest}") {
                    &good_layer
                } else {
                    break;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                if path.contains(bad_digest) {
                    break;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let err = pull_oci_image(tmp.path(), &format!("{addr}/tampered/img:latest"), None)
            .unwrap_err();
        server.join().unwrap();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard(Vec<(&'static str, Option<String>)>);

    impl EnvGuard {
        fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
            let mut prev = Vec::with_capacity(vars.len());
            for &(k, v) in vars {
                prev.push((k, std::env::var(k).ok()));
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
            Self(prev)
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, prev) in self.0.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn parses_registries_yaml_mirrors_single_and_multiple_endpoints() {
        let yaml = r#"
mirrors:
  "oci.hanzo.ai":
    endpoint:
      - "https://git-ha.hanzo.zt:3031/" # local cluster Pure-PQ TLS 1.3 service
      - "https://10.43.92.88:3031"
      - "https://oci.hanzo.ai"
  docker.io:
    endpoint:
      - 'https://10.43.0.10:5000'
  ghcr.io:
    rewrite:
      "^v2/(.*)": "proxy/$1"
    endpoint: ["https://10.43.0.11:5000/", "https://ghcr.io"]
  "127.0.0.1:5000":
    endpoint:
    - http://127.0.0.1:5001
configs:
  "oci.hanzo.ai":
    auth:
      username: "robot"
"#;
        assert_eq!(
            parse_registries_yaml_mirrors(yaml, "oci.hanzo.ai").unwrap(),
            vec![
                "https://git-ha.hanzo.zt:3031",
                "https://10.43.92.88:3031",
                "https://oci.hanzo.ai",
            ]
        );
        assert_eq!(
            parse_registries_yaml_mirrors(yaml, "docker.io").unwrap(),
            vec!["https://10.43.0.10:5000"]
        );
        assert_eq!(
            parse_registries_yaml_mirrors(yaml, "ghcr.io").unwrap(),
            vec!["https://10.43.0.11:5000", "https://ghcr.io"]
        );
        assert_eq!(
            parse_registries_yaml_mirrors(yaml, "127.0.0.1:5000").unwrap(),
            vec!["http://127.0.0.1:5001"]
        );
        assert!(parse_registries_yaml_mirrors(yaml, "quay.io").unwrap().is_empty());

        let insecure_yaml = r#"
mirrors:
  "oci.hanzo.ai":
    endpoint:
      - "http://git.hanzo.zt:3030"
"#;
        let err = parse_registries_yaml_mirrors(insecure_yaml, "oci.hanzo.ai").unwrap_err();
        assert!(
            format!("{err:#}").contains("https:// Pure-PQ TLS 1.3"),
            "{err:#}"
        );
    }

    #[test]
    fn resolves_env_mirrors_with_precedence_over_registries_yaml() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let yaml_path = tmp.path().join("registries.yaml");
        fs::write(
            &yaml_path,
            r#"
mirrors:
  "oci.hanzo.ai":
    endpoint:
      - "https://10.43.92.88:3031"
      - "https://10.43.92.99:3031"
"#,
        )
        .unwrap();

        let _env = EnvGuard::set(&[
            (
                "HANZO_OCI_MIRRORS",
                Some(
                    "oci.hanzo.ai=https://git-ha.hanzo.zt:3031/, ghcr.io=https://10.43.0.1:5000, oci.hanzo.ai=https://10.43.92.88:3031",
                ),
            ),
            ("HANZO_OCI_REGISTRIES_FILE", yaml_path.to_str()),
        ]);

        assert_eq!(
            resolve_registry_mirrors("oci.hanzo.ai").unwrap(),
            vec![
                "https://git-ha.hanzo.zt:3031",
                "https://10.43.92.88:3031",
                "https://10.43.92.99:3031",
            ]
        );
        assert_eq!(
            resolve_registry_mirrors("ghcr.io").unwrap(),
            vec!["https://10.43.0.1:5000"]
        );

        let parsed = parse_image_ref("oci.hanzo.ai/hanzoai/vm:2.2.20").unwrap();
        assert_eq!(
            resolve_registry_endpoints(&parsed).unwrap(),
            vec![
                "https://git-ha.hanzo.zt:3031",
                "https://10.43.92.88:3031",
                "https://10.43.92.99:3031",
                "https://oci.hanzo.ai",
            ]
        );

        let _bad_env = EnvGuard::set(&[(
            "HANZO_OCI_MIRRORS",
            Some("oci.hanzo.ai=http://git.hanzo.zt:3030"),
        )]);
        assert!(resolve_registry_mirrors("oci.hanzo.ai").is_err());

        let _default_env = EnvGuard::set(&[
            ("HANZO_OCI_MIRRORS", None),
            ("HANZO_OCI_REGISTRIES_FILE", None),
            ("HANZO_REGISTRIES_YAML", None),
        ]);
        assert_eq!(
            registries_yaml_path(),
            PathBuf::from("/etc/hanzo/registries.yaml")
        );
    }

    #[test]
    fn rejects_plaintext_http_image_refs_and_preserves_tag_plus_digest() {
        let err = parse_image_ref("http://oci.hanzo.ai/hanzoai/vm:2.2.20").unwrap_err();
        assert!(
            format!("{err:#}").contains("https:// Pure-PQ TLS 1.3"),
            "{err:#}"
        );

        let digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let pinned =
            parse_image_ref(&format!("oci.hanzo.ai/hanzoai/kv:9.2.2@{digest}")).unwrap();
        assert_eq!(pinned.tag.as_deref(), Some("9.2.2"));
        assert_eq!(pinned.digest.as_deref(), Some(digest));
        assert_eq!(
            pinned.display_tag().as_deref(),
            Some("oci.hanzo.ai/hanzoai/kv:9.2.2")
        );
        assert_eq!(
            pinned.display_normalized(),
            format!("oci.hanzo.ai/hanzoai/kv:9.2.2@{digest}")
        );
    }

    #[test]
    fn pulls_oci_image_over_pure_pq_mlkem1024_tls13_with_hanzo_pq_ca_cert() {
        use crate::protocol::load_pq_tls_server_config;
        use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
        use rustls::{ServerConnection, StreamOwned};
        use std::io::Read;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (layer, layer_digest, config_json, config_digest, manifest) =
            build_single_layer_fixture("etc/pq.txt", b"mlkem1024-verified\n");

        let tmp = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Hanzo PQ ZAP Root CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut srv_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params.distinguished_name = DistinguishedName::new();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let ca_pem_path = tmp.path().join("ca.crt");
        let srv_cert_path = tmp.path().join("srv.crt");
        let srv_key_path = tmp.path().join("srv.key");
        fs::write(&ca_pem_path, ca_cert.pem()).unwrap();
        fs::write(&srv_cert_path, format!("{}{}", srv_cert.pem(), ca_cert.pem())).unwrap();
        fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();

        let tls_cfg = load_pq_tls_server_config(&srv_cert_path, &srv_key_path, None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg_dig = config_digest.clone();
        let lyr_dig = layer_digest.clone();

        let server = std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let conn = ServerConnection::new(std::sync::Arc::clone(&tls_cfg)).unwrap();
                let mut tls_stream = StreamOwned::new(conn, tcp);
                let mut req_buf = Vec::new();
                let mut byte = [0u8; 1];
                while tls_stream.read(&mut byte).unwrap_or(0) == 1 {
                    req_buf.push(byte[0]);
                    if req_buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if req_buf.is_empty() {
                    continue;
                }
                assert_eq!(
                    tls_stream.conn.negotiated_key_exchange_group().map(|g| g.name()),
                    Some(rustls::NamedGroup::MLKEM1024)
                );
                let req_str = String::from_utf8_lossy(&req_buf);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzoai/pq/manifests/v1" {
                    ("application/vnd.oci.image.manifest.v1+json", &manifest)
                } else if path == format!("/v2/hanzoai/pq/blobs/{cfg_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &config_json)
                } else if path == format!("/v2/hanzoai/pq/blobs/{lyr_dig}") {
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer)
                } else {
                    let _ = tls_stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                tls_stream.write_all(hdr.as_bytes()).unwrap();
                tls_stream.write_all(body).unwrap();
                let _ = tls_stream.flush();
                if path == format!("/v2/hanzoai/pq/blobs/{lyr_dig}") {
                    break;
                }
            }
        });

        let nonexistent_yaml = tmp.path().join("no-registries.yaml");
        let _env = EnvGuard::set(&[
            ("HANZO_PQ_CA_CERT", ca_pem_path.to_str()),
            ("HANZO_OCI_MIRRORS", None),
            ("HANZO_OCI_REGISTRIES_FILE", nonexistent_yaml.to_str()),
        ]);

        let images_dir = tmp.path().join("images");
        let pulled = pull_oci_image(
            &images_dir,
            &format!("https://localhost:{port}/hanzoai/pq:v1"),
            None,
        )
        .unwrap();
        server.join().unwrap();

        assert_eq!(pulled.image_id, config_digest);
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/pq.txt")).unwrap(),
            "mlkem1024-verified\n"
        );
    }

    #[test]
    fn rewrites_bearer_realm_origin_for_mirror() {
        assert_eq!(
            rewrite_realm_for_mirror(
                "https://factory.hanzo.ai/v2/token",
                "https://git-ha.hanzo.zt:3031"
            )
            .as_deref(),
            Some("https://git-ha.hanzo.zt:3031/v2/token")
        );
        assert_eq!(
            rewrite_realm_for_mirror(
                "https://factory.hanzo.ai:8443/v2/token?account=ci",
                "https://git-ha.hanzo.zt:3031/"
            )
            .as_deref(),
            Some("https://git-ha.hanzo.zt:3031/v2/token?account=ci")
        );
        assert_eq!(
            rewrite_realm_for_mirror("not-a-url", "https://git-ha.hanzo.zt:3031"),
            None
        );
        assert_eq!(
            rewrite_realm_for_mirror("https://factory.hanzo.ai/v2/token", ""),
            None
        );
    }

    fn build_single_layer_fixture(file_path: &str, content: &[u8]) -> (Vec<u8>, String, Vec<u8>, String, Vec<u8>) {
        let layer = build_gzip_tar(&[(file_path, content)]);
        let layer_digest = format!("sha256:{:x}", Sha256::digest(&layer));
        let config_json = serde_json::to_vec(&serde_json::json!({
            "architecture": current_oci_arch(),
            "os": "linux",
            "config": {}
        }))
        .unwrap();
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_json));
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": layer.len(),
            }]
        }))
        .unwrap();
        (layer, layer_digest, config_json, config_digest, manifest)
    }

    #[test]
    fn pulls_image_via_http_mirror_with_local_realm_rewrite_without_touching_upstream() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (layer, layer_digest, config_json, config_digest, manifest) =
            build_single_layer_fixture("etc/source.txt", b"from-local-mirror\n");

        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        upstream_listener.set_nonblocking(true).unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));

        let mirror_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let expected_basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("robot:tokenpass")
        );
        let token_val = "local-mirror-bearer-tok";
        let mirror_token_hits = Arc::new(AtomicUsize::new(0));
        let mirror_token_hits_srv = Arc::clone(&mirror_token_hits);
        let cfg_dig = config_digest.clone();
        let lyr_dig = layer_digest.clone();

        let mirror_server = std::thread::spawn(move || {
            for stream in mirror_listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                let mut auth_hdr = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim().to_string();
                        }
                    }
                }
                let mut s = stream;
                if path.starts_with("/v2/token") {
                    assert_eq!(auth_hdr, expected_basic);
                    assert!(path.contains("service=container_registry"), "path={path}");
                    assert!(path.contains("scope=repository"), "path={path}");
                    mirror_token_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let body = format!(r#"{{"token":"{token_val}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                    continue;
                }
                if auth_hdr != format!("Bearer {token_val}") {
                    // Advertise external WAN realm; client must rewrite origin to mirror_addr.
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"https://factory.hanzo.ai/v2/token\",service=\"container_registry\",scope=\"repository:hanzoai/demo:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = s.write_all(resp.as_bytes());
                    continue;
                }
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzoai/demo/manifests/v1" {
                    ("application/vnd.oci.image.manifest.v1+json", &manifest)
                } else if path == format!("/v2/hanzoai/demo/blobs/{cfg_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &config_json)
                } else if path == format!("/v2/hanzoai/demo/blobs/{lyr_dig}") {
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer)
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                if path == format!("/v2/hanzoai/demo/blobs/{lyr_dig}") {
                    break;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let nonexistent_yaml = tmp.path().join("no-registries.yaml");
        let env_map = format!("{upstream_addr}=http://{mirror_addr}");
        let _env = EnvGuard::set(&[
            ("HANZO_OCI_MIRRORS", Some(&env_map)),
            ("HANZO_OCI_REGISTRIES_FILE", nonexistent_yaml.to_str()),
        ]);

        let auth = CriAuthConfig {
            username: "robot".into(),
            password: "tokenpass".into(),
            ..Default::default()
        };
        let pulled = pull_oci_image(
            tmp.path(),
            &format!("{upstream_addr}/hanzoai/demo:v1"),
            Some(&auth),
        )
        .unwrap();
        mirror_server.join().unwrap();

        if upstream_listener.accept().is_ok() {
            upstream_hits.fetch_add(1, Ordering::SeqCst);
        }
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
        assert_eq!(mirror_token_hits.load(Ordering::SeqCst), 1);
        assert_eq!(pulled.image_id, config_digest);
        assert_eq!(pulled.normalized_ref, format!("{upstream_addr}/hanzoai/demo:v1"));
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/source.txt")).unwrap(),
            "from-local-mirror\n"
        );
    }

    #[test]
    fn falls_back_to_upstream_when_mirror_fails() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (layer, layer_digest, config_json, config_digest, manifest) =
            build_single_layer_fixture("etc/source.txt", b"from-upstream-fallback\n");

        let mirror_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let mirror_hits = Arc::new(AtomicUsize::new(0));
        let mirror_hits_srv = Arc::clone(&mirror_hits);
        let mirror_server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = mirror_listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);
                mirror_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });

        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let cfg_dig = config_digest.clone();
        let lyr_dig = layer_digest.clone();
        let upstream_server = std::thread::spawn(move || {
            for stream in upstream_listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                let mut s = stream;
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzoai/fallback/manifests/v1" {
                    ("application/vnd.oci.image.manifest.v1+json", &manifest)
                } else if path == format!("/v2/hanzoai/fallback/blobs/{cfg_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &config_json)
                } else if path == format!("/v2/hanzoai/fallback/blobs/{lyr_dig}") {
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer)
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                if path == format!("/v2/hanzoai/fallback/blobs/{lyr_dig}") {
                    break;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let yaml_path = tmp.path().join("registries.yaml");
        fs::write(
            &yaml_path,
            format!(
                "mirrors:\n  \"{upstream_addr}\":\n    endpoint:\n      - \"http://{mirror_addr}\"\n"
            ),
        )
        .unwrap();
        let _env = EnvGuard::set(&[
            ("HANZO_OCI_MIRRORS", None),
            ("HANZO_OCI_REGISTRIES_FILE", yaml_path.to_str()),
        ]);

        let pulled = pull_oci_image(
            tmp.path(),
            &format!("{upstream_addr}/hanzoai/fallback:v1"),
            None,
        )
        .unwrap();
        mirror_server.join().unwrap();
        upstream_server.join().unwrap();

        assert_eq!(mirror_hits.load(Ordering::SeqCst), 1);
        assert_eq!(pulled.image_id, config_digest);
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/source.txt")).unwrap(),
            "from-upstream-fallback\n"
        );
    }

    #[test]
    fn falls_back_to_advertised_realm_when_mirror_token_endpoint_returns_404() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (layer, layer_digest, config_json, config_digest, manifest) =
            build_single_layer_fixture("etc/source.txt", b"from-mirror-with-upstream-auth\n");

        let token_val = "advertised-realm-tok";
        let auth_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let auth_addr = auth_listener.local_addr().unwrap();
        let auth_hits = Arc::new(AtomicUsize::new(0));
        let auth_hits_srv = Arc::clone(&auth_hits);
        let auth_server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = auth_listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                let _ = reader.read_line(&mut req_line);
                assert!(req_line.contains("/v2/token"), "req_line={req_line}");
                auth_hits_srv.fetch_add(1, Ordering::SeqCst);
                let body = format!(r#"{{"token":"{token_val}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let mirror_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let mirror_404_hits = Arc::new(AtomicUsize::new(0));
        let mirror_404_hits_srv = Arc::clone(&mirror_404_hits);
        let cfg_dig = config_digest.clone();
        let lyr_dig = layer_digest.clone();
        let mirror_server = std::thread::spawn(move || {
            for stream in mirror_listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("");
                let mut auth_hdr = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = v.trim().to_string();
                        }
                    }
                }
                let mut s = stream;
                if path.starts_with("/v2/token") {
                    mirror_404_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                if auth_hdr != format!("Bearer {token_val}") {
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{auth_addr}/v2/token\",service=\"registry\",scope=\"repository:hanzoai/authfb:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                    continue;
                }
                let (ct, body): (&str, &[u8]) = if path == "/v2/hanzoai/authfb/manifests/v1" {
                    ("application/vnd.oci.image.manifest.v1+json", &manifest)
                } else if path == format!("/v2/hanzoai/authfb/blobs/{cfg_dig}") {
                    ("application/vnd.oci.image.config.v1+json", &config_json)
                } else if path == format!("/v2/hanzoai/authfb/blobs/{lyr_dig}") {
                    ("application/vnd.oci.image.layer.v1.tar+gzip", &layer)
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    continue;
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
                if path == format!("/v2/hanzoai/authfb/blobs/{lyr_dig}") {
                    break;
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let nonexistent_yaml = tmp.path().join("no-registries.yaml");
        let env_map = format!("{upstream_addr}=http://{mirror_addr}");
        let _env = EnvGuard::set(&[
            ("HANZO_OCI_MIRRORS", Some(&env_map)),
            ("HANZO_OCI_REGISTRIES_FILE", nonexistent_yaml.to_str()),
        ]);

        let pulled = pull_oci_image(
            tmp.path(),
            &format!("{upstream_addr}/hanzoai/authfb:v1"),
            None,
        )
        .unwrap();
        mirror_server.join().unwrap();
        auth_server.join().unwrap();

        assert_eq!(mirror_404_hits.load(Ordering::SeqCst), 1);
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);
        assert_eq!(pulled.image_id, config_digest);
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/source.txt")).unwrap(),
            "from-mirror-with-upstream-auth\n"
        );
    }

    #[test]
    fn pulls_layers_concurrently_and_unpacks_in_strict_oci_order() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::set(&[("HANZO_OCI_PULL_CONCURRENCY", Some("4"))]);

        // 4 synthetic layers with overwrites, single whiteout, opaque dir whiteout,
        // and re-creation of a previously whiteout'd file.
        // Layer 0 intentionally has higher latency than layers 1..3 so later layers
        // finish downloading FIRST, proving strict in-order OCI unpacking.
        let l0 = build_gzip_tar(&[
            ("etc/order.txt", b"layer-0\n"),
            ("etc/keep0.txt", b"from-0\n"),
            ("etc/delete-me.txt", b"stale-0\n"),
            ("etc/reborn.txt", b"v0\n"),
            ("var/cache/old-a.txt", b"old-a\n"),
        ]);
        let l1 = build_gzip_tar(&[
            ("etc/order.txt", b"layer-1\n"),
            ("etc/.wh.delete-me.txt", b""),
            ("etc/.wh.reborn.txt", b""),
            ("var/cache/old-b.txt", b"old-b\n"),
        ]);
        let l2 = build_gzip_tar(&[
            ("etc/order.txt", b"layer-2\n"),
            ("var/cache/.wh..wh..opq", b""),
            ("var/cache/fresh.txt", b"from-2\n"),
            ("etc/reborn.txt", b"v2\n"),
        ]);
        let l3 = build_gzip_tar(&[
            ("etc/order.txt", b"layer-3\n"),
            ("etc/final.txt", b"from-3\n"),
        ]);

        let layers_data: Vec<(String, Vec<u8>, Duration)> = vec![
            (
                format!("sha256:{:x}", Sha256::digest(&l0)),
                l0,
                Duration::from_millis(160),
            ),
            (
                format!("sha256:{:x}", Sha256::digest(&l1)),
                l1,
                Duration::from_millis(100),
            ),
            (
                format!("sha256:{:x}", Sha256::digest(&l2)),
                l2,
                Duration::from_millis(100),
            ),
            (
                format!("sha256:{:x}", Sha256::digest(&l3)),
                l3,
                Duration::from_millis(100),
            ),
        ];

        let config_json = serde_json::to_vec(&serde_json::json!({
            "architecture": current_oci_arch(),
            "os": "linux",
            "config": {}
        }))
        .unwrap();
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_json));
        let manifest_layers: Vec<serde_json::Value> = layers_data
            .iter()
            .map(|(dig, bytes, _)| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": dig,
                    "size": bytes.len(),
                })
            })
            .collect();
        let manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len(),
            },
            "layers": manifest_layers,
        }))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let layer_window: Arc<std::sync::Mutex<(Option<Instant>, Option<Instant>)>> =
            Arc::new(std::sync::Mutex::new((None, None)));

        let srv_stop = Arc::clone(&stop);
        let srv_in_flight = Arc::clone(&in_flight);
        let srv_max = Arc::clone(&max_in_flight);
        let srv_window = Arc::clone(&layer_window);
        let srv_cfg_dig = config_digest.clone();
        let srv_cfg = Arc::new(config_json);
        let srv_manifest = Arc::new(manifest_json);
        let srv_layers = Arc::new(layers_data);

        let server = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            for stream in listener.incoming().flatten() {
                if srv_stop.load(Ordering::Acquire) {
                    break;
                }
                let in_flight = Arc::clone(&srv_in_flight);
                let max_in_flight = Arc::clone(&srv_max);
                let window = Arc::clone(&srv_window);
                let cfg_dig = srv_cfg_dig.clone();
                let cfg = Arc::clone(&srv_cfg);
                let manifest = Arc::clone(&srv_manifest);
                let layers = Arc::clone(&srv_layers);
                handlers.push(std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                            break;
                        }
                    }
                    let mut s = stream;
                    let (ct, body): (&str, &[u8]) = if path == "/v2/hanzo/pipe/manifests/v1" {
                        ("application/vnd.oci.image.manifest.v1+json", manifest.as_slice())
                    } else if path == format!("/v2/hanzo/pipe/blobs/{cfg_dig}") {
                        ("application/vnd.oci.image.config.v1+json", cfg.as_slice())
                    } else if let Some((_, bytes, delay)) = layers
                        .iter()
                        .find(|(dig, _, _)| path == format!("/v2/hanzo/pipe/blobs/{dig}"))
                    {
                        let t_start = Instant::now();
                        {
                            let mut w = window.lock().unwrap();
                            w.0.get_or_insert(t_start);
                        }
                        let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                        max_in_flight.fetch_max(cur, Ordering::AcqRel);
                        std::thread::sleep(*delay);
                        in_flight.fetch_sub(1, Ordering::AcqRel);
                        {
                            let mut w = window.lock().unwrap();
                            w.1 = Some(Instant::now());
                        }
                        ("application/vnd.oci.image.layer.v1.tar+gzip", bytes.as_slice())
                    } else {
                        let _ = s.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(body);
                }));
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let pulled =
            pull_oci_image(tmp.path(), &format!("{addr}/hanzo/pipe:v1"), None).unwrap();
        let total_elapsed = started.elapsed();

        stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(addr);
        server.join().unwrap();

        let observed_peak = max_in_flight.load(Ordering::Acquire);
        let (first_layer_at, last_layer_at) = *layer_window.lock().unwrap();
        let layer_span = last_layer_at
            .unwrap()
            .saturating_duration_since(first_layer_at.unwrap());
        eprintln!(
            "BENCH oci_concurrent_pull: peak={observed_peak} layer_span={layer_span:?} total={total_elapsed:?} (sequential_sum=460ms)"
        );
        assert!(
            observed_peak >= 2,
            "expected >=2 concurrent in-flight layer GETs, observed {observed_peak}"
        );
        // Sequential sum of per-layer delays is 160 + 100 + 100 + 100 = 460ms;
        // concurrent 4-way pull overlaps all 4 transfers into ~160ms.
        assert!(
            layer_span < Duration::from_millis(380),
            "expected concurrent layer download span << 460ms sequential sum, got {layer_span:?} (peak={observed_peak}, total={total_elapsed:?})"
        );

        // Verify strict OCI layer ordering 0 -> 1 -> 2 -> 3 despite layer 0 finishing last.
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/order.txt")).unwrap(),
            "layer-3\n"
        );
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/keep0.txt")).unwrap(),
            "from-0\n"
        );
        assert!(!pulled.rootfs_dir.join("etc/delete-me.txt").exists());
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/reborn.txt")).unwrap(),
            "v2\n"
        );
        assert!(!pulled.rootfs_dir.join("var/cache/old-a.txt").exists());
        assert!(!pulled.rootfs_dir.join("var/cache/old-b.txt").exists());
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("var/cache/fresh.txt")).unwrap(),
            "from-2\n"
        );
        assert_eq!(
            fs::read_to_string(pulled.rootfs_dir.join("etc/final.txt")).unwrap(),
            "from-3\n"
        );

        // Verify no leftover staging directories or .blob files remain.
        for entry in fs::read_dir(tmp.path()).unwrap().flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            assert!(!s.starts_with(".pull-"), "leftover staging dir {s}");
        }
    }

    #[test]
    fn cancels_concurrent_layer_downloads_and_cleans_staging_on_error() {
        use std::sync::Arc;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::set(&[("HANZO_OCI_PULL_CONCURRENCY", Some("2"))]);

        let good = build_gzip_tar(&[("a.txt", b"ok\n")]);
        let good_dig = format!("sha256:{:x}", Sha256::digest(&good));
        let bad_dig =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

        let config_json = serde_json::to_vec(&serde_json::json!({
            "architecture": current_oci_arch(),
            "os": "linux",
            "config": {}
        }))
        .unwrap();
        let config_digest = format!("sha256:{:x}", Sha256::digest(&config_json));
        let manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_json.len(),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": good_dig,
                    "size": good.len(),
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": bad_dig,
                    "size": good.len(),
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": good_dig,
                    "size": good.len(),
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": good_dig,
                    "size": good.len(),
                }
            ]
        }))
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::clone(&stop);
        let cfg_dig = config_digest.clone();
        let g_dig = good_dig.clone();
        let b_dig = bad_dig.clone();
        let srv = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            for stream in listener.incoming().flatten() {
                if srv_stop.load(Ordering::Acquire) {
                    break;
                }
                let cfg_dig = cfg_dig.clone();
                let g_dig = g_dig.clone();
                let b_dig = b_dig.clone();
                let cfg = config_json.clone();
                let manifest = manifest_json.clone();
                let good_bytes = good.clone();
                handlers.push(std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        return;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("").to_string();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                            break;
                        }
                    }
                    let mut s = stream;
                    let body: &[u8] = if path == "/v2/hanzo/fail/manifests/v1" {
                        &manifest
                    } else if path == format!("/v2/hanzo/fail/blobs/{cfg_dig}") {
                        &cfg
                    } else if path == format!("/v2/hanzo/fail/blobs/{g_dig}")
                        || path == format!("/v2/hanzo/fail/blobs/{b_dig}")
                    {
                        &good_bytes
                    } else {
                        let _ = s.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        return;
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(body);
                }));
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let err = pull_oci_image(tmp.path(), &format!("{addr}/hanzo/fail:v1"), None).unwrap_err();
        stop.store(true, Ordering::Release);
        let _ = std::net::TcpStream::connect(addr);
        srv.join().unwrap();

        let msg = format!("{err:#}");
        assert!(msg.contains("downloading layer 1"), "unexpected err: {msg}");
        assert!(msg.contains("digest mismatch"), "unexpected err: {msg}");

        // Staging dir must be cleaned up on error.
        for entry in fs::read_dir(tmp.path()).unwrap().flatten() {
            let s = entry.file_name().to_string_lossy().to_string();
            assert!(!s.starts_with(".pull-"), "leftover staging dir {s}");
        }
    }
}
