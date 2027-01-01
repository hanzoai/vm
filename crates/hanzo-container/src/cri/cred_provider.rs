//! Native Kubelet `CredentialProvider` (`credentialprovider.kubelet.k8s.io/v1`)
//! for `oci.hanzo.ai/*` backed by native Hanzo IAM over Pure-PQ ZAP.
//!
//! Eliminates static PATs, `ghcr-secret`, `dockerconfigjson` Kubernetes Secrets,
//! and refresh cronjobs: kubelet invokes `hanzo-container oci-cred-provider`,
//! which exchanges a short-lived workload/node identity assertion (RFC 7523
//! `jwt-bearer`) at Hanzo IAM `POST /v1/iam/oauth/token` for a least-privilege
//! `read:package` IAM JWT and returns a short-lived (`15m`, `Registry`-scoped)
//! `CredentialProviderResponse`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};

use crate::cri::oci::{parse_image_ref, OciImageRef};
use crate::cri::oci_zap::{
    build_pure_pq_client_config, decode_op_response, decode_stream_frame, dial_pure_pq_tls_stream,
    discover_pq_tls_bundle_with, encode_op_request, normalize_zap_addr, parse_truthy,
    percent_encode_query_value, read_zap_frame, write_zap_frame, PqTlsBundle, ZapConnectError,
    DEFAULT_PQ_TLS_DIR, DEFAULT_ZAP_SERVER_NAME, EDGE_FLAG_STREAMING, STREAM_FLAG_CANCEL,
    STREAM_FLAG_END,
};
use crate::cri::registry::build_https_strict_agent;
use crate::cri::registry::cloud::{is_valid_jwt_format, is_valid_repository};

/// Kubernetes kubelet external credential provider API version.
pub const CREDENTIAL_PROVIDER_API_VERSION: &str = "credentialprovider.kubelet.k8s.io/v1";

/// Request kind sent by kubelet on stdin.
pub const CREDENTIAL_PROVIDER_REQUEST_KIND: &str = "CredentialProviderRequest";

/// Response kind emitted to kubelet on stdout.
pub const CREDENTIAL_PROVIDER_RESPONSE_KIND: &str = "CredentialProviderResponse";

/// Kubelet cache key scope (`Registry` caches credentials per registry host).
pub const CACHE_KEY_TYPE_REGISTRY: &str = "Registry";

/// Default kubelet credential cache TTL (15 minutes).
pub const DEFAULT_CACHE_DURATION_SECS: u64 = 15 * 60;

/// Minimum kubelet credential cache TTL when IAM returns a shorter lifetime.
const MIN_CACHE_DURATION_SECS: u64 = 60;

/// Only registry authorized by this credential provider (fail-closed elsewhere).
pub const OCI_HANZO_REGISTRY: &str = "oci.hanzo.ai";

/// Canonical Hanzo IAM OAuth token endpoint path and ZAP operation ID.
pub const IAM_TOKEN_PATH: &str = "/v1/iam/oauth/token";
pub const IAM_TOKEN_OP_ID: &str = "POST /v1/iam/oauth/token";

/// RFC 7523 workload identity grant type (zero static client secrets or PATs).
pub const IAM_GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Least-privilege OCI pull scope requested from Hanzo IAM.
pub const IAM_OCI_PULL_SCOPE: &str = "read:package";

/// Default Host header presented to Hanzo IAM over ZAP.
pub const DEFAULT_IAM_HOST: &str = "hanzo.id";

/// Default local Unix domain socket for native Hanzo IAM ZAP.
pub const DEFAULT_IAM_UDS_PATH: &str = "/run/hanzo/iam.sock";

/// Default internal `.zt` Pure-PQ mTLS 1.3 ZAP addresses for Hanzo IAM.
pub const DEFAULT_IAM_ZAP_ADDRS: [&str; 2] = ["iam.zt:9653", "iam.hanzo.zt:9653"];

/// Default rotated workload/node assertion paths (matches `hanzoai/iam/pkg/workload`).
const DEFAULT_ASSERTION_PATHS: [&str; 2] = [
    "/var/run/secrets/hanzo/iam/token",
    "/etc/hanzo/iam/node-assertion.jwt",
];

/// Standard non-marker username carried alongside the IAM JWT in `CredentialProviderResponse`.
pub const DEFAULT_CREDENTIAL_USERNAME: &str = "hanzo-iam";

/// Sentinel username for the K3s exclusive-`RegistryToken` adapter (`cloud.rs`).
pub const CLOUD_IAM_MARKER_USERNAME: &str = "hanzo-cloud-iam-v1";

const MAX_STDIN_BYTES: u64 = 256 * 1024;
const MAX_IAM_RESPONSE_BYTES: usize = 1024 * 1024;
const IAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IAM_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// `credentialprovider.kubelet.k8s.io/v1` `CredentialProviderRequest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProviderRequest {
    pub api_version: String,
    pub kind: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_token: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_account_annotations: BTreeMap<String, String>,
}

/// `credentialprovider.kubelet.k8s.io/v1` `AuthConfig` entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProviderAuthConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

/// `credentialprovider.kubelet.k8s.io/v1` `CredentialProviderResponse`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProviderResponse {
    pub api_version: String,
    pub kind: String,
    pub cache_key_type: String,
    pub cache_duration: String,
    pub auth: BTreeMap<String, CredentialProviderAuthConfig>,
}

/// Runtime options for `hanzo-container oci-cred-provider`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialProviderOptions {
    /// Emit `hanzo-cloud-iam-v1` as `username` for the K3s exclusive-`RegistryToken` adapter.
    pub cloud_iam_marker: bool,
}

/// Short-lived IAM JWT returned by Hanzo IAM `/v1/iam/oauth/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamToken {
    pub access_token: String,
    pub expires_in: Option<u64>,
}

/// Transport selected for contacting native Hanzo IAM (zero plaintext HTTP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IamTransport {
    /// Native Hanzo IAM over local Unix domain socket speaking binary ZAP (`0x82`/`0x83`).
    UnixZap {
        socket_path: PathBuf,
        host_header: String,
    },
    /// Native Hanzo IAM over `.zt` Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65/87`) binary ZAP.
    PqTcpZap {
        addrs: Vec<String>,
        host_header: String,
        server_name: String,
        tls: PqTlsBundle,
    },
    /// Explicit HTTPS-only (`MLKEM1024` preferred, no redirects, no proxy) fallback.
    Https { token_url: String },
}

/// Parse a kubelet `CredentialProviderRequest` JSON payload.
pub fn parse_request(raw: &[u8]) -> Result<CredentialProviderRequest> {
    ensure!(!raw.is_empty(), "empty CredentialProviderRequest on stdin");
    serde_json::from_slice(raw).context("parsing CredentialProviderRequest JSON")
}

/// Strictly validate a `CredentialProviderRequest` and fail closed for any registry
/// other than `oci.hanzo.ai`.
pub fn validate_request(req: &CredentialProviderRequest) -> Result<OciImageRef> {
    ensure!(
        req.api_version == CREDENTIAL_PROVIDER_API_VERSION,
        "unsupported CredentialProviderRequest apiVersion '{}' (expected '{CREDENTIAL_PROVIDER_API_VERSION}')",
        req.api_version
    );
    ensure!(
        req.kind == CREDENTIAL_PROVIDER_REQUEST_KIND,
        "unexpected CredentialProviderRequest kind '{}' (expected '{CREDENTIAL_PROVIDER_REQUEST_KIND}')",
        req.kind
    );
    let raw_image = req.image.trim();
    ensure!(
        !raw_image.is_empty(),
        "CredentialProviderRequest image must not be empty"
    );
    ensure!(
        !raw_image.starts_with("http://"),
        "plaintext http:// image reference is forbidden"
    );

    let parsed = parse_image_ref(raw_image)?;
    ensure!(
        parsed.scheme == "https",
        "oci-cred-provider requires https:// transport for '{}'",
        parsed.registry
    );
    ensure!(
        parsed.registry.eq_ignore_ascii_case(OCI_HANZO_REGISTRY)
            && parsed.api_host.eq_ignore_ascii_case(OCI_HANZO_REGISTRY),
        "oci-cred-provider only serves {OCI_HANZO_REGISTRY}/* (refusing '{}')",
        parsed.registry
    );
    ensure!(
        is_valid_repository(&parsed.repository),
        "invalid {OCI_HANZO_REGISTRY} repository '{}'",
        parsed.repository
    );
    Ok(parsed)
}

/// Compute a kubelet `cacheDuration` string (default `15m`, clamped below token expiry).
pub fn format_cache_duration(expires_in: Option<u64>) -> String {
    let secs = match expires_in {
        None => DEFAULT_CACHE_DURATION_SECS,
        Some(ttl) => ttl
            .saturating_sub(60)
            .clamp(MIN_CACHE_DURATION_SECS, DEFAULT_CACHE_DURATION_SECS),
    };
    if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Build a `credentialprovider.kubelet.k8s.io/v1` `CredentialProviderResponse`
/// scoped to `Registry` (`oci.hanzo.ai`).
pub fn build_response(
    token: &IamToken,
    options: CredentialProviderOptions,
) -> Result<CredentialProviderResponse> {
    ensure!(
        is_valid_jwt_format(&token.access_token),
        "IAM returned an invalid access token format"
    );
    let username = if options.cloud_iam_marker {
        CLOUD_IAM_MARKER_USERNAME
    } else {
        DEFAULT_CREDENTIAL_USERNAME
    };
    let mut auth = BTreeMap::new();
    auth.insert(
        OCI_HANZO_REGISTRY.to_string(),
        CredentialProviderAuthConfig {
            username: username.to_string(),
            password: token.access_token.clone(),
        },
    );
    Ok(CredentialProviderResponse {
        api_version: CREDENTIAL_PROVIDER_API_VERSION.to_string(),
        kind: CREDENTIAL_PROVIDER_RESPONSE_KIND.to_string(),
        cache_key_type: CACHE_KEY_TYPE_REGISTRY.to_string(),
        cache_duration: format_cache_duration(token.expires_in),
        auth,
    })
}

/// Resolve the short-lived workload/node JWT assertion from the kubelet request or
/// rotated assertion file (zero static PATs or K8s Secrets).
pub fn resolve_workload_assertion(req: &CredentialProviderRequest) -> Result<String> {
    let defaults: Vec<PathBuf> = DEFAULT_ASSERTION_PATHS.iter().map(PathBuf::from).collect();
    resolve_workload_assertion_with(req, |k| std::env::var(k).ok(), &defaults)
}

fn resolve_workload_assertion_with(
    req: &CredentialProviderRequest,
    env: impl Fn(&str) -> Option<String>,
    default_paths: &[PathBuf],
) -> Result<String> {
    if let Some(ref raw) = req.service_account_token {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            ensure!(
                is_valid_jwt_format(trimmed),
                "kubelet serviceAccountToken is not a valid JWT assertion"
            );
            return Ok(trimmed.to_string());
        }
    }

    for var in ["HANZO_IAM_ASSERTION_FILE", "HANZO_SA_TOKEN"] {
        if let Some(path_str) = env(var)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            let path = Path::new(&path_str);
            let raw = fs::read_to_string(path).with_context(|| {
                format!("reading workload assertion from {var} ({})", path.display())
            })?;
            let trimmed = raw.trim();
            ensure!(
                is_valid_jwt_format(trimmed),
                "workload assertion in {var} ({}) is not a valid JWT",
                path.display()
            );
            return Ok(trimmed.to_string());
        }
    }

    for path in default_paths {
        if path.is_file() {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("reading workload assertion from {}", path.display()))?;
            let trimmed = raw.trim();
            ensure!(
                is_valid_jwt_format(trimmed),
                "workload assertion in {} is not a valid JWT",
                path.display()
            );
            return Ok(trimmed.to_string());
        }
    }

    bail!(
        "no workload/node IAM assertion found (provide kubelet serviceAccountToken, \
         HANZO_IAM_ASSERTION_FILE, HANZO_SA_TOKEN, or {})",
        DEFAULT_ASSERTION_PATHS[0]
    )
}

/// Encode the RFC 7523 `jwt-bearer` form payload requesting `read:package`.
pub fn build_token_exchange_form(assertion: &str, resource: Option<&str>) -> String {
    let mut form = format!(
        "grant_type={}&assertion={}&scope={}",
        percent_encode_query_value(IAM_GRANT_TYPE_JWT_BEARER),
        percent_encode_query_value(assertion.trim()),
        percent_encode_query_value(IAM_OCI_PULL_SCOPE),
    );
    if let Some(res) = resource.map(str::trim).filter(|s| !s.is_empty()) {
        form.push_str("&resource=");
        form.push_str(&percent_encode_query_value(res));
    }
    form
}

#[derive(Deserialize)]
struct RawIamTokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Parse an IAM `/v1/iam/oauth/token` response without ever echoing credentials in errors.
pub fn parse_iam_token_response(status: u32, body: &[u8]) -> Result<IamToken> {
    ensure!(
        status == 200,
        "Hanzo IAM workload token exchange refused with status {status}"
    );
    let parsed: RawIamTokenResponse = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("Hanzo IAM returned malformed JSON token response"))?;
    let token = parsed.access_token.trim().to_string();
    ensure!(
        is_valid_jwt_format(&token),
        "Hanzo IAM workload token exchange returned no valid JWT"
    );
    Ok(IamToken {
        access_token: token,
        expires_in: parsed.expires_in.filter(|&n| n > 0),
    })
}

/// Plan the native Hanzo IAM transport (UDS ZAP -> Pure-PQ mTLS 1.3 ZAP -> strict HTTPS).
/// Plaintext `http://` is unconditionally rejected.
pub fn plan_iam_transport() -> Result<IamTransport> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    plan_iam_transport_with(
        |k| std::env::var(k).ok(),
        home.as_deref(),
        Path::new(DEFAULT_PQ_TLS_DIR),
        Path::new(DEFAULT_IAM_UDS_PATH),
    )
}

fn plan_iam_transport_with(
    env: impl Fn(&str) -> Option<String>,
    home: Option<&Path>,
    default_pq_dir: &Path,
    default_uds_path: &Path,
) -> Result<IamTransport> {
    let get = |k: &str| -> Option<String> {
        env(k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let host_header = get("HANZO_IAM_HOST").unwrap_or_else(|| DEFAULT_IAM_HOST.to_string());
    let server_name = get("HANZO_IAM_ZAP_SERVER_NAME")
        .or_else(|| get("ZAP_TLS_SERVER_NAME"))
        .unwrap_or_else(|| DEFAULT_ZAP_SERVER_NAME.to_string());
    let zap_only = parse_truthy(get("HANZO_ZAP_ONLY").as_deref());

    if let Some(raw_zap) = get("HANZO_IAM_ZAP_ADDR") {
        if let Some(path) = parse_unix_zap_path(&raw_zap) {
            return Ok(IamTransport::UnixZap {
                socket_path: path,
                host_header,
            });
        }
        let mut addrs = Vec::new();
        for item in raw_zap.split(',') {
            if let Some(addr) = normalize_zap_addr(item).filter(|a| !addrs.contains(a)) {
                addrs.push(addr);
            }
        }
        ensure!(
            !addrs.is_empty(),
            "HANZO_IAM_ZAP_ADDR did not contain any valid address"
        );
        let tls = discover_pq_tls_bundle_with(&env, home, default_pq_dir).ok_or_else(|| {
            anyhow::anyhow!(
                "HANZO_IAM_ZAP_ADDR requires Pure-PQ mTLS certificates in HANZO_PQ_TLS_DIR, \
                 ZAP_TLS_DIR, or {DEFAULT_PQ_TLS_DIR}"
            )
        })?;
        return Ok(IamTransport::PqTcpZap {
            addrs,
            host_header,
            server_name,
            tls,
        });
    }

    if default_uds_path.exists() {
        return Ok(IamTransport::UnixZap {
            socket_path: default_uds_path.to_path_buf(),
            host_header,
        });
    }

    if let Some(tls) = discover_pq_tls_bundle_with(&env, home, default_pq_dir) {
        return Ok(IamTransport::PqTcpZap {
            addrs: DEFAULT_IAM_ZAP_ADDRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            host_header,
            server_name,
            tls,
        });
    }

    if let Some(raw_url) = get("HANZO_IAM_URL") {
        ensure!(
            !zap_only,
            "HANZO_ZAP_ONLY=1 forbids HTTPS fallback; configure HANZO_IAM_ZAP_ADDR or PQ mTLS certs"
        );
        let rest = raw_url.strip_prefix("https://").ok_or_else(|| {
            anyhow::anyhow!("HANZO_IAM_URL must use https:// (plaintext http:// is forbidden)")
        })?;
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        ensure!(!host.is_empty(), "HANZO_IAM_URL is missing a host");
        let base = raw_url.trim_end_matches('/');
        let token_url = if base.ends_with(IAM_TOKEN_PATH) {
            base.to_string()
        } else {
            format!("{base}{IAM_TOKEN_PATH}")
        };
        return Ok(IamTransport::Https { token_url });
    }

    bail!(
        "no native Hanzo IAM transport available (expected {DEFAULT_IAM_UDS_PATH}, \
         Pure-PQ mTLS bundle in {DEFAULT_PQ_TLS_DIR}, HANZO_IAM_ZAP_ADDR, or https:// HANZO_IAM_URL)"
    )
}

fn parse_unix_zap_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("zap+unix://")
        .or_else(|| trimmed.strip_prefix("unix://"))
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(rest));
    }
    if trimmed.starts_with('/') {
        return Some(PathBuf::from(trimmed));
    }
    None
}

/// Exchange an RFC 7523 workload assertion over a binary ZAP (`0x82`/`0x83`) stream.
pub fn exchange_iam_token_over_zap_stream<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    form_body: &[u8],
) -> Result<IamToken> {
    let headers = [
        ("Host", host_header),
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Accept", "application/json"),
    ];
    let req_bytes = encode_op_request(
        false,
        0,
        0,
        IAM_TOKEN_OP_ID,
        "",
        "",
        "oci-cred-1",
        &headers,
        form_body,
    );
    let mut wbuf = Vec::with_capacity(req_bytes.len() + 4);
    let mut rbuf = Vec::with_capacity(4096);
    write_zap_frame(stream, &mut wbuf, &req_bytes).context("writing IAM ZAP token request")?;
    ensure!(
        read_zap_frame(stream, &mut rbuf).context("reading IAM ZAP token response")?,
        "Hanzo IAM closed ZAP connection before OpResponse"
    );

    let op_resp = decode_op_response(&rbuf)?;
    let status = if op_resp.status == 0 {
        200
    } else {
        op_resp.status
    };
    let edge_flags = op_resp.edge_flags;
    ensure!(
        op_resp.payload.len() <= MAX_IAM_RESPONSE_BYTES,
        "Hanzo IAM ZAP token response exceeded size limit"
    );
    let mut body = op_resp.payload.to_vec();

    if edge_flags & EDGE_FLAG_STREAMING != 0 {
        loop {
            ensure!(
                read_zap_frame(stream, &mut rbuf)?,
                "Hanzo IAM truncated streaming ZAP token response"
            );
            let frame = decode_stream_frame(&rbuf)?;
            ensure!(
                frame.flags & STREAM_FLAG_CANCEL == 0,
                "Hanzo IAM cancelled streaming ZAP token response"
            );
            ensure!(
                body.len().saturating_add(frame.data.len()) <= MAX_IAM_RESPONSE_BYTES,
                "Hanzo IAM ZAP token response exceeded size limit"
            );
            body.extend_from_slice(frame.data);
            if frame.flags & STREAM_FLAG_END != 0 {
                break;
            }
        }
    }

    parse_iam_token_response(status, &body)
}

fn exchange_iam_token(transport: &IamTransport, form_body: &str) -> Result<IamToken> {
    match transport {
        IamTransport::UnixZap {
            socket_path,
            host_header,
        } => {
            #[cfg(unix)]
            {
                use std::os::unix::net::UnixStream;
                let mut stream = UnixStream::connect(socket_path).with_context(|| {
                    format!("connecting to Hanzo IAM UDS {}", socket_path.display())
                })?;
                let _ = stream.set_read_timeout(Some(IAM_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IAM_IO_TIMEOUT));
                exchange_iam_token_over_zap_stream(&mut stream, host_header, form_body.as_bytes())
            }
            #[cfg(not(unix))]
            {
                let _ = (socket_path, host_header);
                bail!("Unix domain socket Hanzo IAM ZAP transport is only supported on Unix")
            }
        }
        IamTransport::PqTcpZap {
            addrs,
            host_header,
            server_name,
            tls,
        } => {
            let tls_cfg = build_pure_pq_client_config(tls)?;
            let sni = ServerName::try_from(server_name.clone()).map_err(|_| {
                anyhow::anyhow!("invalid Hanzo IAM Pure-PQ ZAP server name '{server_name}'")
            })?;
            let mut last_err: Option<anyhow::Error> = None;
            for addr in addrs {
                match dial_pure_pq_tls_stream(
                    addr,
                    &sni,
                    &tls_cfg,
                    IAM_CONNECT_TIMEOUT,
                    IAM_IO_TIMEOUT,
                ) {
                    Ok(mut stream) => {
                        return exchange_iam_token_over_zap_stream(
                            &mut stream,
                            host_header,
                            form_body.as_bytes(),
                        );
                    }
                    Err(ZapConnectError::Fatal(err)) => {
                        return Err(err).with_context(|| {
                            format!("Pure-PQ mTLS handshake to Hanzo IAM {addr} failed closed")
                        });
                    }
                    Err(ZapConnectError::Unreachable(err)) => {
                        last_err = Some(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                anyhow::anyhow!("no reachable Hanzo IAM Pure-PQ ZAP endpoint in {addrs:?}")
            }))
        }
        IamTransport::Https { token_url } => {
            ensure!(
                token_url.starts_with("https://"),
                "plaintext http:// Hanzo IAM endpoint is forbidden"
            );
            let agent = build_https_strict_agent(IAM_CONNECT_TIMEOUT, IAM_IO_TIMEOUT)?;
            let resp = agent
                .post(token_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .send(form_body.as_bytes())
                .context("Hanzo IAM workload exchange unreachable")?;
            let status = u32::from(resp.status().as_u16());
            let body = resp
                .into_body()
                .with_config()
                .limit(MAX_IAM_RESPONSE_BYTES as u64)
                .read_to_vec()
                .context("reading Hanzo IAM token response")?;
            parse_iam_token_response(status, &body)
        }
    }
}

/// Process a raw JSON request using an injected token exchanger (used by both stdio and tests).
pub fn handle_request_with_exchanger(
    raw_stdin: &[u8],
    options: CredentialProviderOptions,
    exchange: impl FnOnce(&OciImageRef, &CredentialProviderRequest) -> Result<IamToken>,
) -> Result<CredentialProviderResponse> {
    let req = parse_request(raw_stdin)?;
    let image = validate_request(&req)?;
    let token = exchange(&image, &req)?;
    build_response(&token, options)
}

/// Execute the kubelet `CredentialProvider` plugin reading stdin and writing stdout JSON.
pub fn run_from_stdio(options: CredentialProviderOptions) -> Result<()> {
    let mut raw = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut raw)
        .context("reading CredentialProviderRequest from stdin")?;
    ensure!(
        (raw.len() as u64) <= MAX_STDIN_BYTES,
        "CredentialProviderRequest exceeded {MAX_STDIN_BYTES} byte limit"
    );

    let resource = std::env::var("HANZO_IAM_RESOURCE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let response = handle_request_with_exchanger(&raw, options, |_image, req| {
        let assertion = resolve_workload_assertion(req)?;
        let transport = plan_iam_transport()?;
        let form = build_token_exchange_form(&assertion, resource.as_deref());
        exchange_iam_token(&transport, &form)
    })?;

    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &response).context("encoding CredentialProviderResponse")?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::oci_zap::{decode_op_request, encode_op_response, encode_stream_frame};
    use std::collections::HashMap;
    use std::net::{TcpListener, TcpStream};

    const TEST_ASSERTION_JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6aGFuem86bm9kZSJ9.sig_assertion";
    const TEST_IAM_JWT: &str = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZG1pbi9oYW56by1yZWFkZXIiLCJzY29wZSI6InJlYWQ6cGFja2FnZSJ9.sig_iam";

    fn sample_request_json(image: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "apiVersion": CREDENTIAL_PROVIDER_API_VERSION,
            "kind": CREDENTIAL_PROVIDER_REQUEST_KIND,
            "image": image,
        }))
        .unwrap()
    }

    #[test]
    fn parses_valid_oci_hanzo_requests_and_emits_registry_cached_response() {
        for image in [
            "oci.hanzo.ai/hanzo-inc/cloud:1.2.3",
            "oci.hanzo.ai/hanzo-inc/cloud@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "oci.hanzo.ai/hanzoai/vm:2.2.24",
            "oci.hanzo.ai/hanzoai/kv:9.2.2",
        ] {
            let raw = sample_request_json(image);
            let resp = handle_request_with_exchanger(
                &raw,
                CredentialProviderOptions::default(),
                |parsed, _| {
                    assert_eq!(parsed.registry, OCI_HANZO_REGISTRY);
                    assert_eq!(parsed.scheme, "https");
                    Ok(IamToken {
                        access_token: TEST_IAM_JWT.to_string(),
                        expires_in: Some(3600),
                    })
                },
            )
            .unwrap();

            assert_eq!(resp.api_version, CREDENTIAL_PROVIDER_API_VERSION);
            assert_eq!(resp.kind, CREDENTIAL_PROVIDER_RESPONSE_KIND);
            assert_eq!(resp.cache_key_type, CACHE_KEY_TYPE_REGISTRY);
            assert_eq!(resp.cache_duration, "15m");
            assert_eq!(resp.auth.len(), 1);
            let entry = resp.auth.get(OCI_HANZO_REGISTRY).unwrap();
            assert_eq!(entry.username, DEFAULT_CREDENTIAL_USERNAME);
            assert_eq!(entry.password, TEST_IAM_JWT);

            let serialized: serde_json::Value = serde_json::to_value(&resp).unwrap();
            assert_eq!(serialized["apiVersion"], CREDENTIAL_PROVIDER_API_VERSION);
            assert_eq!(serialized["kind"], CREDENTIAL_PROVIDER_RESPONSE_KIND);
            assert_eq!(serialized["cacheKeyType"], "Registry");
            assert_eq!(serialized["cacheDuration"], "15m");
            assert_eq!(serialized["auth"]["oci.hanzo.ai"]["username"], "hanzo-iam");
            assert_eq!(serialized["auth"]["oci.hanzo.ai"]["password"], TEST_IAM_JWT);
        }
    }

    #[test]
    fn cloud_iam_marker_option_emits_sentinel_username_and_clamps_short_ttl() {
        let raw = sample_request_json("oci.hanzo.ai/hanzo-inc/cloud:1.0.0");
        let resp = handle_request_with_exchanger(
            &raw,
            CredentialProviderOptions {
                cloud_iam_marker: true,
            },
            |_, _| {
                Ok(IamToken {
                    access_token: TEST_IAM_JWT.to_string(),
                    expires_in: Some(360),
                })
            },
        )
        .unwrap();
        assert_eq!(resp.cache_duration, "5m");
        assert_eq!(
            resp.auth[OCI_HANZO_REGISTRY].username,
            CLOUD_IAM_MARKER_USERNAME
        );
        assert_eq!(format_cache_duration(None), "15m");
        assert_eq!(format_cache_duration(Some(1200)), "15m");
        assert_eq!(format_cache_duration(Some(360)), "5m");
        assert_eq!(format_cache_duration(Some(125)), "65s");
        assert_eq!(format_cache_duration(Some(30)), "1m");
    }

    #[test]
    fn fails_closed_on_non_oci_hanzo_registries_and_invalid_requests() {
        for forbidden_image in [
            "docker.io/library/alpine:latest",
            "alpine:latest",
            "ghcr.io/hanzoai/vm:2.2.24",
            "gcr.io/project/app:v1",
            "oci.hanzo.ai.evil.example/hanzoai/vm:2.2.24",
            "oci.hanzo.ai:8443/hanzoai/vm:2.2.24",
            "http://oci.hanzo.ai/hanzoai/vm:2.2.24",
            "http://127.0.0.1:5000/hanzoai/vm:2.2.24",
            "oci.hanzo.ai/hanzoai/../escape:v1",
            "oci.hanzo.ai/UPPERCASE/vm:v1",
            "",
        ] {
            let raw = sample_request_json(forbidden_image);
            let res = handle_request_with_exchanger(
                &raw,
                CredentialProviderOptions::default(),
                |_, _| {
                    panic!("token exchanger must never run for rejected image '{forbidden_image}'")
                },
            );
            assert!(
                res.is_err(),
                "expected fail-closed rejection for '{forbidden_image}'"
            );
        }

        // Wrong apiVersion / kind fail closed.
        let wrong_version = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "credentialprovider.kubelet.k8s.io/v1alpha1",
            "kind": CREDENTIAL_PROVIDER_REQUEST_KIND,
            "image": "oci.hanzo.ai/hanzoai/vm:2.2.24",
        }))
        .unwrap();
        assert!(validate_request(&parse_request(&wrong_version).unwrap()).is_err());

        let wrong_kind = serde_json::to_vec(&serde_json::json!({
            "apiVersion": CREDENTIAL_PROVIDER_API_VERSION,
            "kind": "CredentialProviderResponse",
            "image": "oci.hanzo.ai/hanzoai/vm:2.2.24",
        }))
        .unwrap();
        assert!(validate_request(&parse_request(&wrong_kind).unwrap()).is_err());
    }

    #[test]
    fn resolves_workload_assertion_with_strict_precedence_and_no_secret_leaks() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("env.jwt");
        let default_file = dir.path().join("default.jwt");
        fs::write(&env_file, format!("{TEST_ASSERTION_JWT}\n")).unwrap();
        fs::write(&default_file, "header.default_payload.sig\n").unwrap();

        // 1. Kubelet projected serviceAccountToken wins when present.
        let req_with_sa = CredentialProviderRequest {
            api_version: CREDENTIAL_PROVIDER_API_VERSION.into(),
            kind: CREDENTIAL_PROVIDER_REQUEST_KIND.into(),
            image: "oci.hanzo.ai/hanzoai/vm:2.2.24".into(),
            service_account_token: Some("hdr.kubelet_sa.sig".into()),
            service_account_annotations: BTreeMap::new(),
        };
        assert_eq!(
            resolve_workload_assertion_with(
                &req_with_sa,
                |_| None,
                std::slice::from_ref(&default_file)
            )
            .unwrap(),
            "hdr.kubelet_sa.sig"
        );

        // 2. HANZO_IAM_ASSERTION_FILE / HANZO_SA_TOKEN overrides default path.
        let req_no_sa = CredentialProviderRequest {
            service_account_token: None,
            ..req_with_sa
        };
        let mut env_map = HashMap::new();
        env_map.insert("HANZO_SA_TOKEN".to_string(), env_file.display().to_string());
        assert_eq!(
            resolve_workload_assertion_with(
                &req_no_sa,
                |k| env_map.get(k).cloned(),
                std::slice::from_ref(&default_file)
            )
            .unwrap(),
            TEST_ASSERTION_JWT
        );

        // 3. Default file used when no env var is set.
        assert_eq!(
            resolve_workload_assertion_with(
                &req_no_sa,
                |_| None,
                std::slice::from_ref(&default_file)
            )
            .unwrap(),
            "header.default_payload.sig"
        );

        // 4. Malformed token fails closed without leaking the secret value.
        let bad_file = dir.path().join("bad.jwt");
        fs::write(&bad_file, "not-a-jwt-secret-value").unwrap();
        let err = resolve_workload_assertion_with(&req_no_sa, |_| None, &[bad_file]).unwrap_err();
        assert!(!format!("{err:#}").contains("not-a-jwt-secret-value"));

        // 5. Missing assertion fails closed.
        assert!(resolve_workload_assertion_with(&req_no_sa, |_| None, &[]).is_err());
    }

    #[test]
    fn plans_zap_first_and_forbids_plaintext_http_iam_url() {
        let dir = tempfile::tempdir().unwrap();
        let uds = dir.path().join("iam.sock");
        let pq_dir = dir.path().join("pq");
        fs::create_dir_all(&pq_dir).unwrap();
        fs::write(pq_dir.join("tls.crt"), b"c").unwrap();
        fs::write(pq_dir.join("tls.key"), b"k").unwrap();
        fs::write(pq_dir.join("ca.crt"), b"ca").unwrap();

        // 1. Explicit unix:// HANZO_IAM_ZAP_ADDR selects UnixZap.
        let mut env = HashMap::new();
        env.insert(
            "HANZO_IAM_ZAP_ADDR".to_string(),
            format!("unix://{}", uds.display()),
        );
        assert!(matches!(
            plan_iam_transport_with(|k| env.get(k).cloned(), None, &pq_dir, &uds).unwrap(),
            IamTransport::UnixZap { socket_path, .. } if socket_path == uds
        ));

        // 2. Existing PQ bundle without UDS selects PqTcpZap (iam.zt:9653, iam.hanzo.zt:9653).
        let absent_uds = dir.path().join("missing.sock");
        assert!(matches!(
            plan_iam_transport_with(|_| None, None, &pq_dir, &absent_uds).unwrap(),
            IamTransport::PqTcpZap { addrs, .. } if addrs == vec!["iam.zt:9653", "iam.hanzo.zt:9653"]
        ));

        // 3. Plaintext http:// HANZO_IAM_URL is unconditionally rejected.
        let empty_dir = dir.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let mut http_env = HashMap::new();
        http_env.insert("HANZO_IAM_URL".to_string(), "http://hanzo.id".to_string());
        assert!(plan_iam_transport_with(
            |k| http_env.get(k).cloned(),
            None,
            &empty_dir,
            &absent_uds
        )
        .is_err());

        // 4. https:// HANZO_IAM_URL allowed when no ZAP transport and HANZO_ZAP_ONLY is unset.
        let mut https_env = HashMap::new();
        https_env.insert("HANZO_IAM_URL".to_string(), "https://hanzo.id".to_string());
        assert_eq!(
            plan_iam_transport_with(|k| https_env.get(k).cloned(), None, &empty_dir, &absent_uds)
                .unwrap(),
            IamTransport::Https {
                token_url: "https://hanzo.id/v1/iam/oauth/token".to_string(),
            }
        );

        // 5. HANZO_ZAP_ONLY=1 forbids HTTPS fallback.
        https_env.insert("HANZO_ZAP_ONLY".to_string(), "1".to_string());
        assert!(plan_iam_transport_with(
            |k| https_env.get(k).cloned(),
            None,
            &empty_dir,
            &absent_uds
        )
        .is_err());
    }

    #[test]
    fn exchanges_read_package_iam_jwt_over_binary_zap_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_form = build_token_exchange_form(TEST_ASSERTION_JWT, Some("oci.hanzo.ai"));
        let expected_form_srv = expected_form.clone();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut rbuf = Vec::new();
            let mut wbuf = Vec::new();
            assert!(read_zap_frame(&mut sock, &mut rbuf).unwrap());
            let req = decode_op_request(&rbuf).unwrap();
            assert_eq!(req.op_id, IAM_TOKEN_OP_ID);
            let hdrs = req.headers().unwrap();
            assert!(hdrs.contains(&("Host", DEFAULT_IAM_HOST)));
            assert!(hdrs.contains(&("Content-Type", "application/x-www-form-urlencoded")));
            assert_eq!(req.payload, expected_form_srv.as_bytes());

            // Split the JSON response across 0x83 head + 0x84 stream frame to exercise both.
            let json_body = format!(
                r#"{{"access_token":"{TEST_IAM_JWT}","token_type":"Bearer","expires_in":900}}"#
            );
            let split_at = json_body.len() / 2;
            let head = encode_op_response(
                200,
                EDGE_FLAG_STREAMING,
                &[("Content-Type", "application/json")],
                &json_body.as_bytes()[..split_at],
            );
            write_zap_frame(&mut sock, &mut wbuf, &head).unwrap();
            let tail = encode_stream_frame(
                req.stream_id,
                1,
                STREAM_FLAG_END,
                &json_body.as_bytes()[split_at..],
            );
            write_zap_frame(&mut sock, &mut wbuf, &tail).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let tok = exchange_iam_token_over_zap_stream(
            &mut client,
            DEFAULT_IAM_HOST,
            expected_form.as_bytes(),
        )
        .unwrap();
        server.join().unwrap();

        assert_eq!(tok.access_token, TEST_IAM_JWT);
        assert_eq!(tok.expires_in, Some(900));

        // Refusal never leaks response body credentials.
        let secret_err_body = br#"{"error":"invalid_grant","leak":"super-secret-value"}"#;
        let err = parse_iam_token_response(401, secret_err_body).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("401"));
        assert!(!msg.contains("super-secret-value"));
    }
}
