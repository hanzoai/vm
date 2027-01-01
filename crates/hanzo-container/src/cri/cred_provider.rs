//! Kubelet `CredentialProvider` (`credentialprovider.kubelet.k8s.io/v1`)
//! for `oci.hanzo.ai/*` over Pure-PQ ZAP (`iam.zt:9999`).
//!
//! Exchanges a rotated workload/node JWT assertion (RFC 7523 `jwt-bearer`)
//! at `POST /v1/iam/oauth/token` for a short-lived `read:package` IAM JWT
//! and emits a `Registry`-scoped (`15m`) `CredentialProviderResponse`.
//!
//! Configuration (only three optional env vars):
//! - `IAM_ADDR`: ZAP target (default `zap://iam.zt` -> `iam.zt:9999`, or `unix:///path`)
//! - `TLS_DIR`: Pure-PQ mTLS bundle directory (default `/etc/pq-zap-tls`)
//! - `TOKEN_FILE`: fallback assertion file when kubelet omits `serviceAccountToken`

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};

use crate::cri::oci::{parse_image_ref, OciImageRef};
use crate::cri::oci_zap::{
    build_pure_pq_client_config, decode_op_response, decode_stream_frame, dial_pure_pq_tls_stream,
    encode_op_request, percent_encode_query_value, read_zap_frame, write_zap_frame, PqTlsBundle,
    ZapConnectError, DEFAULT_PQ_TLS_DIR, DEFAULT_ZAP_SERVER_NAME, EDGE_FLAG_STREAMING,
    STREAM_FLAG_CANCEL, STREAM_FLAG_END,
};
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

/// Only registry served by this credential provider (fail-closed elsewhere).
pub const OCI_REGISTRY: &str = "oci.hanzo.ai";

/// Default Pure-PQ ZAP port for `host.zt` IAM mapping.
pub const DEFAULT_IAM_ZAP_PORT: u16 = 9999;

/// Default IAM ZAP address (`host.zt` maps to `:9999`).
pub const DEFAULT_IAM_ADDR: &str = "zap://iam.zt";

/// Default Pure-PQ mTLS bundle directory.
pub const DEFAULT_TLS_DIR: &str = "/etc/pq-zap-tls";

/// Default workload/node assertion path when kubelet omits `serviceAccountToken`.
pub const DEFAULT_TOKEN_FILE: &str = "/var/run/secrets/iam/token";

/// ZAP operation ID for RFC 7523 workload token exchange.
pub const IAM_TOKEN_OP_ID: &str = "POST /v1/iam/oauth/token";

/// RFC 7523 workload identity grant type (zero static secrets or PATs).
pub const IAM_GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Least-privilege OCI pull scope.
pub const IAM_OCI_PULL_SCOPE: &str = "read:package";

/// Username carried alongside the IAM JWT in `CredentialProviderResponse`.
pub const CREDENTIAL_USERNAME: &str = "iam";

const DEFAULT_IAM_HOST: &str = "iam.zt";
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

/// Short-lived IAM JWT returned by `/v1/iam/oauth/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamToken {
    pub access_token: String,
    pub expires_in: Option<u64>,
}

/// Pure-PQ ZAP transport for IAM token exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IamTransport {
    /// Local Unix domain socket speaking binary ZAP (`0x82`/`0x83`).
    UnixZap {
        socket_path: PathBuf,
        host_header: String,
    },
    /// Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65/87`) binary ZAP (`host.zt:9999`).
    PqZap {
        addr: String,
        host_header: String,
        server_name: String,
        tls: PqTlsBundle,
    },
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
        parsed.registry.eq_ignore_ascii_case(OCI_REGISTRY)
            && parsed.api_host.eq_ignore_ascii_case(OCI_REGISTRY),
        "oci-cred-provider only serves {OCI_REGISTRY}/* (refusing '{}')",
        parsed.registry
    );
    ensure!(
        is_valid_repository(&parsed.repository),
        "invalid {OCI_REGISTRY} repository '{}'",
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
pub fn build_response(token: &IamToken) -> Result<CredentialProviderResponse> {
    ensure!(
        is_valid_jwt_format(&token.access_token),
        "IAM returned an invalid access token format"
    );
    let mut auth = BTreeMap::new();
    auth.insert(
        OCI_REGISTRY.to_string(),
        CredentialProviderAuthConfig {
            username: CREDENTIAL_USERNAME.to_string(),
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

/// Resolve the short-lived workload/node JWT assertion from kubelet `serviceAccountToken`
/// or `TOKEN_FILE` (default `/var/run/secrets/iam/token`).
pub fn resolve_workload_assertion(req: &CredentialProviderRequest) -> Result<String> {
    resolve_workload_assertion_with(
        req,
        std::env::var("TOKEN_FILE").ok().as_deref(),
        Path::new(DEFAULT_TOKEN_FILE),
    )
}

fn resolve_workload_assertion_with(
    req: &CredentialProviderRequest,
    token_file_env: Option<&str>,
    default_path: &Path,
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

    let path = token_file_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| default_path.to_path_buf());
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("reading workload assertion from {}", path.display()))?;
    let trimmed = raw.trim();
    ensure!(
        is_valid_jwt_format(trimmed),
        "workload assertion in {} is not a valid JWT",
        path.display()
    );
    Ok(trimmed.to_string())
}

/// Encode the RFC 7523 `jwt-bearer` form payload requesting `read:package`
/// bound to the `oci.hanzo.ai` resource audience.
pub fn build_token_exchange_form(assertion: &str) -> String {
    format!(
        "grant_type={}&assertion={}&scope={}&resource={}",
        percent_encode_query_value(IAM_GRANT_TYPE_JWT_BEARER),
        percent_encode_query_value(assertion.trim()),
        percent_encode_query_value(IAM_OCI_PULL_SCOPE),
        percent_encode_query_value(OCI_REGISTRY),
    )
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
        "IAM workload token exchange refused with status {status}"
    );
    let parsed: RawIamTokenResponse = serde_json::from_slice(body)
        .map_err(|_| anyhow::anyhow!("IAM returned malformed JSON token response"))?;
    let token = parsed.access_token.trim().to_string();
    ensure!(
        is_valid_jwt_format(&token),
        "IAM workload token exchange returned no valid JWT"
    );
    Ok(IamToken {
        access_token: token,
        expires_in: parsed.expires_in.filter(|&n| n > 0),
    })
}

fn find_first_file(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn load_tls_bundle(dir: &Path) -> Option<PqTlsBundle> {
    let cert_path = find_first_file(dir, &["tls.crt", "client.crt", "cert.pem"])?;
    let key_path = find_first_file(dir, &["tls.key", "client.key", "key.pem"])?;
    let ca_path = find_first_file(dir, &["ca.crt", "ca.pem"])?;
    Some(PqTlsBundle {
        cert_path,
        key_path,
        ca_path,
    })
}

fn parse_unix_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("zap+unix://")
        .or_else(|| trimmed.strip_prefix("unix://"))
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(rest));
    }
    trimmed.starts_with('/').then(|| PathBuf::from(trimmed))
}

fn normalize_iam_zap_addr(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "IAM_ADDR must not be empty");
    ensure!(
        !trimmed.starts_with("http://") && !trimmed.starts_with("https://"),
        "IAM_ADDR must be a Pure-PQ ZAP or unix:// address (HTTP is forbidden)"
    );
    let mut s = trimmed;
    for prefix in [
        "zap+native+pq+zt://",
        "zap+purepq+zt://",
        "zap+purepq://",
        "zap+pq://",
        "zap+tcp://",
        "zap://",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    ensure!(!s.is_empty(), "IAM_ADDR missing host");
    ensure!(
        !s.contains(['/', '?', '#']) && !s.chars().any(char::is_whitespace),
        "invalid IAM_ADDR '{raw}'"
    );

    if let Some(bracket_end) = s.strip_prefix('[').and_then(|r| r.find(']')) {
        let host = &s[1..=bracket_end];
        let rest = &s[bracket_end + 2..];
        let addr = if let Some(port) = rest.strip_prefix(':') {
            ensure!(
                !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
                "invalid port in IAM_ADDR '{raw}'"
            );
            s.to_string()
        } else {
            ensure!(rest.is_empty(), "invalid IAM_ADDR '{raw}'");
            format!("{s}:{DEFAULT_IAM_ZAP_PORT}")
        };
        return Ok((addr, host.to_string()));
    }

    if let Some((host, port)) = s.rsplit_once(':') {
        ensure!(
            !host.is_empty()
                && !host.contains(':')
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit()),
            "invalid IAM_ADDR '{raw}'"
        );
        return Ok((s.to_string(), host.to_string()));
    }

    Ok((format!("{s}:{DEFAULT_IAM_ZAP_PORT}"), s.to_string()))
}

/// Plan the Pure-PQ ZAP transport from `IAM_ADDR` (default `zap://iam.zt` -> `iam.zt:9999`)
/// and `TLS_DIR` (default `/etc/pq-zap-tls`, falling back to `/etc/hanzo/pq-zap-tls`).
pub fn plan_iam_transport() -> Result<IamTransport> {
    plan_iam_transport_with(
        std::env::var("IAM_ADDR").ok().as_deref(),
        std::env::var("TLS_DIR").ok().as_deref(),
        &[Path::new(DEFAULT_TLS_DIR), Path::new(DEFAULT_PQ_TLS_DIR)],
    )
}

fn plan_iam_transport_with(
    iam_addr: Option<&str>,
    tls_dir_env: Option<&str>,
    default_tls_dirs: &[&Path],
) -> Result<IamTransport> {
    let raw = iam_addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_IAM_ADDR);

    if let Some(socket_path) = parse_unix_path(raw) {
        return Ok(IamTransport::UnixZap {
            socket_path,
            host_header: DEFAULT_IAM_HOST.to_string(),
        });
    }

    let (addr, host_header) = normalize_iam_zap_addr(raw)?;
    let tls = if let Some(explicit_dir) = tls_dir_env.map(str::trim).filter(|s| !s.is_empty()) {
        load_tls_bundle(Path::new(explicit_dir))
            .with_context(|| format!("missing Pure-PQ mTLS bundle in TLS_DIR ({explicit_dir})"))?
    } else {
        default_tls_dirs
            .iter()
            .find_map(|d| load_tls_bundle(d))
            .context(
                "missing Pure-PQ mTLS bundle (set TLS_DIR or install tls.crt/tls.key/ca.crt in /etc/pq-zap-tls)",
            )?
    };

    Ok(IamTransport::PqZap {
        addr,
        host_header,
        server_name: DEFAULT_ZAP_SERVER_NAME.to_string(),
        tls,
    })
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
        "IAM closed ZAP connection before OpResponse"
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
        "IAM ZAP token response exceeded size limit"
    );
    let mut body = op_resp.payload.to_vec();

    if edge_flags & EDGE_FLAG_STREAMING != 0 {
        loop {
            ensure!(
                read_zap_frame(stream, &mut rbuf)?,
                "IAM truncated streaming ZAP token response"
            );
            let frame = decode_stream_frame(&rbuf)?;
            ensure!(
                frame.flags & STREAM_FLAG_CANCEL == 0,
                "IAM cancelled streaming ZAP token response"
            );
            ensure!(
                body.len().saturating_add(frame.data.len()) <= MAX_IAM_RESPONSE_BYTES,
                "IAM ZAP token response exceeded size limit"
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
                let mut stream = UnixStream::connect(socket_path)
                    .with_context(|| format!("connecting to IAM UDS {}", socket_path.display()))?;
                let _ = stream.set_read_timeout(Some(IAM_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IAM_IO_TIMEOUT));
                exchange_iam_token_over_zap_stream(&mut stream, host_header, form_body.as_bytes())
            }
            #[cfg(not(unix))]
            {
                let _ = (socket_path, host_header);
                anyhow::bail!("Unix domain socket ZAP transport is only supported on Unix")
            }
        }
        IamTransport::PqZap {
            addr,
            host_header,
            server_name,
            tls,
        } => {
            let tls_cfg = build_pure_pq_client_config(tls)?;
            let sni = ServerName::try_from(server_name.clone())
                .map_err(|_| anyhow::anyhow!("invalid Pure-PQ ZAP server name '{server_name}'"))?;
            let mut stream =
                dial_pure_pq_tls_stream(addr, &sni, &tls_cfg, IAM_CONNECT_TIMEOUT, IAM_IO_TIMEOUT)
                    .map_err(|e| match e {
                        ZapConnectError::Fatal(err) | ZapConnectError::Unreachable(err) => err,
                    })
                    .with_context(|| format!("Pure-PQ ZAP dial to IAM {addr} failed"))?;
            exchange_iam_token_over_zap_stream(&mut stream, host_header, form_body.as_bytes())
        }
    }
}

/// Process a raw JSON request using an injected token exchanger (used by both stdio and tests).
pub fn handle_request_with_exchanger(
    raw_stdin: &[u8],
    exchange: impl FnOnce(&OciImageRef, &CredentialProviderRequest) -> Result<IamToken>,
) -> Result<CredentialProviderResponse> {
    let req = parse_request(raw_stdin)?;
    let image = validate_request(&req)?;
    let token = exchange(&image, &req)?;
    build_response(&token)
}

/// Execute the kubelet `CredentialProvider` plugin reading stdin and writing stdout JSON.
pub fn run_from_stdio() -> Result<()> {
    let mut raw = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES + 1)
        .read_to_end(&mut raw)
        .context("reading CredentialProviderRequest from stdin")?;
    ensure!(
        (raw.len() as u64) <= MAX_STDIN_BYTES,
        "CredentialProviderRequest exceeded {MAX_STDIN_BYTES} byte limit"
    );

    let response = handle_request_with_exchanger(&raw, |_image, req| {
        let assertion = resolve_workload_assertion(req)?;
        let transport = plan_iam_transport()?;
        let form = build_token_exchange_form(&assertion);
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
    use std::net::{TcpListener, TcpStream};

    const TEST_ASSERTION_JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6ZGVmYXVsdDpub2RlIn0.sig_assertion";
    const TEST_IAM_JWT: &str =
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZG1pbi9yZWFkZXIiLCJzY29wZSI6InJlYWQ6cGFja2FnZSJ9.sig_iam";

    fn sample_request_json(image: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "apiVersion": CREDENTIAL_PROVIDER_API_VERSION,
            "kind": CREDENTIAL_PROVIDER_REQUEST_KIND,
            "image": image,
        }))
        .unwrap()
    }

    #[test]
    fn parses_valid_oci_requests_and_emits_registry_cached_response() {
        for image in [
            "oci.hanzo.ai/hanzo-inc/cloud:1.2.3",
            "oci.hanzo.ai/hanzo-inc/cloud@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "oci.hanzo.ai/hanzoai/vm:2.2.24",
            "oci.hanzo.ai/hanzoai/kv:9.2.2",
        ] {
            let raw = sample_request_json(image);
            let resp = handle_request_with_exchanger(&raw, |parsed, _| {
                assert_eq!(parsed.registry, OCI_REGISTRY);
                assert_eq!(parsed.scheme, "https");
                Ok(IamToken {
                    access_token: TEST_IAM_JWT.to_string(),
                    expires_in: Some(3600),
                })
            })
            .unwrap();

            assert_eq!(resp.api_version, CREDENTIAL_PROVIDER_API_VERSION);
            assert_eq!(resp.kind, CREDENTIAL_PROVIDER_RESPONSE_KIND);
            assert_eq!(resp.cache_key_type, CACHE_KEY_TYPE_REGISTRY);
            assert_eq!(resp.cache_duration, "15m");
            assert_eq!(resp.auth.len(), 1);
            let entry = resp.auth.get(OCI_REGISTRY).unwrap();
            assert_eq!(entry.username, CREDENTIAL_USERNAME);
            assert_eq!(entry.password, TEST_IAM_JWT);

            let serialized: serde_json::Value = serde_json::to_value(&resp).unwrap();
            assert_eq!(serialized["apiVersion"], CREDENTIAL_PROVIDER_API_VERSION);
            assert_eq!(serialized["kind"], CREDENTIAL_PROVIDER_RESPONSE_KIND);
            assert_eq!(serialized["cacheKeyType"], "Registry");
            assert_eq!(serialized["cacheDuration"], "15m");
            assert_eq!(serialized["auth"]["oci.hanzo.ai"]["username"], "iam");
            assert_eq!(serialized["auth"]["oci.hanzo.ai"]["password"], TEST_IAM_JWT);
        }

        assert_eq!(format_cache_duration(None), "15m");
        assert_eq!(format_cache_duration(Some(1200)), "15m");
        assert_eq!(format_cache_duration(Some(360)), "5m");
        assert_eq!(format_cache_duration(Some(125)), "65s");
        assert_eq!(format_cache_duration(Some(30)), "1m");
    }

    #[test]
    fn fails_closed_on_non_oci_registries_and_invalid_requests() {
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
            let res = handle_request_with_exchanger(&raw, |_, _| {
                panic!("token exchanger must never run for rejected image '{forbidden_image}'")
            });
            assert!(
                res.is_err(),
                "expected fail-closed rejection for '{forbidden_image}'"
            );
        }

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
    fn resolves_workload_assertion_from_kubelet_or_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("env.jwt");
        let default_file = dir.path().join("default.jwt");
        fs::write(&env_file, format!("{TEST_ASSERTION_JWT}\n")).unwrap();
        fs::write(&default_file, "header.default_payload.sig\n").unwrap();

        let req_with_sa = CredentialProviderRequest {
            api_version: CREDENTIAL_PROVIDER_API_VERSION.into(),
            kind: CREDENTIAL_PROVIDER_REQUEST_KIND.into(),
            image: "oci.hanzo.ai/hanzoai/vm:2.2.24".into(),
            service_account_token: Some("hdr.kubelet_sa.sig".into()),
            service_account_annotations: BTreeMap::new(),
        };
        assert_eq!(
            resolve_workload_assertion_with(&req_with_sa, None, &default_file).unwrap(),
            "hdr.kubelet_sa.sig"
        );

        let req_no_sa = CredentialProviderRequest {
            service_account_token: None,
            ..req_with_sa
        };
        assert_eq!(
            resolve_workload_assertion_with(
                &req_no_sa,
                Some(&env_file.display().to_string()),
                &default_file
            )
            .unwrap(),
            TEST_ASSERTION_JWT
        );
        assert_eq!(
            resolve_workload_assertion_with(&req_no_sa, None, &default_file).unwrap(),
            "header.default_payload.sig"
        );

        let bad_file = dir.path().join("bad.jwt");
        fs::write(&bad_file, "not-a-jwt-secret-value").unwrap();
        let err = resolve_workload_assertion_with(&req_no_sa, None, &bad_file).unwrap_err();
        assert!(!format!("{err:#}").contains("not-a-jwt-secret-value"));
    }

    #[test]
    fn maps_host_zt_to_port_9999_and_forbids_http() {
        let dir = tempfile::tempdir().unwrap();
        let pq_dir = dir.path().join("pq");
        fs::create_dir_all(&pq_dir).unwrap();
        fs::write(pq_dir.join("tls.crt"), b"c").unwrap();
        fs::write(pq_dir.join("tls.key"), b"k").unwrap();
        fs::write(pq_dir.join("ca.crt"), b"ca").unwrap();

        // Default IAM_ADDR -> zap://iam.zt -> iam.zt:9999.
        assert!(matches!(
            plan_iam_transport_with(None, None, &[pq_dir.as_path()]).unwrap(),
            IamTransport::PqZap { addr, host_header, .. }
                if addr == "iam.zt:9999" && host_header == "iam.zt"
        ));

        // Explicit port-less host.zt maps to :9999.
        assert!(matches!(
            plan_iam_transport_with(
                Some("zap://auth.zt"),
                Some(&pq_dir.display().to_string()),
                &[]
            )
            .unwrap(),
            IamTransport::PqZap { addr, host_header, .. }
                if addr == "auth.zt:9999" && host_header == "auth.zt"
        ));
        assert!(matches!(
            plan_iam_transport_with(Some("iam.zt"), None, &[pq_dir.as_path()]).unwrap(),
            IamTransport::PqZap { addr, .. } if addr == "iam.zt:9999"
        ));

        // Optional UDS unix:// transport.
        assert!(matches!(
            plan_iam_transport_with(Some("unix:///run/iam.sock"), None, &[]).unwrap(),
            IamTransport::UnixZap { socket_path, .. } if socket_path == Path::new("/run/iam.sock")
        ));

        // HTTP/HTTPS endpoints are rejected; ZAP only.
        for bad in [
            "http://iam.zt",
            "https://iam.zt",
            "http://127.0.0.1:8000",
            "iam.zt/path",
        ] {
            assert!(
                plan_iam_transport_with(Some(bad), None, &[pq_dir.as_path()]).is_err(),
                "expected error for IAM_ADDR={bad}"
            );
        }

        // Missing TLS bundle fails closed.
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(plan_iam_transport_with(None, None, &[empty.as_path()]).is_err());
    }

    #[test]
    fn exchanges_read_package_iam_jwt_over_binary_zap_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_form = build_token_exchange_form(TEST_ASSERTION_JWT);
        assert!(expected_form.contains("scope=read%3Apackage"));
        assert!(expected_form.contains("resource=oci.hanzo.ai"));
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

        let secret_err_body = br#"{"error":"invalid_grant","leak":"super-secret-value"}"#;
        let err = parse_iam_token_response(401, secret_err_body).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("401"));
        assert!(!msg.contains("super-secret-value"));
    }
}
