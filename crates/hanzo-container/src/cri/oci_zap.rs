//! Pure Native Binary Post-Quantum ZAP (`0x82`/`0x83`/`0x84`) OCI Registry v2 Client.
//!
//! Eliminates the public-internet / Cloudflare circular dependency for internal Hanzo
//! registries (`oci.hanzo.ai`, `factory.hanzo.ai`, `git.hanzo.ai`, `oci.zt`, `git.zt`)
//! by pulling manifests, `/v2/token` Bearer exchanges, config blobs, and streaming layer
//! blobs directly over internal `.zt` Pure-PQ mTLS 1.3 (`git.zt:9653` / `oci.zt:9653`).
//!
//! Wire protocol is byte-for-byte identical to:
//! - `hanzoai/git/modules/zapserver/wire.go` (`cb283c0d6a`),
//! - `hanzoai/node/daemon/src/chain_native_zap.rs` (`82d2187f1`), and
//! - `hanzoai/ingress/pkg/server/service/zap_native_pq.go`.
//!
//! Transport & cryptographic invariants:
//! - Outer framing: `[be32 frame_len][ZAP\0 v2 binary message]` (max 64 MiB per frame).
//! - Typed messages: `MsgTypeOpRequest (0x82)` -> `MsgTypeOpResponse (0x83)` +
//!   incremental `MsgTypeStreamFrame (0x84)` for large layer blobs (> 64 KiB).
//! - Strict Pure-PQ mTLS 1.3 ONLY: `NamedGroup::MLKEM1024` key exchange, TLS 1.3 cipher
//!   suites only, FIPS 204 `ML-DSA-65`/`ML-DSA-87` certificate & key enforcement,
//!   zero ALPN (`alpn_protocols` empty), TLS session resumption disabled, rooted in the
//!   ONE Hanzo PQ CA (`hanzo-pq-zap-tls` / `/etc/hanzo/pq-zap-tls`).
//! - `WWW-Authenticate` Bearer `realm` challenges for internal Hanzo hosts are rewritten
//!   to `GET /v2/token?...` on the same persistent Pure-PQ ZAP connection.
//! - `HANZO_ZAP_ONLY=1` (and any `.zt` registry host) fails closed without ever falling
//!   back to public HTTPS.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use rustls::client::Resumption;
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, SignatureScheme,
    StreamOwned,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use webpki::aws_lc_rs::{ML_DSA_65, ML_DSA_87};

use crate::cri::oci::PullControl;
use crate::cri::registry::{basic_auth_header, parse_www_authenticate};
use crate::cri::types::CriAuthConfig;

// ---------------------------------------------------------------------------
// Wire constants (byte-identical to hanzoai/git/modules/zapserver/wire.go)
// ---------------------------------------------------------------------------

/// ZAP binary message magic (`"ZAP\0"`).
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP\0";

/// Fixed ZAP binary header size in bytes.
pub const ZAP_HEADER_SIZE: usize = 16;

/// Supported ZAP binary wire versions (`Version1` accepted on read, `Version2` emitted).
pub const ZAP_VERSION_1: u16 = 1;
pub const ZAP_VERSION_2: u16 = 2;

/// Native binary PQ ZAP message types (carried in upper byte of 16-bit header flags).
pub const MSG_TYPE_OP_REQUEST: u16 = 0x82;
pub const MSG_TYPE_OP_RESPONSE: u16 = 0x83;
pub const MSG_TYPE_STREAM_FRAME: u16 = 0x84;

/// Edge decision flags in `OpRequest.EdgeFlags` / `OpResponse.EdgeFlags`.
pub const EDGE_FLAG_RATE_LIMIT_CHARGED: u32 = 1 << 0;
pub const EDGE_FLAG_BILLING_DECIDED: u32 = 1 << 1;
pub const EDGE_FLAG_STREAMING: u32 = 1 << 2;

/// Incremental streaming flags in `StreamFrame.Flags`.
pub const STREAM_FLAG_DATA: u32 = 1 << 0;
pub const STREAM_FLAG_END: u32 = 1 << 1;
pub const STREAM_FLAG_CANCEL: u32 = 1 << 2;

/// Maximum single binary ZAP frame size (64 MiB, matching `DefaultMaxFrameSize`).
pub const MAX_FRAME_SIZE: usize = 64 << 20;

/// Default Pure-PQ ZAP OCI registry port (`hanzoai/git` `zapserver`).
pub const DEFAULT_OCI_ZAP_PORT: u16 = 9653;

/// Primary internal `.zt` Pure-PQ ZAP OCI registry endpoint.
pub const DEFAULT_OCI_ZAP_ADDR: &str = "git.zt:9653";

/// Secondary internal `.zt` Pure-PQ ZAP OCI registry endpoint.
pub const FALLBACK_OCI_ZAP_ADDR: &str = "oci.zt:9653";

/// Canonical fleet directory for the ONE Hanzo PQ CA mTLS bundle (`hanzo-pq-zap-tls`).
pub const DEFAULT_PQ_TLS_DIR: &str = "/etc/hanzo/pq-zap-tls";

/// Canonical TLS SNI / DNS SAN issued by the ONE Hanzo PQ CA (`hanzo-pq-zap-tls`).
pub const DEFAULT_ZAP_SERVER_NAME: &str = "hanzo-pq-zap.internal";

const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 1024 * 1024;
const MAX_IDLE_CONNS: usize = 8;
const MAX_REDIRECTS: usize = 5;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IO_POLL_SLICE: Duration = Duration::from_secs(2);

// Fixed aligned offsets for OpRequest / OpResponse / StreamFrame in lux.network/zap.
const OP_REQ_IS_ADMIN: usize = 0; // bool   (1)
const OP_REQ_EDGE_FLAGS: usize = 4; // uint32 (4)
const OP_REQ_PERMISSIONS: usize = 8; // int64  (8)
const OP_REQ_OP_ID: usize = 16; // text   (8) -- "METHOD /path?query"
const OP_REQ_TENANT_ID: usize = 24; // text   (8)
const OP_REQ_USER_ID: usize = 32; // text   (8)
const OP_REQ_STREAM_ID: usize = 40; // text   (8)
const OP_REQ_HEADERS: usize = 48; // bytes  (8) -- binary KV list
const OP_REQ_PAYLOAD: usize = 56; // bytes  (8) -- raw payload bytes
const OP_REQ_SLOT_SIZE: usize = 64;

const OP_RESP_STATUS: usize = 0; // uint32 (4)
const OP_RESP_EDGE_FLAGS: usize = 4; // uint32 (4)
const OP_RESP_HEADERS: usize = 8; // bytes  (8) -- binary KV list
const OP_RESP_PAYLOAD: usize = 16; // bytes  (8) -- raw payload bytes
const OP_RESP_SLOT_SIZE: usize = 24;

const SF_SEQ: usize = 0; // uint64 (8)
const SF_FLAGS: usize = 8; // uint32 (4)
const SF_STREAM_ID: usize = 16; // text   (8)
const SF_DATA: usize = 24; // bytes  (8)
const SF_SLOT_SIZE: usize = 32;

// ---------------------------------------------------------------------------
// Internal registry detection, cert discovery, and fail-closed planning
// ---------------------------------------------------------------------------

/// Strip any optional `:port` (and trailing FQDN dot) from a registry authority.
pub fn strip_registry_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    host.trim_end_matches('.')
}

/// Returns `true` when `registry` is an internal Hanzo OCI registry served over
/// native Pure-PQ ZAP (`oci.hanzo.ai`, `factory.hanzo.ai`, `git.hanzo.ai`, `oci.zt`, `git.zt`).
pub fn is_internal_hanzo_registry(registry: &str) -> bool {
    let host = strip_registry_port(registry);
    host.eq_ignore_ascii_case("oci.hanzo.ai")
        || host.eq_ignore_ascii_case("factory.hanzo.ai")
        || host.eq_ignore_ascii_case("git.hanzo.ai")
        || host.eq_ignore_ascii_case("oci.zt")
        || host.eq_ignore_ascii_case("git.zt")
}

/// Returns `true` when `registry` targets an internal `.zt` fabric host.
/// Internal `.zt` paths never fall back to classical public HTTPS.
pub fn is_zt_registry(registry: &str) -> bool {
    let host = strip_registry_port(registry);
    host.len() > 3 && host[host.len() - 3..].eq_ignore_ascii_case(".zt")
}

pub(crate) fn parse_truthy(val: Option<&str>) -> bool {
    let Some(raw) = val else {
        return false;
    };
    let s = raw.trim();
    s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
}

/// Returns `true` when `HANZO_ZAP_ONLY` forbids public HTTPS fallback for internal registries.
pub fn is_zap_only_enabled() -> bool {
    let val = std::env::var("HANZO_ZAP_ONLY").ok();
    parse_truthy(val.as_deref())
}

/// Resolved PEM file paths for the ONE Hanzo PQ CA mTLS bundle (`hanzo-pq-zap-tls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqTlsBundle {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_path: PathBuf,
}

fn find_first_file(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

/// Discover Pure-PQ mTLS 1.3 credentials from env vars or canonical bundle directories
/// (`HANZO_PQ_TLS_DIR`, `ZAP_TLS_DIR`, `/etc/hanzo/pq-zap-tls`, `~/local-prod/pq-zap-tls`).
pub fn discover_pq_tls_bundle() -> Option<PqTlsBundle> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    discover_pq_tls_bundle_with(
        |k| std::env::var(k).ok(),
        home.as_deref(),
        Path::new(DEFAULT_PQ_TLS_DIR),
    )
}

pub(crate) fn discover_pq_tls_bundle_with(
    env: impl Fn(&str) -> Option<String>,
    home: Option<&Path>,
    default_pq_dir: &Path,
) -> Option<PqTlsBundle> {
    let get = |k: &str| -> Option<String> {
        env(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let first_env_file = |keys: &[&str]| -> Option<PathBuf> {
        keys.iter()
            .find_map(|k| get(k))
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    };

    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = get("HANZO_PQ_TLS_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(d) = get("ZAP_TLS_DIR") {
        dirs.push(PathBuf::from(d));
    }
    dirs.push(default_pq_dir.to_path_buf());
    if let Some(h) = home {
        dirs.push(h.join("local-prod").join("pq-zap-tls"));
    }

    let cert_path = first_env_file(&["HANZO_ZAP_TLS_CERT", "ZAP_TLS_CERT"]).or_else(|| {
        dirs.iter()
            .find_map(|d| find_first_file(d, &["tls.crt", "client.crt", "cert.pem"]))
    })?;
    let key_path = first_env_file(&["HANZO_ZAP_TLS_KEY", "ZAP_TLS_KEY"]).or_else(|| {
        dirs.iter()
            .find_map(|d| find_first_file(d, &["tls.key", "client.key", "key.pem"]))
    })?;
    let ca_path =
        first_env_file(&["HANZO_ZAP_TLS_CA", "ZAP_TLS_CA", "HANZO_PQ_CA_CERT"]).or_else(|| {
            dirs.iter()
                .find_map(|d| find_first_file(d, &["ca.crt", "ca.pem"]))
        })?;

    Some(PqTlsBundle {
        cert_path,
        key_path,
        ca_path,
    })
}

pub(crate) fn normalize_zap_addr(raw: &str) -> Option<String> {
    let mut s = raw.trim();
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
    s = s.trim_end_matches('/');
    if s.is_empty() {
        return None;
    }
    if s.starts_with('[') {
        if s.contains("]:") {
            Some(s.to_string())
        } else {
            Some(format!("{s}:{DEFAULT_OCI_ZAP_PORT}"))
        }
    } else if s.rsplit_once(':').is_some_and(|(h, p)| {
        !h.contains(':') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
    }) {
        Some(s.to_string())
    } else {
        Some(format!("{s}:{DEFAULT_OCI_ZAP_PORT}"))
    }
}

/// Resolve ordered `host:port` Pure-PQ ZAP endpoints for an internal Hanzo registry.
pub fn resolve_oci_zap_addrs(registry: &str) -> Vec<String> {
    let env_override = std::env::var("HANZO_OCI_ZAP_ADDR").ok();
    resolve_oci_zap_addrs_with(registry, env_override.as_deref())
}

fn resolve_oci_zap_addrs_with(registry: &str, env_override: Option<&str>) -> Vec<String> {
    if let Some(raw) = env_override {
        let mut out = Vec::new();
        for item in raw.split(',') {
            if let Some(addr) = normalize_zap_addr(item) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    if strip_registry_port(registry).eq_ignore_ascii_case("oci.zt") {
        vec![
            FALLBACK_OCI_ZAP_ADDR.to_string(),
            DEFAULT_OCI_ZAP_ADDR.to_string(),
        ]
    } else {
        vec![
            DEFAULT_OCI_ZAP_ADDR.to_string(),
            FALLBACK_OCI_ZAP_ADDR.to_string(),
        ]
    }
}

/// Configuration for pulling an internal Hanzo OCI image over Pure-PQ ZAP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciZapConfig {
    pub addrs: Vec<String>,
    pub host_header: String,
    pub server_name: String,
    pub tls: PqTlsBundle,
    pub zap_only: bool,
}

/// Transport decision for an OCI image pull.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalZapPlan {
    /// Non-internal registry, or external developer laptop with no fabric PQ certs
    /// (and neither `HANZO_ZAP_ONLY=1` nor `.zt` host).
    UseHttps,
    /// Pull over Pure-PQ native binary ZAP (`0x82`/`0x83`/`0x84`) first.
    UseZap(OciZapConfig),
}

/// Plan whether `registry` should pull via internal Pure-PQ ZAP first, fall back to
/// HTTPS, or fail closed.
pub fn plan_internal_zap_pull(registry: &str, api_host: &str) -> Result<InternalZapPlan> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    plan_internal_zap_pull_with(
        registry,
        api_host,
        |k| std::env::var(k).ok(),
        home.as_deref(),
        Path::new(DEFAULT_PQ_TLS_DIR),
    )
}

fn plan_internal_zap_pull_with(
    registry: &str,
    api_host: &str,
    env: impl Fn(&str) -> Option<String>,
    home: Option<&Path>,
    default_pq_dir: &Path,
) -> Result<InternalZapPlan> {
    if !is_internal_hanzo_registry(registry) {
        return Ok(InternalZapPlan::UseHttps);
    }

    let env_zap_only = parse_truthy(env("HANZO_ZAP_ONLY").as_deref());
    let zt_host = is_zt_registry(registry);
    let zap_only = env_zap_only || zt_host;
    let explicit_addr = env("HANZO_OCI_ZAP_ADDR")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Some(tls) = discover_pq_tls_bundle_with(&env, home, default_pq_dir) else {
        if zap_only {
            bail!(
                "internal OCI registry '{registry}' requires Pure-PQ ZAP mTLS certificates \
                 (HANZO_ZAP_ONLY=1 or .zt fabric forbids public HTTPS fallback); \
                 no certificate bundle found in HANZO_PQ_TLS_DIR, ZAP_TLS_DIR, or {DEFAULT_PQ_TLS_DIR}"
            );
        }
        if explicit_addr.is_some() {
            bail!(
                "HANZO_OCI_ZAP_ADDR is configured for '{registry}' but no Pure-PQ mTLS \
                 certificate bundle was found in HANZO_PQ_TLS_DIR, ZAP_TLS_DIR, or {DEFAULT_PQ_TLS_DIR}"
            );
        }
        return Ok(InternalZapPlan::UseHttps);
    };

    let addrs = resolve_oci_zap_addrs_with(registry, explicit_addr.as_deref());
    let server_name = env("HANZO_OCI_ZAP_SERVER_NAME")
        .or_else(|| env("ZAP_TLS_SERVER_NAME"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ZAP_SERVER_NAME.to_string());

    Ok(InternalZapPlan::UseZap(OciZapConfig {
        addrs,
        host_header: api_host.to_string(),
        server_name,
        tls,
        zap_only,
    }))
}

// ---------------------------------------------------------------------------
// WWW-Authenticate `realm` internal ZAP rewrite
// ---------------------------------------------------------------------------

pub(crate) fn percent_encode_query_value(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Rewrite a `WWW-Authenticate` Bearer `realm` (e.g. `https://factory.hanzo.ai/v2/token`)
/// into a relative request target (`GET /v2/token?service=...&scope=...`) executed over
/// the SAME internal Pure-PQ ZAP connection — zero round-trip through Cloudflare or DMZ.
///
/// Returns `None` if `realm` points to a non-Hanzo external host.
pub fn rewrite_realm_to_zap_target(
    realm: &str,
    service: Option<&str>,
    scope: Option<&str>,
) -> Option<String> {
    let trimmed = realm.trim();
    if trimmed.is_empty() {
        return None;
    }

    let raw_path_and_query = if trimmed.starts_with('/') {
        trimmed.split('#').next().unwrap_or(trimmed)
    } else {
        let (_, rest) = trimmed.split_once("://")?;
        let (host, suffix) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if !is_internal_hanzo_registry(host) {
            return None;
        }
        suffix.split('#').next().unwrap_or("")
    };

    let mut target = if raw_path_and_query.is_empty() {
        "/v2/token".to_string()
    } else if raw_path_and_query.starts_with('?') {
        format!("/v2/token{raw_path_and_query}")
    } else if raw_path_and_query.starts_with('/') {
        raw_path_and_query.to_string()
    } else {
        format!("/{raw_path_and_query}")
    };

    let mut has_query = target.contains('?');
    for (k, v) in [("service", service), ("scope", scope)] {
        if let Some(val) = v.filter(|s| !s.is_empty()) {
            target.push(if has_query { '&' } else { '?' });
            has_query = true;
            target.push_str(k);
            target.push('=');
            target.push_str(&percent_encode_query_value(val));
        }
    }

    Some(target)
}

fn rewrite_internal_redirect_target(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        return Some(trimmed.split('#').next().unwrap_or(trimmed).to_string());
    }
    let (_, rest) = trimmed.split_once("://")?;
    let (host, suffix) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !is_internal_hanzo_registry(host) {
        return None;
    }
    let path_q = suffix.split('#').next().unwrap_or("");
    if path_q.is_empty() {
        Some("/".to_string())
    } else if path_q.starts_with('/') {
        Some(path_q.to_string())
    } else {
        Some(format!("/{path_q}"))
    }
}

// ---------------------------------------------------------------------------
// Strict Pure-PQ mTLS 1.3 crypto provider & client builder
// ---------------------------------------------------------------------------

static PURE_PQ_MLDSA_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// Strict Pure-PQ `CryptoProvider`: `MLKEM1024` key exchange ONLY, TLS 1.3 cipher suites
/// ONLY, and FIPS 204 `ML-DSA-65`/`ML-DSA-87` signature verification ONLY.
pub fn pure_pq_zap_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
        p.cipher_suites
            .retain(|s| s.version() == &rustls::version::TLS13);
        p.signature_verification_algorithms = PURE_PQ_MLDSA_ALGS;
        Arc::new(p)
    }))
}

fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("opening Pure-PQ ZAP certificate {}", path.display()))?
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("parsing Pure-PQ ZAP certificate {}", path.display()))?;
    ensure!(
        !certs.is_empty(),
        "no certificates found in {}",
        path.display()
    );
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("loading Pure-PQ ZAP private key {}", path.display()))
}

fn verify_local_key_is_mldsa(provider: &CryptoProvider, key: &PrivateKeyDer<'_>) -> Result<()> {
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .context("loading Pure-PQ ZAP client private key")?;
    ensure!(
        signing
            .choose_scheme(&[SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87])
            .is_some(),
        "Pure-PQ ZAP requires a FIPS 204 ML-DSA-65/87 client key (classical and NIST P-256 keys are rejected)"
    );
    Ok(())
}

/// Build a fail-closed Pure-PQ mTLS 1.3 `ClientConfig` rooted exclusively in the ONE
/// Hanzo PQ CA (`MLKEM1024` + `ML-DSA-65/87`, zero ALPN, session resumption disabled).
pub fn build_pure_pq_client_config(bundle: &PqTlsBundle) -> Result<Arc<ClientConfig>> {
    let provider = pure_pq_zap_crypto_provider();
    let ca_certs = load_cert_chain(&bundle.ca_path)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .with_context(|| format!("adding Hanzo PQ CA from {}", bundle.ca_path.display()))?;
    }
    let client_certs = load_cert_chain(&bundle.cert_path)?;
    let client_key = load_private_key(&bundle.key_path)?;
    verify_local_key_is_mldsa(&provider, &client_key)?;

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring Pure-PQ TLS 1.3")?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .context("configuring Pure-PQ mTLS client certificate")?;

    // Pure Native Binary PQ ZAP runs directly over TLS 1.3 with zero ALPN and fresh
    // mTLS handshakes (matching hanzoai/git/modules/zapserver `SessionTicketsDisabled`).
    cfg.alpn_protocols.clear();
    cfg.resumption = Resumption::disabled();
    Ok(Arc::new(cfg))
}

fn verify_pure_pq_session_params(
    version: Option<ProtocolVersion>,
    kx_group: Option<NamedGroup>,
    alpn: Option<&[u8]>,
    has_peer_certs: bool,
) -> Result<()> {
    ensure!(
        version == Some(ProtocolVersion::TLSv1_3),
        "Pure-PQ ZAP requires TLS 1.3, negotiated {version:?}"
    );
    ensure!(
        kx_group == Some(NamedGroup::MLKEM1024),
        "Pure-PQ ZAP requires MLKEM1024 key exchange, negotiated {kx_group:?}"
    );
    ensure!(
        alpn.is_none(),
        "Pure-PQ ZAP forbids ALPN negotiation, negotiated {:?}",
        alpn.map(|b| String::from_utf8_lossy(b).into_owned())
    );
    ensure!(
        has_peer_certs,
        "Pure-PQ ZAP requires verified ML-DSA server certificate chain"
    );
    Ok(())
}

/// Post-handshake enforcement verifying TLS 1.3 + `MLKEM1024` + zero ALPN + peer certs.
pub fn verify_pure_pq_client_session(conn: &ClientConnection) -> Result<()> {
    verify_pure_pq_session_params(
        conn.protocol_version(),
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        conn.alpn_protocol(),
        conn.peer_certificates().is_some_and(|c| !c.is_empty()),
    )
}

// ---------------------------------------------------------------------------
// Zero-copy `lux.network/zap` Binary Wire Codec (`0x82` / `0x83` / `0x84`)
// ---------------------------------------------------------------------------

/// Zero-copy validated view of a `lux.network/zap` v2 binary message.
#[derive(Debug, Clone, Copy)]
pub struct ZapMessageView<'a> {
    data: &'a [u8],
    version: u16,
    flags: u16,
    root_offset: usize,
}

impl<'a> ZapMessageView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        ensure!(
            raw.len() >= ZAP_HEADER_SIZE,
            "zap: buffer too small ({} < {ZAP_HEADER_SIZE})",
            raw.len()
        );
        ensure!(raw[0..4] == ZAP_MAGIC, "zap: invalid magic bytes");
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        ensure!(
            version == ZAP_VERSION_1 || version == ZAP_VERSION_2,
            "zap: unsupported version {version}"
        );
        let flags = u16::from_le_bytes([raw[6], raw[7]]);
        let root_offset = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        ensure!(
            size >= ZAP_HEADER_SIZE && size <= raw.len(),
            "zap: invalid declared size {size} for buffer len {}",
            raw.len()
        );
        ensure!(
            root_offset >= ZAP_HEADER_SIZE && root_offset <= size,
            "zap: root offset {root_offset} out of bounds (size={size})"
        );
        Ok(Self {
            data: &raw[..size],
            version,
            flags,
            root_offset,
        })
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn flags(&self) -> u16 {
        self.flags
    }

    pub fn msg_type(&self) -> u16 {
        self.flags >> 8
    }

    pub fn root(&self) -> ZapObjectView<'a> {
        ZapObjectView {
            data: self.data,
            offset: self.root_offset,
        }
    }
}

/// Zero-copy view into a ZAP struct at `offset`.
#[derive(Debug, Clone, Copy)]
pub struct ZapObjectView<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ZapObjectView<'a> {
    pub fn bool_at(&self, field_offset: usize) -> bool {
        self.offset
            .checked_add(field_offset)
            .and_then(|p| self.data.get(p).copied())
            .unwrap_or(0)
            != 0
    }

    pub fn u32_at(&self, field_offset: usize) -> u32 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(s) = self.data.get(pos..pos + 4) else {
            return 0;
        };
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    pub fn u64_at(&self, field_offset: usize) -> u64 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(s) = self.data.get(pos..pos + 8) else {
            return 0;
        };
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }

    pub fn i64_at(&self, field_offset: usize) -> i64 {
        self.u64_at(field_offset) as i64
    }

    pub fn bytes_at(&self, field_offset: usize) -> Result<&'a [u8]> {
        let pos = self
            .offset
            .checked_add(field_offset)
            .context("zap: field offset overflow")?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .with_context(|| format!("zap: bytes slot at {field_offset} out of bounds"))?;
        let rel_offset = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
        if rel_offset == 0 {
            return Ok(&[]);
        }
        let length = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        let abs_pos = pos
            .checked_add(rel_offset as usize)
            .context("zap: bytes pointer overflow")?;
        ensure!(
            abs_pos >= ZAP_HEADER_SIZE,
            "zap: bytes target aliases wire header"
        );
        let end = abs_pos
            .checked_add(length)
            .context("zap: bytes length overflow")?;
        self.data.get(abs_pos..end).with_context(|| {
            format!(
                "zap: bytes slice {abs_pos}..{end} exceeds message size {}",
                self.data.len()
            )
        })
    }

    pub fn text_at(&self, field_offset: usize) -> Result<&'a str> {
        let raw = self.bytes_at(field_offset)?;
        if raw.is_empty() {
            return Ok("");
        }
        std::str::from_utf8(raw).context("zap: invalid utf-8 text field")
    }
}

/// Zero-copy decoded `MsgTypeOpRequest (0x82)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpRequestView<'a> {
    pub is_admin: bool,
    pub edge_flags: u32,
    pub permissions: i64,
    pub op_id: &'a str,
    pub tenant_id: &'a str,
    pub user_id: &'a str,
    pub stream_id: &'a str,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> OpRequestView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>> {
        decode_headers_binary(self.headers_raw)
    }
}

/// Zero-copy decoded `MsgTypeOpResponse (0x83)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpResponseView<'a> {
    pub status: u32,
    pub edge_flags: u32,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> OpResponseView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>> {
        decode_headers_binary(self.headers_raw)
    }
}

/// Zero-copy decoded `MsgTypeStreamFrame (0x84)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFrameView<'a> {
    pub seq: u64,
    pub flags: u32,
    pub stream_id: &'a str,
    pub data: &'a [u8],
}

/// Encode binary KV headers as `[u16 LE count][u16 LE klen][key][u16 LE vlen][val]...`.
pub fn encode_headers_binary(dst: &mut Vec<u8>, pairs: &[(&str, &str)]) {
    let n = pairs.len().min(u16::MAX as usize);
    dst.extend_from_slice(&(n as u16).to_le_bytes());
    for &(k, v) in &pairs[..n] {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(u16::MAX as usize);
        let vl = vb.len().min(u16::MAX as usize);
        dst.extend_from_slice(&(kl as u16).to_le_bytes());
        dst.extend_from_slice(&kb[..kl]);
        dst.extend_from_slice(&(vl as u16).to_le_bytes());
        dst.extend_from_slice(&vb[..vl]);
    }
}

/// Decode binary KV headers produced by [`encode_headers_binary`].
pub fn decode_headers_binary(src: &[u8]) -> Result<Vec<(&str, &str)>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(src.len() >= 2, "zap: truncated binary headers count");
    let count = u16::from_le_bytes([src[0], src[1]]) as usize;
    let mut off = 2usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        ensure!(off + 2 <= src.len(), "zap: truncated header key length");
        let kl = u16::from_le_bytes([src[off], src[off + 1]]) as usize;
        off += 2;
        ensure!(off + kl + 2 <= src.len(), "zap: truncated header key");
        let k = std::str::from_utf8(&src[off..off + kl]).context("zap: non-utf8 header key")?;
        off += kl;
        let vl = u16::from_le_bytes([src[off], src[off + 1]]) as usize;
        off += 2;
        ensure!(off + vl <= src.len(), "zap: truncated header value");
        let v = std::str::from_utf8(&src[off..off + vl]).context("zap: non-utf8 header value")?;
        off += vl;
        out.push((k, v));
    }
    Ok(out)
}

#[inline]
fn write_var_field(buf: &mut Vec<u8>, root_pos: usize, field_offset: usize, bytes: &[u8]) {
    let field_abs = root_pos + field_offset;
    if bytes.is_empty() {
        buf[field_abs..field_abs + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[field_abs + 4..field_abs + 8].copy_from_slice(&0u32.to_le_bytes());
        return;
    }
    let data_pos = buf.len();
    buf.extend_from_slice(bytes);
    let rel_offset = (data_pos - field_abs) as u32;
    buf[field_abs..field_abs + 4].copy_from_slice(&rel_offset.to_le_bytes());
    buf[field_abs + 4..field_abs + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
}

#[inline]
fn finish_zap_header(buf: &mut [u8], flags: u16, root_offset: usize) {
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4..6].copy_from_slice(&ZAP_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&flags.to_le_bytes());
    buf[8..12].copy_from_slice(&(root_offset as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&total_len.to_le_bytes());
}

/// Encode `MsgTypeOpRequest (0x82)` byte-identically to `zapserver/wire.go::BuildOpRequestBytes`.
#[allow(clippy::too_many_arguments)]
pub fn encode_op_request(
    is_admin: bool,
    edge_flags: u32,
    permissions: i64,
    op_id: &str,
    tenant_id: &str,
    user_id: &str,
    stream_id: &str,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    let est = ZAP_HEADER_SIZE
        + OP_REQ_SLOT_SIZE
        + op_id.len()
        + tenant_id.len()
        + user_id.len()
        + stream_id.len()
        + hdr_bytes.len()
        + payload.len();
    let mut buf = Vec::with_capacity(est);
    buf.resize(ZAP_HEADER_SIZE + OP_REQ_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_REQ_IS_ADMIN] = u8::from(is_admin);
    buf[root + OP_REQ_EDGE_FLAGS..root + OP_REQ_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());
    buf[root + OP_REQ_PERMISSIONS..root + OP_REQ_PERMISSIONS + 8]
        .copy_from_slice(&permissions.to_le_bytes());

    write_var_field(&mut buf, root, OP_REQ_OP_ID, op_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_TENANT_ID, tenant_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_USER_ID, user_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_STREAM_ID, stream_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_HEADERS, &hdr_bytes);
    write_var_field(&mut buf, root, OP_REQ_PAYLOAD, payload);

    finish_zap_header(&mut buf, MSG_TYPE_OP_REQUEST << 8, root);
    buf
}

/// Decode `MsgTypeOpRequest (0x82)`.
pub fn decode_op_request(raw: &[u8]) -> Result<OpRequestView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    ensure!(
        msg.msg_type() == MSG_TYPE_OP_REQUEST,
        "zap: expected MsgTypeOpRequest (0x{MSG_TYPE_OP_REQUEST:02x}), got 0x{:02x}",
        msg.msg_type()
    );
    let root = msg.root();
    let headers_raw = root.bytes_at(OP_REQ_HEADERS)?;
    let _ = decode_headers_binary(headers_raw)?;
    Ok(OpRequestView {
        is_admin: root.bool_at(OP_REQ_IS_ADMIN),
        edge_flags: root.u32_at(OP_REQ_EDGE_FLAGS),
        permissions: root.i64_at(OP_REQ_PERMISSIONS),
        op_id: root.text_at(OP_REQ_OP_ID)?,
        tenant_id: root.text_at(OP_REQ_TENANT_ID)?,
        user_id: root.text_at(OP_REQ_USER_ID)?,
        stream_id: root.text_at(OP_REQ_STREAM_ID)?,
        headers_raw,
        payload: root.bytes_at(OP_REQ_PAYLOAD)?,
    })
}

/// Encode `MsgTypeOpResponse (0x83)` byte-identically to `zapserver/wire.go::BuildOpResponseBytes`.
pub fn encode_op_response(
    status: u32,
    edge_flags: u32,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let status = if status == 0 { 200 } else { status };
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    let mut buf =
        Vec::with_capacity(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE + hdr_bytes.len() + payload.len());
    buf.resize(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_RESP_STATUS..root + OP_RESP_STATUS + 4].copy_from_slice(&status.to_le_bytes());
    buf[root + OP_RESP_EDGE_FLAGS..root + OP_RESP_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());

    write_var_field(&mut buf, root, OP_RESP_HEADERS, &hdr_bytes);
    write_var_field(&mut buf, root, OP_RESP_PAYLOAD, payload);

    finish_zap_header(&mut buf, MSG_TYPE_OP_RESPONSE << 8, root);
    buf
}

/// Decode `MsgTypeOpResponse (0x83)`.
pub fn decode_op_response(raw: &[u8]) -> Result<OpResponseView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    ensure!(
        msg.msg_type() == MSG_TYPE_OP_RESPONSE,
        "zap: expected MsgTypeOpResponse (0x{MSG_TYPE_OP_RESPONSE:02x}), got 0x{:02x}",
        msg.msg_type()
    );
    let root = msg.root();
    let headers_raw = root.bytes_at(OP_RESP_HEADERS)?;
    let _ = decode_headers_binary(headers_raw)?;
    Ok(OpResponseView {
        status: root.u32_at(OP_RESP_STATUS),
        edge_flags: root.u32_at(OP_RESP_EDGE_FLAGS),
        headers_raw,
        payload: root.bytes_at(OP_RESP_PAYLOAD)?,
    })
}

/// Encode `MsgTypeStreamFrame (0x84)` byte-identically to `zapserver/wire.go::BuildStreamFrameBytes`.
pub fn encode_stream_frame(stream_id: &str, seq: u64, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZAP_HEADER_SIZE + SF_SLOT_SIZE + stream_id.len() + data.len());
    buf.resize(ZAP_HEADER_SIZE + SF_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + SF_SEQ..root + SF_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
    buf[root + SF_FLAGS..root + SF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    write_var_field(&mut buf, root, SF_STREAM_ID, stream_id.as_bytes());
    write_var_field(&mut buf, root, SF_DATA, data);

    finish_zap_header(&mut buf, MSG_TYPE_STREAM_FRAME << 8, root);
    buf
}

/// Decode `MsgTypeStreamFrame (0x84)`.
pub fn decode_stream_frame(raw: &[u8]) -> Result<StreamFrameView<'_>> {
    let msg = ZapMessageView::parse(raw)?;
    ensure!(
        msg.msg_type() == MSG_TYPE_STREAM_FRAME,
        "zap: expected MsgTypeStreamFrame (0x{MSG_TYPE_STREAM_FRAME:02x}), got 0x{:02x}",
        msg.msg_type()
    );
    let root = msg.root();
    Ok(StreamFrameView {
        seq: root.u64_at(SF_SEQ),
        flags: root.u32_at(SF_FLAGS),
        stream_id: root.text_at(SF_STREAM_ID)?,
        data: root.bytes_at(SF_DATA)?,
    })
}

fn read_exact_cancellable<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    ctrl: &PullControl,
    allow_eof_at_zero: bool,
) -> Result<bool> {
    let mut pos = 0usize;
    let mut last_progress = Instant::now();
    while pos < buf.len() {
        ctrl.check()?;
        match reader.read(&mut buf[pos..]) {
            Ok(0) => {
                if pos == 0 && allow_eof_at_zero {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF on ZAP stream",
                )
                .into());
            }
            Ok(n) => {
                pos += n;
                last_progress = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                ctrl.check()?;
                ensure!(
                    last_progress.elapsed() < ctrl.progress_timeout(),
                    "Pure-PQ ZAP OCI read stalled for {:?} with no progress",
                    ctrl.progress_timeout()
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

fn write_all_cancellable<W: Write>(
    writer: &mut W,
    buf: &[u8],
    ctrl: &PullControl,
) -> Result<()> {
    let mut pos = 0usize;
    let mut last_progress = Instant::now();
    while pos < buf.len() {
        ctrl.check()?;
        match writer.write(&buf[pos..]) {
            Ok(0) => {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "zero-byte write on ZAP stream")
                        .into(),
                );
            }
            Ok(n) => {
                pos += n;
                last_progress = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                ctrl.check()?;
                ensure!(
                    last_progress.elapsed() < ctrl.progress_timeout(),
                    "Pure-PQ ZAP OCI write stalled for {:?} with no progress",
                    ctrl.progress_timeout()
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
    loop {
        ctrl.check()?;
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                ctrl.check()?;
                ensure!(
                    last_progress.elapsed() < ctrl.progress_timeout(),
                    "Pure-PQ ZAP OCI flush stalled for {:?} with no progress",
                    ctrl.progress_timeout()
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_zap_frame_cancellable<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    ctrl: &PullControl,
) -> Result<bool> {
    let mut len_hdr = [0u8; 4];
    if !read_exact_cancellable(reader, &mut len_hdr[..1], ctrl, true)
        .context("reading ZAP frame length prefix")?
    {
        return Ok(false);
    }
    read_exact_cancellable(reader, &mut len_hdr[1..], ctrl, false)
        .context("reading truncated ZAP frame length prefix")?;
    let frame_len = u32::from_be_bytes(len_hdr) as usize;
    ensure!(frame_len > 0, "zap: zero-length frame");
    ensure!(
        frame_len <= MAX_FRAME_SIZE,
        "zap: frame size {frame_len} exceeds MAX_FRAME_SIZE ({MAX_FRAME_SIZE})"
    );
    buf.resize(frame_len, 0);
    read_exact_cancellable(reader, buf, ctrl, false)
        .with_context(|| format!("reading ZAP frame body ({frame_len} bytes)"))?;
    Ok(true)
}

fn write_zap_frame_cancellable<W: Write>(
    writer: &mut W,
    wbuf: &mut Vec<u8>,
    msg: &[u8],
    ctrl: &PullControl,
) -> Result<()> {
    ensure!(
        !msg.is_empty() && msg.len() <= MAX_FRAME_SIZE,
        "zap: invalid outbound frame length {}",
        msg.len()
    );
    wbuf.clear();
    wbuf.reserve(4 + msg.len());
    wbuf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    wbuf.extend_from_slice(msg);
    write_all_cancellable(writer, wbuf, ctrl).context("writing ZAP frame")
}

/// Read one `[be32 frame_len][ZAP message]` frame into `buf`.
/// Returns `Ok(false)` on clean EOF at the frame boundary.
pub fn read_zap_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<bool> {
    let mut len_hdr = [0u8; 4];
    match reader.read_exact(&mut len_hdr[..1]) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e).context("reading ZAP frame length prefix"),
    }
    reader
        .read_exact(&mut len_hdr[1..])
        .context("reading truncated ZAP frame length prefix")?;
    let frame_len = u32::from_be_bytes(len_hdr) as usize;
    ensure!(frame_len > 0, "zap: zero-length frame");
    ensure!(
        frame_len <= MAX_FRAME_SIZE,
        "zap: frame size {frame_len} exceeds MAX_FRAME_SIZE ({MAX_FRAME_SIZE})"
    );
    buf.resize(frame_len, 0);
    reader
        .read_exact(buf)
        .with_context(|| format!("reading ZAP frame body ({frame_len} bytes)"))?;
    Ok(true)
}

/// Write one `[be32 frame_len][ZAP message]` frame coalesced into `wbuf`.
pub fn write_zap_frame<W: Write>(writer: &mut W, wbuf: &mut Vec<u8>, msg: &[u8]) -> Result<()> {
    ensure!(
        !msg.is_empty() && msg.len() <= MAX_FRAME_SIZE,
        "zap: invalid outbound frame length {}",
        msg.len()
    );
    wbuf.clear();
    wbuf.reserve(4 + msg.len());
    wbuf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    wbuf.extend_from_slice(msg);
    writer.write_all(wbuf).context("writing ZAP frame")?;
    writer.flush().context("flushing ZAP frame")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Stream-level `0x82` -> `0x83` (+ `0x84` streaming) OCI exchange
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ZapResponseHead {
    status: u32,
    headers: Vec<(String, String)>,
}

impl ZapResponseHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
fn execute_zap_request_on_stream<S: Read + Write>(
    stream: &mut S,
    rbuf: &mut Vec<u8>,
    wbuf: &mut Vec<u8>,
    op_id: &str,
    stream_id: &str,
    headers: &[(&str, &str)],
    on_chunk: impl FnMut(u32, &[(String, String)], &[u8]) -> Result<()>,
) -> Result<ZapResponseHead> {
    let ctrl = PullControl::default_uncancelled();
    execute_zap_request_on_stream_with_control(
        stream, rbuf, wbuf, op_id, stream_id, headers, &ctrl, on_chunk,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_zap_request_on_stream_with_control<S: Read + Write>(
    stream: &mut S,
    rbuf: &mut Vec<u8>,
    wbuf: &mut Vec<u8>,
    op_id: &str,
    stream_id: &str,
    headers: &[(&str, &str)],
    ctrl: &PullControl,
    mut on_chunk: impl FnMut(u32, &[(String, String)], &[u8]) -> Result<()>,
) -> Result<ZapResponseHead> {
    ctrl.check()?;
    let req_bytes = encode_op_request(false, 0, 0, op_id, "", "", stream_id, headers, &[]);
    write_zap_frame_cancellable(stream, wbuf, &req_bytes, ctrl)?;

    ensure!(
        read_zap_frame_cancellable(stream, rbuf, ctrl)?,
        "zap: peer closed connection before OpResponse for '{op_id}'"
    );
    let op_resp = decode_op_response(rbuf)?;
    let status = if op_resp.status == 0 {
        200
    } else {
        op_resp.status
    };
    let edge_flags = op_resp.edge_flags;
    let resp_headers: Vec<(String, String)> = op_resp
        .headers()?
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    if !op_resp.payload.is_empty() {
        on_chunk(status, &resp_headers, op_resp.payload)?;
    }

    if edge_flags & EDGE_FLAG_STREAMING != 0 {
        loop {
            ctrl.check()?;
            ensure!(
                read_zap_frame_cancellable(stream, rbuf, ctrl)?,
                "zap: truncated streaming response before StreamFlagEnd for '{op_id}'"
            );
            let frame = decode_stream_frame(rbuf)?;
            if !stream_id.is_empty() && !frame.stream_id.is_empty() {
                ensure!(
                    frame.stream_id == stream_id,
                    "zap: stream ID mismatch (expected '{stream_id}', got '{}')",
                    frame.stream_id
                );
            }
            ensure!(
                frame.flags & STREAM_FLAG_CANCEL == 0,
                "zap: server cancelled streaming response for '{op_id}'"
            );
            if !frame.data.is_empty() {
                on_chunk(status, &resp_headers, frame.data)?;
            }
            if frame.flags & STREAM_FLAG_END != 0 {
                break;
            }
        }
    }

    Ok(ZapResponseHead {
        status,
        headers: resp_headers,
    })
}

#[derive(Deserialize)]
struct ZapTokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

fn parse_token_json(target: &str, status: u32, body: &[u8]) -> Result<String> {
    ensure!(
        (200..300).contains(&status),
        "Pure-PQ ZAP Bearer token exchange at {target} failed with status {status}: {}",
        String::from_utf8_lossy(&body[..body.len().min(256)])
    );
    let parsed: ZapTokenResponse =
        serde_json::from_slice(body).context("parsing ZAP Bearer token JSON response")?;
    parsed
        .token
        .filter(|t| !t.is_empty())
        .or_else(|| parsed.access_token.filter(|t| !t.is_empty()))
        .ok_or_else(|| {
            anyhow::anyhow!("ZAP Bearer token response from {target} contained no token")
        })
}

// ---------------------------------------------------------------------------
// Pooled Pure-PQ mTLS 1.3 `OciZapClient`
// ---------------------------------------------------------------------------

/// Error returned when establishing the initial Pure-PQ ZAP OCI session.
#[derive(Debug)]
pub enum ZapConnectError {
    /// DNS or TCP connect failed across all candidate `.zt` ZAP addresses.
    /// Eligible for HTTPS fallback ONLY when `!zap_only`.
    Unreachable(anyhow::Error),
    /// Cryptographic, certificate, or Pure-PQ TLS verification failure.
    /// ALWAYS fails closed — never falls back to classical HTTPS.
    Fatal(anyhow::Error),
}

struct ZapConn {
    stream: StreamOwned<ClientConnection, TcpStream>,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
}

fn connect_tcp_with_timeout(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no socket addresses resolved for '{addr}'"),
        ));
    }
    let mut last_err: Option<io::Error> = None;
    for sock_addr in addrs {
        match TcpStream::connect_timeout(&sock_addr, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            format!("unable to connect to '{addr}'"),
        )
    }))
}

fn dial_pure_pq_conn(
    addr: &str,
    server_name: &ServerName<'static>,
    tls_config: &Arc<ClientConfig>,
    connect_timeout: Duration,
) -> std::result::Result<ZapConn, ZapConnectError> {
    let mut tcp = connect_tcp_with_timeout(addr, connect_timeout)
        .map_err(|e| ZapConnectError::Unreachable(anyhow::anyhow!("dial {addr}: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(DEFAULT_HANDSHAKE_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(DEFAULT_HANDSHAKE_TIMEOUT));

    let mut conn = ClientConnection::new(Arc::clone(tls_config), server_name.clone())
        .map_err(|e| ZapConnectError::Fatal(anyhow::anyhow!("init Pure-PQ TLS {addr}: {e}")))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| {
            ZapConnectError::Fatal(anyhow::anyhow!("Pure-PQ mTLS 1.3 handshake {addr}: {e}"))
        })?;
    }
    verify_pure_pq_client_session(&conn).map_err(ZapConnectError::Fatal)?;

    let _ = tcp.set_read_timeout(Some(IO_POLL_SLICE));
    let _ = tcp.set_write_timeout(Some(IO_POLL_SLICE));
    Ok(ZapConn {
        stream: StreamOwned::new(conn, tcp),
        rbuf: Vec::with_capacity(64 * 1024),
        wbuf: Vec::with_capacity(4096),
    })
}

/// Dial a single verified Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65/87`, zero ALPN)
/// binary ZAP stream with `io_timeout` applied to both reads and writes.
pub(crate) fn dial_pure_pq_tls_stream(
    addr: &str,
    server_name: &ServerName<'static>,
    tls_config: &Arc<ClientConfig>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> std::result::Result<StreamOwned<ClientConnection, TcpStream>, ZapConnectError> {
    let conn = dial_pure_pq_conn(addr, server_name, tls_config, connect_timeout)?;
    let _ = conn.stream.sock.set_read_timeout(Some(io_timeout));
    let _ = conn.stream.sock.set_write_timeout(Some(io_timeout));
    Ok(conn.stream)
}

/// Thread-safe, connection-pooled Pure-PQ mTLS 1.3 binary ZAP client for internal OCI pulls.
pub struct OciZapClient {
    addr: String,
    host_header: String,
    server_name: ServerName<'static>,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    pool: Mutex<Vec<ZapConn>>,
    stream_seq: AtomicU64,
}

impl OciZapClient {
    /// Establish a verified Pure-PQ mTLS 1.3 connection to the first reachable address in `cfg`.
    pub fn connect(cfg: &OciZapConfig) -> std::result::Result<Self, ZapConnectError> {
        let tls_config = build_pure_pq_client_config(&cfg.tls).map_err(ZapConnectError::Fatal)?;
        let server_name = ServerName::try_from(cfg.server_name.clone()).map_err(|_| {
            ZapConnectError::Fatal(anyhow::anyhow!(
                "invalid Pure-PQ ZAP TLS server name '{}'",
                cfg.server_name
            ))
        })?;
        if cfg.addrs.is_empty() {
            return Err(ZapConnectError::Fatal(anyhow::anyhow!(
                "no Pure-PQ ZAP addresses configured"
            )));
        }

        let mut last_unreachable: Option<anyhow::Error> = None;
        for addr in &cfg.addrs {
            match dial_pure_pq_conn(
                addr,
                &server_name,
                &tls_config,
                DEFAULT_CONNECT_TIMEOUT,
            ) {
                Ok(conn) => {
                    tracing::debug!(
                        zap_addr = %addr,
                        host = %cfg.host_header,
                        sni = %cfg.server_name,
                        "established Pure-PQ mTLS 1.3 binary ZAP OCI registry session"
                    );
                    return Ok(Self {
                        addr: addr.clone(),
                        host_header: cfg.host_header.clone(),
                        server_name,
                        tls_config,
                        connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                        pool: Mutex::new(vec![conn]),
                        stream_seq: AtomicU64::new(1),
                    });
                }
                Err(ZapConnectError::Unreachable(err)) => {
                    last_unreachable = Some(err);
                }
                Err(ZapConnectError::Fatal(err)) => {
                    return Err(ZapConnectError::Fatal(err));
                }
            }
        }

        Err(ZapConnectError::Unreachable(
            last_unreachable.unwrap_or_else(|| {
                anyhow::anyhow!("no reachable Pure-PQ ZAP OCI endpoints in {:?}", cfg.addrs)
            }),
        ))
    }

    fn next_stream_id(&self) -> String {
        let n = self.stream_seq.fetch_add(1, Ordering::Relaxed);
        format!("oci-{n}")
    }

    fn acquire_conn(&self) -> Result<(ZapConn, bool)> {
        if let Some(conn) = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop() {
            return Ok((conn, true));
        }
        let conn = dial_pure_pq_conn(
            &self.addr,
            &self.server_name,
            &self.tls_config,
            self.connect_timeout,
        )
        .map_err(|e| match e {
            ZapConnectError::Unreachable(err) | ZapConnectError::Fatal(err) => err,
        })?;
        Ok((conn, false))
    }

    fn release_conn(&self, conn: ZapConn) {
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < MAX_IDLE_CONNS {
            guard.push(conn);
        }
    }

    fn execute_pooled<S>(
        &self,
        op_id: &str,
        headers: &[(&str, &str)],
        ctrl: &PullControl,
        state: &mut S,
        mut reset: impl FnMut(&mut S),
        mut on_chunk: impl FnMut(&mut S, u32, &[(String, String)], &[u8]) -> Result<()>,
    ) -> Result<ZapResponseHead> {
        for attempt in 0..2 {
            ctrl.check()?;
            let (mut conn, reused) = self.acquire_conn()?;
            let stream_id = self.next_stream_id();
            reset(state);
            let res = execute_zap_request_on_stream_with_control(
                &mut conn.stream,
                &mut conn.rbuf,
                &mut conn.wbuf,
                op_id,
                &stream_id,
                headers,
                ctrl,
                |status, hdrs, chunk| on_chunk(state, status, hdrs, chunk),
            );
            match res {
                Ok(head) => {
                    self.release_conn(conn);
                    return Ok(head);
                }
                Err(err) if reused && attempt == 0 && !ctrl.is_cancelled() && !ctrl.remaining().is_zero() => {
                    tracing::debug!(
                        zap_addr = %self.addr,
                        op_id = %op_id,
                        error = %err,
                        "pooled Pure-PQ ZAP connection stale, reconnecting once"
                    );
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!("loop executes at most twice and always returns on attempt 1")
    }

    fn get_bytes_raw(
        &self,
        target: &str,
        accept: &str,
        auth_header: Option<&str>,
        max_bytes: usize,
        ctrl: &PullControl,
    ) -> Result<(ZapResponseHead, Vec<u8>)> {
        let op_id = format!("GET {target}");
        let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(3);
        hdrs.push(("Host", &self.host_header));
        if !accept.is_empty() {
            hdrs.push(("Accept", accept));
        }
        if let Some(a) = auth_header {
            hdrs.push(("Authorization", a));
        }

        let mut body = Vec::new();
        let head = self.execute_pooled(
            &op_id,
            &hdrs,
            ctrl,
            &mut body,
            |buf| buf.clear(),
            |buf, _status, _hdrs, chunk| {
                ensure!(
                    buf.len().saturating_add(chunk.len()) <= max_bytes,
                    "Pure-PQ ZAP response body exceeded limit of {max_bytes} bytes"
                );
                buf.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        Ok((head, body))
    }

    fn exchange_bearer_token(
        &self,
        www_auth: &str,
        auth: Option<&CriAuthConfig>,
        ctrl: &PullControl,
    ) -> Result<String> {
        let challenge = parse_www_authenticate(www_auth)
            .with_context(|| format!("parsing WWW-Authenticate '{www_auth}'"))?;
        ensure!(
            challenge.scheme == "bearer",
            "expected Bearer auth scheme, got '{}'",
            challenge.scheme
        );
        let realm = challenge
            .params
            .get("realm")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("Bearer challenge missing realm parameter"))?;
        let target = rewrite_realm_to_zap_target(
            realm,
            challenge.params.get("service").map(String::as_str),
            challenge.params.get("scope").map(String::as_str),
        )
        .ok_or_else(|| {
            anyhow::anyhow!(
                "refusing external WWW-Authenticate Bearer realm '{realm}' over internal Pure-PQ ZAP"
            )
        })?;

        let basic = basic_auth_header(auth);
        let (mut head, mut body) = self.get_bytes_raw(
            &target,
            "application/json",
            basic.as_deref(),
            MAX_TOKEN_BYTES,
            ctrl,
        )?;
        // Mirror HTTPS registry fallback: if supplied imagePullSecrets credentials are
        // rejected (401/403), retry once anonymously so public internal repos still pull.
        let try_anon = basic.is_some()
            && matches!(head.status, 401 | 403)
            && !ctrl.is_cancelled()
            && !ctrl.remaining().is_zero();
        if let Some((anon_head, anon_body)) = try_anon
            .then(|| {
                self.get_bytes_raw(&target, "application/json", None, MAX_TOKEN_BYTES, ctrl)
                    .ok()
            })
            .flatten()
            .filter(|(h, _)| (200..300).contains(&h.status))
        {
            head = anon_head;
            body = anon_body;
        }
        parse_token_json(&target, head.status, &body)
    }

    fn resolve_auth_and_get_bytes(
        &self,
        api_path: &str,
        accept: &str,
        auth: Option<&CriAuthConfig>,
        bearer_token: &mut Option<String>,
        max_bytes: usize,
        ctrl: &PullControl,
    ) -> Result<(ZapResponseHead, Vec<u8>)> {
        let mut target = api_path.to_string();
        let mut retried_auth = false;
        let mut basic_override: Option<String> = None;

        for _ in 0..=(MAX_REDIRECTS + 1) {
            ctrl.check()?;
            let auth_hdr = if let Some(ref b) = basic_override {
                Some(b.clone())
            } else {
                bearer_token.as_deref().map(|t| format!("Bearer {t}"))
            };
            let (head, body) =
                self.get_bytes_raw(&target, accept, auth_hdr.as_deref(), max_bytes, ctrl)?;

            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head.header("location").ok_or_else(|| {
                    anyhow::anyhow!("ZAP redirect {} missing Location header", head.status)
                })?;
                target = rewrite_internal_redirect_target(loc).ok_or_else(|| {
                    anyhow::anyhow!(
                        "refusing external redirect Location '{loc}' during internal Pure-PQ ZAP pull"
                    )
                })?;
                continue;
            }

            if head.status == 401 && !retried_auth {
                retried_auth = true;
                let www_auth = head.header("www-authenticate").unwrap_or("").to_string();
                let challenge = parse_www_authenticate(&www_auth).with_context(|| {
                    format!("401 Unauthorized on ZAP {target} (WWW-Authenticate: '{www_auth}')")
                })?;
                match challenge.scheme.as_str() {
                    "bearer" => {
                        let token = self.exchange_bearer_token(&www_auth, auth, ctrl)?;
                        *bearer_token = Some(token);
                        continue;
                    }
                    "basic" => {
                        let basic = basic_auth_header(auth).ok_or_else(|| {
                            anyhow::anyhow!(
                                "ZAP registry {target} requires Basic auth but no CriAuthConfig provided"
                            )
                        })?;
                        basic_override = Some(basic);
                        continue;
                    }
                    other => bail!("unsupported ZAP registry auth scheme '{other}' on {target}"),
                }
            }

            return Ok((head, body));
        }
        bail!("exceeded maximum internal ZAP redirects ({MAX_REDIRECTS}) for {api_path}")
    }

    /// Fetch an OCI manifest, index, or config JSON blob over Pure-PQ ZAP.
    pub fn fetch_json_bytes(
        &self,
        api_path: &str,
        accept: &str,
        auth: Option<&CriAuthConfig>,
        bearer_token: &mut Option<String>,
    ) -> Result<(Vec<u8>, String, String)> {
        let ctrl = PullControl::default_uncancelled();
        self.fetch_json_bytes_with_control(api_path, accept, auth, bearer_token, &ctrl)
    }

    pub(crate) fn fetch_json_bytes_with_control(
        &self,
        api_path: &str,
        accept: &str,
        auth: Option<&CriAuthConfig>,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<(Vec<u8>, String, String)> {
        let (head, bytes) = self.resolve_auth_and_get_bytes(
            api_path,
            accept,
            auth,
            bearer_token,
            MAX_MANIFEST_BYTES,
            ctrl,
        )?;
        ensure!(
            (200..300).contains(&head.status),
            "Pure-PQ ZAP OCI GET {api_path} failed with status {}: {}",
            head.status,
            String::from_utf8_lossy(&bytes[..bytes.len().min(512)])
        );
        let header_digest = head.header("docker-content-digest").unwrap_or("");
        let content_type = head.header("content-type").unwrap_or("").to_string();
        let digest = if header_digest.starts_with("sha256:") {
            header_digest.to_string()
        } else {
            format!("sha256:{:x}", Sha256::digest(&bytes))
        };
        Ok((bytes, digest, content_type))
    }

    fn stream_blob_attempt(
        &self,
        target: &str,
        dest_file: &Path,
        auth_header: Option<&str>,
        ctrl: &PullControl,
    ) -> Result<(ZapResponseHead, u64, String, Vec<u8>)> {
        let op_id = format!("GET {target}");
        let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(2);
        hdrs.push(("Host", &self.host_header));
        if let Some(a) = auth_header {
            hdrs.push(("Authorization", a));
        }

        struct BlobSinkState {
            file: Option<File>,
            hasher: Sha256,
            total: u64,
            err_snippet: Vec<u8>,
        }

        let mut state = BlobSinkState {
            file: None,
            hasher: Sha256::new(),
            total: 0,
            err_snippet: Vec::new(),
        };

        let head = self.execute_pooled(
            &op_id,
            &hdrs,
            ctrl,
            &mut state,
            |st| {
                st.file = None;
                st.hasher = Sha256::new();
                st.total = 0;
                st.err_snippet.clear();
            },
            |st, status, _hdrs, chunk| {
                if (200..300).contains(&status) {
                    if st.file.is_none() {
                        let f = File::create(dest_file).with_context(|| {
                            format!("creating temp OCI layer blob {}", dest_file.display())
                        })?;
                        st.file = Some(f);
                    }
                    if let Some(ref mut f) = st.file {
                        f.write_all(chunk)?;
                    }
                    st.hasher.update(chunk);
                    st.total += chunk.len() as u64;
                } else if st.err_snippet.len() < 4096 {
                    let take = (4096 - st.err_snippet.len()).min(chunk.len());
                    st.err_snippet.extend_from_slice(&chunk[..take]);
                }
                Ok(())
            },
        )?;

        if (200..300).contains(&head.status) {
            if let Some(ref mut f) = state.file {
                f.flush()?;
            } else {
                // Handle valid 0-byte blob cleanly.
                let _ = File::create(dest_file).with_context(|| {
                    format!("creating empty OCI layer blob {}", dest_file.display())
                })?;
            }
        }
        let actual = format!("sha256:{:x}", state.hasher.finalize());
        Ok((head, state.total, actual, state.err_snippet))
    }

    /// Stream an OCI layer blob over Pure-PQ ZAP (`0x83` + `0x84` chunks) directly to
    /// `dest_file` while computing and verifying its SHA-256 digest.
    pub fn download_and_verify_blob(
        &self,
        api_path: &str,
        expected_digest: &str,
        dest_file: &Path,
        auth: Option<&CriAuthConfig>,
        bearer_token: &mut Option<String>,
    ) -> Result<u64> {
        let ctrl = PullControl::default_uncancelled();
        self.download_and_verify_blob_with_control(
            api_path,
            expected_digest,
            dest_file,
            auth,
            bearer_token,
            &ctrl,
        )
    }

    pub(crate) fn download_and_verify_blob_with_control(
        &self,
        api_path: &str,
        expected_digest: &str,
        dest_file: &Path,
        auth: Option<&CriAuthConfig>,
        bearer_token: &mut Option<String>,
        ctrl: &PullControl,
    ) -> Result<u64> {
        let mut target = api_path.to_string();
        let mut retried_auth = false;
        let mut basic_override: Option<String> = None;

        for _ in 0..=(MAX_REDIRECTS + 1) {
            ctrl.check()?;
            let auth_hdr = if let Some(ref b) = basic_override {
                Some(b.clone())
            } else {
                bearer_token.as_deref().map(|t| format!("Bearer {t}"))
            };

            let (head, total, actual_digest, snippet) =
                self.stream_blob_attempt(&target, dest_file, auth_hdr.as_deref(), ctrl)?;

            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head.header("location").ok_or_else(|| {
                    anyhow::anyhow!("ZAP blob redirect {} missing Location header", head.status)
                })?;
                target = rewrite_internal_redirect_target(loc).ok_or_else(|| {
                    anyhow::anyhow!(
                        "refusing external blob redirect Location '{loc}' during internal Pure-PQ ZAP pull"
                    )
                })?;
                continue;
            }

            if head.status == 401 && !retried_auth {
                retried_auth = true;
                let www_auth = head.header("www-authenticate").unwrap_or("").to_string();
                let challenge = parse_www_authenticate(&www_auth).with_context(|| {
                    format!(
                        "401 Unauthorized on ZAP blob {target} (WWW-Authenticate: '{www_auth}')"
                    )
                })?;
                match challenge.scheme.as_str() {
                    "bearer" => {
                        let token = self.exchange_bearer_token(&www_auth, auth, ctrl)?;
                        *bearer_token = Some(token);
                        continue;
                    }
                    "basic" => {
                        let basic = basic_auth_header(auth).ok_or_else(|| {
                            anyhow::anyhow!(
                                "ZAP registry {target} requires Basic auth but no CriAuthConfig provided"
                            )
                        })?;
                        basic_override = Some(basic);
                        continue;
                    }
                    other => bail!("unsupported ZAP registry auth scheme '{other}' on {target}"),
                }
            }

            ensure!(
                (200..300).contains(&head.status),
                "Pure-PQ ZAP OCI blob GET {target} failed with status {}: {}",
                head.status,
                String::from_utf8_lossy(&snippet)
            );
            ensure!(
                actual_digest == expected_digest,
                "OCI layer blob digest mismatch over ZAP: expected {expected_digest}, got {actual_digest}"
            );
            return Ok(total);
        }

        bail!("exceeded maximum internal ZAP redirects ({MAX_REDIRECTS}) for blob {api_path}")
    }
}

// ---------------------------------------------------------------------------
// Unit tests (zero `unsafe_code`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::TcpListener;

    fn make_fake_bundle_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tls.crt"), b"placeholder-cert").unwrap();
        std::fs::write(dir.path().join("tls.key"), b"placeholder-key").unwrap();
        std::fs::write(dir.path().join("ca.crt"), b"placeholder-ca").unwrap();
        dir
    }

    #[test]
    fn detects_internal_hanzo_registries_and_rewrites_www_authenticate_realm() {
        for internal in [
            "oci.hanzo.ai",
            "OCI.HANZO.AI:443",
            "factory.hanzo.ai",
            "factory.hanzo.ai:8443",
            "git.hanzo.ai",
            "oci.zt",
            "oci.zt:9653",
            "git.zt",
            "git.zt:9653",
            "git.zt.",
        ] {
            assert!(
                is_internal_hanzo_registry(internal),
                "expected '{internal}' to be detected as internal Hanzo registry"
            );
        }

        for external in [
            "docker.io",
            "registry-1.docker.io",
            "ghcr.io",
            "gcr.io",
            "quay.io",
            "oci.hanzo.ai.evil.example",
            "127.0.0.1:5000",
            "localhost:5000",
        ] {
            assert!(
                !is_internal_hanzo_registry(external),
                "expected '{external}' NOT to be detected as internal Hanzo registry"
            );
        }

        assert!(is_zt_registry("oci.zt"));
        assert!(is_zt_registry("git.zt:9653"));
        assert!(!is_zt_registry("oci.hanzo.ai"));

        assert_eq!(
            rewrite_realm_to_zap_target(
                "https://factory.hanzo.ai/v2/token",
                Some("container_registry"),
                Some("repository:hanzoai/vm:pull"),
            )
            .as_deref(),
            Some("/v2/token?service=container_registry&scope=repository%3Ahanzoai%2Fvm%3Apull")
        );

        assert_eq!(
            rewrite_realm_to_zap_target(
                "https://oci.hanzo.ai/v2/token?account=ci",
                Some("oci.hanzo.ai"),
                Some("*"),
            )
            .as_deref(),
            Some("/v2/token?account=ci&service=oci.hanzo.ai&scope=%2A")
        );

        assert_eq!(
            rewrite_realm_to_zap_target(
                "https://git.zt:9653/v2/token",
                Some("container_registry"),
                None,
            )
            .as_deref(),
            Some("/v2/token?service=container_registry")
        );

        assert_eq!(
            rewrite_realm_to_zap_target("/v2/token", Some("container_registry"), None).as_deref(),
            Some("/v2/token?service=container_registry")
        );

        // External auth servers must never be rewritten onto internal ZAP.
        assert_eq!(
            rewrite_realm_to_zap_target(
                "https://auth.docker.io/token",
                Some("registry.docker.io"),
                Some("repository:library/alpine:pull"),
            ),
            None
        );
    }

    #[test]
    fn wire_codec_round_trips_op_request_op_response_and_stream_frame() {
        let req_headers = [
            ("Host", "oci.hanzo.ai"),
            ("Accept", "application/vnd.oci.image.manifest.v1+json"),
            ("Authorization", "Bearer tok-123"),
        ];
        let req_raw = encode_op_request(
            false,
            EDGE_FLAG_RATE_LIMIT_CHARGED,
            42,
            "GET /v2/hanzoai/vm/manifests/2.2.22",
            "hanzo",
            "kubelet",
            "oci-7",
            &req_headers,
            b"req-body",
        );
        let msg = ZapMessageView::parse(&req_raw).unwrap();
        assert_eq!(msg.version(), ZAP_VERSION_2);
        assert_eq!(msg.msg_type(), MSG_TYPE_OP_REQUEST);
        let req = decode_op_request(&req_raw).unwrap();
        assert!(!req.is_admin);
        assert_eq!(req.edge_flags, EDGE_FLAG_RATE_LIMIT_CHARGED);
        assert_eq!(req.permissions, 42);
        assert_eq!(req.op_id, "GET /v2/hanzoai/vm/manifests/2.2.22");
        assert_eq!(req.tenant_id, "hanzo");
        assert_eq!(req.user_id, "kubelet");
        assert_eq!(req.stream_id, "oci-7");
        assert_eq!(req.headers().unwrap(), req_headers);
        assert_eq!(req.payload, b"req-body");

        let resp_headers = [
            ("Content-Type", "application/octet-stream"),
            ("Docker-Content-Digest", "sha256:abcd"),
        ];
        let resp_raw = encode_op_response(200, EDGE_FLAG_STREAMING, &resp_headers, b"head-chunk");
        let resp = decode_op_response(&resp_raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.edge_flags, EDGE_FLAG_STREAMING);
        assert_eq!(resp.headers().unwrap(), resp_headers);
        assert_eq!(resp.payload, b"head-chunk");

        let sf_raw = encode_stream_frame("oci-7", 3, STREAM_FLAG_DATA | STREAM_FLAG_END, b"tail");
        let sf = decode_stream_frame(&sf_raw).unwrap();
        assert_eq!(sf.stream_id, "oci-7");
        assert_eq!(sf.seq, 3);
        assert_eq!(sf.flags, STREAM_FLAG_DATA | STREAM_FLAG_END);
        assert_eq!(sf.data, b"tail");

        // Wrong message type must fail closed.
        assert!(decode_op_response(&req_raw).is_err());
        assert!(decode_stream_frame(&resp_raw).is_err());
        assert!(decode_op_request(&sf_raw).is_err());
    }

    #[test]
    fn streams_large_blob_reassembly_and_token_rewrite_over_same_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let blob_head = vec![0xAAu8; 64 * 1024];
        let blob_mid = vec![0xBBu8; 64 * 1024];
        let blob_tail = vec![0xCCu8; 17_321];
        let mut expected_blob = Vec::new();
        expected_blob.extend_from_slice(&blob_head);
        expected_blob.extend_from_slice(&blob_mid);
        expected_blob.extend_from_slice(&blob_tail);
        let expected_digest = format!("sha256:{:x}", Sha256::digest(&expected_blob));

        let head_c = blob_head.clone();
        let mid_c = blob_mid.clone();
        let tail_c = blob_tail.clone();
        let digest_c = expected_digest.clone();

        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut rbuf = Vec::new();
            let mut wbuf = Vec::new();

            // 1. First request without token -> 401 with factory.hanzo.ai WWW-Authenticate.
            assert!(read_zap_frame(&mut sock, &mut rbuf).unwrap());
            let r1 = decode_op_request(&rbuf).unwrap();
            assert_eq!(r1.op_id, "GET /v2/hanzoai/vm/blobs/sha256:test");
            let unauth = encode_op_response(
                401,
                0,
                &[(
                    "WWW-Authenticate",
                    "Bearer realm=\"https://factory.hanzo.ai/v2/token\",service=\"container_registry\",scope=\"repository:hanzoai/vm:pull\"",
                )],
                b"",
            );
            write_zap_frame(&mut sock, &mut wbuf, &unauth).unwrap();

            // 2. Rewritten /v2/token exchange arrives on the SAME persistent connection!
            assert!(read_zap_frame(&mut sock, &mut rbuf).unwrap());
            let r2 = decode_op_request(&rbuf).unwrap();
            assert_eq!(
                r2.op_id,
                "GET /v2/token?service=container_registry&scope=repository%3Ahanzoai%2Fvm%3Apull"
            );
            let tok = encode_op_response(
                200,
                0,
                &[("Content-Type", "application/json")],
                br#"{"token":"zap-internal-bearer-tok"}"#,
            );
            write_zap_frame(&mut sock, &mut wbuf, &tok).unwrap();

            // 3. Authenticated blob request -> streaming 0x83 head + 0x84 chunks + StreamFlagEnd.
            assert!(read_zap_frame(&mut sock, &mut rbuf).unwrap());
            let r3 = decode_op_request(&rbuf).unwrap();
            assert_eq!(r3.op_id, "GET /v2/hanzoai/vm/blobs/sha256:test");
            let r3_hdrs = r3.headers().unwrap();
            assert!(r3_hdrs
                .iter()
                .any(|(k, v)| *k == "Authorization" && *v == "Bearer zap-internal-bearer-tok"));
            let sid = r3.stream_id.to_string();

            let resp_head = encode_op_response(
                200,
                EDGE_FLAG_STREAMING,
                &[
                    ("Content-Type", "application/octet-stream"),
                    ("Docker-Content-Digest", &digest_c),
                ],
                &head_c,
            );
            write_zap_frame(&mut sock, &mut wbuf, &resp_head).unwrap();

            let f1 = encode_stream_frame(&sid, 1, STREAM_FLAG_DATA, &mid_c);
            write_zap_frame(&mut sock, &mut wbuf, &f1).unwrap();

            let f2 = encode_stream_frame(&sid, 2, STREAM_FLAG_DATA, &tail_c);
            write_zap_frame(&mut sock, &mut wbuf, &f2).unwrap();

            let f3 = encode_stream_frame(&sid, 3, STREAM_FLAG_END, b"");
            write_zap_frame(&mut sock, &mut wbuf, &f3).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let mut rbuf = Vec::new();
        let mut wbuf = Vec::new();

        // Step 1: initial unauthenticated request -> 401
        let head1 = execute_zap_request_on_stream(
            &mut client,
            &mut rbuf,
            &mut wbuf,
            "GET /v2/hanzoai/vm/blobs/sha256:test",
            "oci-1",
            &[("Host", "oci.hanzo.ai")],
            |_, _, _| Ok(()),
        )
        .unwrap();
        assert_eq!(head1.status, 401);
        let challenge = parse_www_authenticate(head1.header("www-authenticate").unwrap()).unwrap();
        let token_target = rewrite_realm_to_zap_target(
            challenge.params.get("realm").unwrap(),
            challenge.params.get("service").map(String::as_str),
            challenge.params.get("scope").map(String::as_str),
        )
        .unwrap();

        // Step 2: token exchange on the SAME connection
        let mut token_body = Vec::new();
        let head2 = execute_zap_request_on_stream(
            &mut client,
            &mut rbuf,
            &mut wbuf,
            &format!("GET {token_target}"),
            "oci-2",
            &[("Host", "oci.hanzo.ai")],
            |_, _, chunk| {
                token_body.extend_from_slice(chunk);
                Ok(())
            },
        )
        .unwrap();
        let token = parse_token_json(&token_target, head2.status, &token_body).unwrap();
        assert_eq!(token, "zap-internal-bearer-tok");

        // Step 3: streaming blob download & SHA-256 verification
        let mut reassembled = Vec::new();
        let mut hasher = Sha256::new();
        let auth_val = format!("Bearer {token}");
        let head3 = execute_zap_request_on_stream(
            &mut client,
            &mut rbuf,
            &mut wbuf,
            "GET /v2/hanzoai/vm/blobs/sha256:test",
            "oci-3",
            &[("Host", "oci.hanzo.ai"), ("Authorization", &auth_val)],
            |_, _, chunk| {
                reassembled.extend_from_slice(chunk);
                hasher.update(chunk);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(head3.status, 200);
        assert_eq!(reassembled, expected_blob);
        assert_eq!(format!("sha256:{:x}", hasher.finalize()), expected_digest);

        server.join().unwrap();
    }

    #[test]
    fn rejects_cancelled_truncated_and_mismatched_stream_frames() {
        // 1. Server cancels mid-stream.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut rbuf = Vec::new();
                let mut wbuf = Vec::new();
                assert!(read_zap_frame(&mut s, &mut rbuf).unwrap());
                let resp = encode_op_response(200, EDGE_FLAG_STREAMING, &[], b"part1");
                write_zap_frame(&mut s, &mut wbuf, &resp).unwrap();
                let cancel = encode_stream_frame("oci-9", 1, STREAM_FLAG_CANCEL, b"");
                write_zap_frame(&mut s, &mut wbuf, &cancel).unwrap();
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            let err = execute_zap_request_on_stream(
                &mut cli,
                &mut Vec::new(),
                &mut Vec::new(),
                "GET /v2/a/blobs/sha256:x",
                "oci-9",
                &[("Host", "oci.hanzo.ai")],
                |_, _, _| Ok(()),
            )
            .unwrap_err();
            assert!(err.to_string().contains("cancelled"));
            srv.join().unwrap();
        }

        // 2. Server closes connection before StreamFlagEnd.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut rbuf = Vec::new();
                let mut wbuf = Vec::new();
                assert!(read_zap_frame(&mut s, &mut rbuf).unwrap());
                let resp = encode_op_response(200, EDGE_FLAG_STREAMING, &[], b"partial");
                write_zap_frame(&mut s, &mut wbuf, &resp).unwrap();
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            let err = execute_zap_request_on_stream(
                &mut cli,
                &mut Vec::new(),
                &mut Vec::new(),
                "GET /v2/a/blobs/sha256:x",
                "oci-10",
                &[("Host", "oci.hanzo.ai")],
                |_, _, _| Ok(()),
            )
            .unwrap_err();
            assert!(err.to_string().contains("truncated"));
            srv.join().unwrap();
        }

        // 3. Server sends StreamFrame with wrong stream_id.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut rbuf = Vec::new();
                let mut wbuf = Vec::new();
                assert!(read_zap_frame(&mut s, &mut rbuf).unwrap());
                let resp = encode_op_response(200, EDGE_FLAG_STREAMING, &[], b"");
                write_zap_frame(&mut s, &mut wbuf, &resp).unwrap();
                let bad = encode_stream_frame("wrong-stream", 1, STREAM_FLAG_END, b"x");
                write_zap_frame(&mut s, &mut wbuf, &bad).unwrap();
            });
            let mut cli = TcpStream::connect(addr).unwrap();
            let err = execute_zap_request_on_stream(
                &mut cli,
                &mut Vec::new(),
                &mut Vec::new(),
                "GET /v2/a/blobs/sha256:x",
                "oci-11",
                &[("Host", "oci.hanzo.ai")],
                |_, _, _| Ok(()),
            )
            .unwrap_err();
            assert!(err.to_string().contains("stream ID mismatch"));
            srv.join().unwrap();
        }
    }

    #[test]
    fn fail_closed_under_zap_only_and_zt_hosts_while_external_laptop_falls_back() {
        let empty_home = tempfile::tempdir().unwrap();
        let no_default_dir = empty_home.path().join("no-etc-pq-zap-tls");
        let bundle_dir = make_fake_bundle_dir();

        // 1. External registry always uses HTTPS even under HANZO_ZAP_ONLY=1.
        let mut env = HashMap::new();
        env.insert("HANZO_ZAP_ONLY".to_string(), "1".to_string());
        let plan = plan_internal_zap_pull_with(
            "docker.io",
            "registry-1.docker.io",
            |k| env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap();
        assert_eq!(plan, InternalZapPlan::UseHttps);

        // 2. HANZO_ZAP_ONLY=1 without Pure-PQ certs MUST fail closed (never public HTTPS).
        let no_certs_env: HashMap<String, String> =
            [("HANZO_ZAP_ONLY".to_string(), "1".to_string())]
                .into_iter()
                .collect();
        let err = plan_internal_zap_pull_with(
            "oci.hanzo.ai",
            "oci.hanzo.ai",
            |k| no_certs_env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap_err();
        assert!(err.to_string().contains("forbids public HTTPS fallback"));

        // Internal .zt registry without certs MUST also fail closed even without HANZO_ZAP_ONLY.
        let empty_env: HashMap<String, String> = HashMap::new();
        let zt_err = plan_internal_zap_pull_with(
            "oci.zt",
            "oci.zt",
            |k| empty_env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap_err();
        assert!(zt_err.to_string().contains(".zt fabric"));

        // External developer laptop without certs and without HANZO_ZAP_ONLY falls back to HTTPS.
        let laptop_plan = plan_internal_zap_pull_with(
            "oci.hanzo.ai",
            "oci.hanzo.ai",
            |k| empty_env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap();
        assert_eq!(laptop_plan, InternalZapPlan::UseHttps);

        // 3. When Pure-PQ certs exist in HANZO_PQ_TLS_DIR, internal registries auto-select Pure-PQ ZAP.
        let mut zap_env = HashMap::new();
        zap_env.insert(
            "HANZO_PQ_TLS_DIR".to_string(),
            bundle_dir.path().display().to_string(),
        );
        zap_env.insert("HANZO_ZAP_ONLY".to_string(), "1".to_string());
        let plan = plan_internal_zap_pull_with(
            "oci.hanzo.ai",
            "oci.hanzo.ai",
            |k| zap_env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap();
        match plan {
            InternalZapPlan::UseZap(cfg) => {
                assert_eq!(
                    cfg.addrs,
                    vec![
                        DEFAULT_OCI_ZAP_ADDR.to_string(),
                        FALLBACK_OCI_ZAP_ADDR.to_string()
                    ]
                );
                assert_eq!(cfg.host_header, "oci.hanzo.ai");
                assert_eq!(cfg.server_name, DEFAULT_ZAP_SERVER_NAME);
                assert!(cfg.zap_only);
                assert_eq!(cfg.tls.ca_path, bundle_dir.path().join("ca.crt"));
            }
            InternalZapPlan::UseHttps => panic!("expected UseZap when PQ certs exist"),
        }

        // 4. Custom HANZO_OCI_ZAP_ADDR override normalizes bare hosts and comma-separated endpoints.
        zap_env.insert(
            "HANZO_OCI_ZAP_ADDR".to_string(),
            "zap+purepq://git.zt, oci.zt:19653".to_string(),
        );
        let plan = plan_internal_zap_pull_with(
            "factory.hanzo.ai",
            "factory.hanzo.ai",
            |k| zap_env.get(k).cloned(),
            Some(empty_home.path()),
            &no_default_dir,
        )
        .unwrap();
        match plan {
            InternalZapPlan::UseZap(cfg) => {
                assert_eq!(cfg.addrs, vec!["git.zt:9653", "oci.zt:19653"]);
            }
            InternalZapPlan::UseHttps => panic!("expected UseZap with HANZO_OCI_ZAP_ADDR"),
        }
    }

    #[test]
    fn enforces_strict_pure_pq_crypto_and_rejects_classical_non_pq_keys_and_sessions() {
        let provider = pure_pq_zap_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::MLKEM1024);
        assert!(provider
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            vec![SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]
        );
        assert_eq!(provider.signature_verification_algorithms.all.len(), 2);

        // Classical ECDSA P-256 key/cert bundle MUST be rejected fail-closed!
        let tmp = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![
            DEFAULT_ZAP_SERVER_NAME.to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let cert_path = tmp.path().join("tls.crt");
        let key_path = tmp.path().join("tls.key");
        let ca_path = tmp.path().join("ca.crt");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        std::fs::write(&ca_path, &cert_pem).unwrap();

        let classical_bundle = PqTlsBundle {
            cert_path,
            key_path,
            ca_path,
        };
        let err = build_pure_pq_client_config(&classical_bundle).unwrap_err();
        assert!(
            err.to_string().contains("ML-DSA-65/87"),
            "expected ML-DSA rejection for classical P-256 key, got: {err}"
        );

        // OciZapClient::connect MUST classify non-PQ keys as Fatal (never HTTPS fallback).
        let bad_cfg = OciZapConfig {
            addrs: vec!["127.0.0.1:9653".to_string()],
            host_header: "oci.hanzo.ai".to_string(),
            server_name: DEFAULT_ZAP_SERVER_NAME.to_string(),
            tls: classical_bundle,
            zap_only: false,
        };
        assert!(matches!(
            OciZapClient::connect(&bad_cfg),
            Err(ZapConnectError::Fatal(_))
        ));

        // Session verification accepts ONLY TLS 1.3 + MLKEM1024 + zero ALPN + peer certs.
        assert!(verify_pure_pq_session_params(
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::MLKEM1024),
            None,
            true,
        )
        .is_ok());

        // Rejects TLS 1.2, classical/hybrid key exchanges, ALPN, and unauthenticated server.
        assert!(verify_pure_pq_session_params(
            Some(ProtocolVersion::TLSv1_2),
            Some(NamedGroup::MLKEM1024),
            None,
            true,
        )
        .is_err());
        for bad_group in [
            None,
            Some(NamedGroup::X25519),
            Some(NamedGroup::secp256r1),
            Some(NamedGroup::X25519MLKEM768),
            Some(NamedGroup::secp256r1MLKEM768),
        ] {
            assert!(
                verify_pure_pq_session_params(
                    Some(ProtocolVersion::TLSv1_3),
                    bad_group,
                    None,
                    true,
                )
                .is_err(),
                "must reject non-MLKEM1024 group {bad_group:?}"
            );
        }
        assert!(verify_pure_pq_session_params(
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::MLKEM1024),
            Some(b"zap-stream/1"),
            true,
        )
        .is_err());
        assert!(verify_pure_pq_session_params(
            Some(ProtocolVersion::TLSv1_3),
            Some(NamedGroup::MLKEM1024),
            None,
            false,
        )
        .is_err());
    }

    #[test]
    fn zap_frame_read_aborts_promptly_on_cancel_and_stall() {
        use std::sync::atomic::AtomicBool;

        // 1. Silent peer with cancellation flag aborts well before any long timeout.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop1_tx, stop1_rx) = std::sync::mpsc::channel::<()>();
        let hold1 = std::thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            let _ = stop1_rx.recv_timeout(Duration::from_secs(5));
        });

        let mut cli = TcpStream::connect(addr).unwrap();
        cli.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            cancel_bg.store(true, Ordering::Release);
        });
        let ctrl = PullControl::new(cancel, Duration::from_secs(30), Duration::from_secs(30));
        let t0 = Instant::now();
        let err = read_zap_frame_cancellable(&mut cli, &mut Vec::new(), &ctrl).unwrap_err();
        let _ = stop1_tx.send(());
        trigger.join().unwrap();
        hold1.join().unwrap();
        assert!(format!("{err:#}").contains("cancelled"), "got: {err:#}");
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 2. Silent peer without cancel hits progress_timeout promptly.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let (stop2_tx, stop2_rx) = std::sync::mpsc::channel::<()>();
        let hold2 = std::thread::spawn(move || {
            let (_s, _) = listener2.accept().unwrap();
            let _ = stop2_rx.recv_timeout(Duration::from_secs(5));
        });
        let mut cli2 = TcpStream::connect(addr2).unwrap();
        cli2.set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        let ctrl2 = PullControl::new(
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(30),
            Duration::from_millis(120),
        );
        let t1 = Instant::now();
        let err2 = read_zap_frame_cancellable(&mut cli2, &mut Vec::new(), &ctrl2).unwrap_err();
        let _ = stop2_tx.send(());
        hold2.join().unwrap();
        assert!(format!("{err2:#}").contains("stalled"), "got: {err2:#}");
        assert!(t1.elapsed() < Duration::from_secs(2));
    }
}
