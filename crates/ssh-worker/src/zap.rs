//! Pure-PQ mTLS 1.3 binary ZAP v2 (`0x82`/`0x83`/`0x84`) client for:
//! 1. Authorizing `(actor, key_id, org, project, repo, op)` against `cloud`
//!    `POST /v1/ssh/authorize` over Pure-PQ ZAP (`zap+pq://cloud.zt:9653` or `unix://`).
//! 2. Dispatching ephemeral per-op `git-worker` sandboxes over `vsock://`, `unix://`,
//!    or Pure-PQ mTLS 1.3 `zap+pq://`, streaming stdin/stdout/stderr and returning exit code.
//!
//! Transport invariants (fail-closed):
//! - Plaintext `http://`, `https://`, `zap://`, and `zap-http://` schemes are rejected.
//! - Network hops enforce TLS 1.3 + `MLKEM1024` + FIPS 204 `ML-DSA-65`/`ML-DSA-87` mTLS,
//!   zero ALPN, and disabled session resumption (matching `hanzo-container::cri::oci_zap`).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::Duration;

use git_worker::protocol::{
    decode_op_response, decode_stream_frame, encode_op_request, encode_stream_frame,
    read_zap_frame, write_zap_frame, GitOp, GitWorkerRequest, GitWorkerResponse, ZapMessageView,
    EDGE_FLAG_STREAMING, MAX_STDERR_BYTES, MSG_TYPE_OP_RESPONSE, MSG_TYPE_STREAM_FRAME,
    REQ_FLAG_HAS_STDIN, REQ_FLAG_SINGLE_SHOT, STREAM_CHUNK_SIZE, STREAM_FLAG_ARTIFACT,
    STREAM_FLAG_CANCEL, STREAM_FLAG_DATA, STREAM_FLAG_END,
};
use rustls::client::Resumption;
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, SignatureScheme,
    StreamOwned,
};
use webpki::aws_lc_rs::{ML_DSA_65, ML_DSA_87};

use crate::cert::VerifiedIdentity;
use crate::command::ParsedGitCommand;

/// Canonical fleet directory for the ONE Hanzo PQ CA mTLS bundle (`hanzo-pq-zap-tls`).
pub const DEFAULT_PQ_TLS_DIR: &str = "/etc/hanzo/pq-zap-tls";

/// Canonical TLS SNI / DNS SAN issued by the ONE Hanzo PQ CA (`hanzo-pq-zap-tls`).
pub const DEFAULT_ZAP_SERVER_NAME: &str = "hanzo-pq-zap.internal";

/// Canonical `cloud` ZAP `op_id` for SSH Git authorization.
pub const AUTHORIZE_OP_ID: &str = "POST /v1/ssh/authorize";

/// Default `AF_VSOCK` port for `ssh-worker` control/accept proxy when vsock mode is used.
pub const DEFAULT_SSH_VSOCK_PORT: u32 = 5253;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_AUTH_IO_TIMEOUT: Duration = Duration::from_secs(15);

static NEXT_AUTH_STREAM_ID: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Endpoint validation (fail-closed: zero plaintext TCP or HTTP)
// ---------------------------------------------------------------------------

/// Parsed, validated Pure-PQ ZAP or local microVM endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZapTarget {
    /// Strict Pure-PQ mTLS 1.3 TCP/ZT endpoint (`zap+pq://host:port`, `*.zt:port`).
    PurePqTcp(String),
    /// Linux `AF_VSOCK` endpoint (`vsock://<cid>:<port>`).
    Vsock { cid: u32, port: u32 },
    /// Local Unix domain socket (`unix:///path` or `/path`).
    Unix(PathBuf),
}

impl ZapTarget {
    /// Parse and validate an endpoint address. Plaintext `http://`, `https://`, `zap://`,
    /// and legacy `zap-http://` schemes are unconditionally rejected.
    pub fn parse(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zap target address is empty",
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        for forbidden in [
            "http://",
            "https://",
            "zap://",
            "zap-http://",
            "zap+http://",
            "zaphttp://",
            "tcp://",
        ] {
            if lower.starts_with(forbidden) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "forbidden plaintext or legacy scheme in '{trimmed}'; \
                         use zap+pq://, vsock://, or unix://"
                    ),
                ));
            }
        }

        if let Some(rest) = trimmed.strip_prefix("unix://") {
            if rest.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty unix:// socket path",
                ));
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }
        if trimmed.starts_with('/') {
            return Ok(Self::Unix(PathBuf::from(trimmed)));
        }

        if let Some(rest) = trimmed.strip_prefix("vsock://") {
            let (cid_s, port_s) = rest.split_once(':').ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid vsock target '{trimmed}', want vsock://<cid>:<port>"),
                )
            })?;
            let cid = cid_s
                .parse::<u32>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vsock cid"))?;
            let port = port_s
                .parse::<u32>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vsock port"))?;
            return Ok(Self::Vsock { cid, port });
        }

        for pq_prefix in [
            "zap+native+pq+zt://",
            "zap+purepq+zt://",
            "zap+pq+zt://",
            "zap+native+pq://",
            "zap+purepq://",
            "zap+pq://",
        ] {
            if lower.starts_with(pq_prefix) {
                let host_port = trimmed[pq_prefix.len()..].trim_end_matches('/');
                if host_port.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "empty Pure-PQ ZAP host",
                    ));
                }
                return Ok(Self::PurePqTcp(host_port.to_string()));
            }
        }

        if trimmed.contains("://") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("unsupported scheme in '{trimmed}'; use zap+pq://, vsock://, or unix://"),
            ));
        }

        // Bare host:port is ALWAYS dialed over Strict Pure-PQ mTLS 1.3 (never plaintext TCP).
        Ok(Self::PurePqTcp(trimmed.trim_end_matches('/').to_string()))
    }
}

// ---------------------------------------------------------------------------
// Strict Pure-PQ mTLS 1.3 CryptoProvider & ClientConfig (ML-KEM-1024 + ML-DSA-65/87)
// ---------------------------------------------------------------------------

/// Resolved PEM paths for the ONE Hanzo PQ CA mTLS bundle (`hanzo-pq-zap-tls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqTlsBundle {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_path: PathBuf,
}

impl PqTlsBundle {
    pub fn from_dir(dir: &Path) -> io::Result<Self> {
        let cert_path =
            find_first(dir, &["tls.crt", "client.crt", "cert.pem"]).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Pure-PQ client cert not found in {}", dir.display()),
                )
            })?;
        let key_path = find_first(dir, &["tls.key", "client.key", "key.pem"]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Pure-PQ client key not found in {}", dir.display()),
            )
        })?;
        let ca_path = find_first(dir, &["ca.crt", "ca.pem"]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Pure-PQ CA cert not found in {}", dir.display()),
            )
        })?;
        Ok(Self {
            cert_path,
            key_path,
            ca_path,
        })
    }
}

fn find_first(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

static PURE_PQ_MLDSA_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// Strict Pure-PQ `CryptoProvider`: `MLKEM1024` ONLY, TLS 1.3 cipher suites ONLY,
/// and FIPS 204 `ML-DSA-65`/`ML-DSA-87` signature verification ONLY.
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

fn load_cert_chain(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let iter = CertificateDer::pem_file_iter(path)
        .map_err(|e| io::Error::other(format!("open PQ cert {}: {e}", path.display())))?;
    let mut certs = Vec::new();
    for item in iter {
        let cert =
            item.map_err(|e| io::Error::other(format!("parse PQ cert {}: {e}", path.display())))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates in {}", path.display()),
        ));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|e| io::Error::other(format!("load PQ key {}: {e}", path.display())))
}

/// Build a fail-closed Pure-PQ mTLS 1.3 `ClientConfig` (`MLKEM1024` + `ML-DSA-65/87`,
/// zero ALPN, session resumption disabled).
pub fn build_pure_pq_client_config(bundle: &PqTlsBundle) -> io::Result<Arc<ClientConfig>> {
    let provider = pure_pq_zap_crypto_provider();
    let ca_certs = load_cert_chain(&bundle.ca_path)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| io::Error::other(format!("add PQ CA cert: {e}")))?;
    }
    let client_certs = load_cert_chain(&bundle.cert_path)?;
    let client_key = load_private_key(&bundle.key_path)?;
    let signing = provider
        .key_provider
        .load_private_key(client_key.clone_key())
        .map_err(|e| io::Error::other(format!("load PQ signing key: {e}")))?;
    if signing
        .choose_scheme(&[SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87])
        .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pure-PQ ZAP requires a FIPS 204 ML-DSA-65/87 client key",
        ));
    }

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::other(format!("Pure-PQ TLS 1.3 config: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| io::Error::other(format!("Pure-PQ mTLS client cert: {e}")))?;

    cfg.alpn_protocols.clear();
    cfg.resumption = Resumption::disabled();
    Ok(Arc::new(cfg))
}

fn verify_pure_pq_session(conn: &ClientConnection) -> io::Result<()> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pure-PQ ZAP requires TLS 1.3",
        ));
    }
    if conn.negotiated_key_exchange_group().map(|g| g.name()) != Some(NamedGroup::MLKEM1024) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pure-PQ ZAP requires MLKEM1024 key exchange",
        ));
    }
    if conn.alpn_protocol().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pure-PQ ZAP forbids ALPN negotiation",
        ));
    }
    if conn
        .peer_certificates()
        .is_none_or(<[CertificateDer<'_>]>::is_empty)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Pure-PQ ZAP requires verified ML-DSA peer certificate chain",
        ));
    }
    Ok(())
}

fn dial_pure_pq_stream(
    addr: &str,
    server_name: &str,
    tls_config: &Arc<ClientConfig>,
    connect_timeout: Duration,
    io_timeout: Option<Duration>,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no socket addresses resolved for '{addr}'"),
        ));
    }
    let mut tcp = None;
    let mut last_err = None;
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, connect_timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut tcp = tcp.ok_or_else(|| {
        last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "connect failed"))
    })?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(DEFAULT_HANDSHAKE_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(DEFAULT_HANDSHAKE_TIMEOUT));

    let sni = ServerName::try_from(server_name.to_string()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid Pure-PQ ZAP server name '{server_name}'"),
        )
    })?;
    let mut conn = ClientConnection::new(Arc::clone(tls_config), sni)
        .map_err(|e| io::Error::other(format!("init Pure-PQ TLS: {e}")))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }
    verify_pure_pq_session(&conn)?;
    let _ = tcp.set_read_timeout(io_timeout);
    let _ = tcp.set_write_timeout(io_timeout);
    Ok(StreamOwned::new(conn, tcp))
}

// ---------------------------------------------------------------------------
// Binary AuthorizeRequest / AuthorizeResponse codec (byte-exact with cloud/apps/git)
// ---------------------------------------------------------------------------

/// Binary `0x82` payload sent to `cloud` (`POST /v1/ssh/authorize`).
///
/// Exact byte layout:
/// `[op_code: u8 (1=upload-pack, 2=receive-pack, 4=upload-archive)]`
/// `[actor_len: u16 LE][actor]`
/// `[key_id_len: u16 LE][key_id]`
/// `[org_len: u16 LE][org]`
/// `[project_len: u16 LE][project]`
/// `[repo_len: u16 LE][repo]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeRequest {
    pub op: GitOp,
    pub actor: String,
    pub key_id: String,
    pub org: String,
    pub project: String,
    pub repo: String,
}

impl AuthorizeRequest {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            1 + 10
                + self.actor.len()
                + self.key_id.len()
                + self.org.len()
                + self.project.len()
                + self.repo.len(),
        );
        out.push(self.op as u8);
        write_u16_str(&mut out, &self.actor)?;
        write_u16_str(&mut out, &self.key_id)?;
        write_u16_str(&mut out, &self.org)?;
        write_u16_str(&mut out, &self.project)?;
        write_u16_str(&mut out, &self.repo)?;
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        let mut pos = 0usize;
        if raw.is_empty() {
            return Err(invalid_data("authorize: empty request"));
        }
        let op = GitOp::from_u8(raw[0])?;
        if op == GitOp::Repack {
            return Err(invalid_data("authorize: unsupported op_code"));
        }
        pos += 1;
        let actor = read_u16_str(raw, &mut pos)?;
        let key_id = read_u16_str(raw, &mut pos)?;
        let org = read_u16_str(raw, &mut pos)?;
        let project = read_u16_str(raw, &mut pos)?;
        let repo = read_u16_str(raw, &mut pos)?;
        if pos != raw.len() {
            return Err(invalid_data("authorize: trailing bytes in request"));
        }
        Ok(Self {
            op,
            actor,
            key_id,
            org,
            project,
            repo,
        })
    }
}

/// Binary `0x83` payload returned by `cloud` (`POST /v1/ssh/authorize`).
///
/// Exact byte layout:
/// `[allowed: u8 (0|1)][flags: u8]`
/// `[repo_key_len: u16 LE][repo_key]`
/// `[default_branch_len: u16 LE][default_branch]`
/// `[s3_endpoint_len: u16 LE][s3_endpoint]`
/// `[refs_blob_len: u32 LE][refs_blob]`
/// `[pack_manifest_len: u32 LE][pack_manifest]`
/// `[reason_len: u16 LE][reason]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeResponse {
    pub allowed: bool,
    pub flags: u8,
    pub repo_key: String,
    pub default_branch: String,
    pub s3_endpoint: String,
    pub refs_blob: Vec<u8>,
    pub pack_manifest: Vec<u8>,
    pub reason: String,
}

impl AuthorizeResponse {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.refs_blob.len() > u32::MAX as usize || self.pack_manifest.len() > u32::MAX as usize
        {
            return Err(invalid_data("authorize: blob exceeds u32::MAX"));
        }
        let mut out = Vec::with_capacity(
            18 + self.repo_key.len()
                + self.default_branch.len()
                + self.s3_endpoint.len()
                + self.refs_blob.len()
                + self.pack_manifest.len()
                + self.reason.len(),
        );
        out.push(u8::from(self.allowed));
        out.push(self.flags);
        write_u16_str(&mut out, &self.repo_key)?;
        write_u16_str(&mut out, &self.default_branch)?;
        write_u16_str(&mut out, &self.s3_endpoint)?;
        out.extend_from_slice(&(self.refs_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.refs_blob);
        out.extend_from_slice(&(self.pack_manifest.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.pack_manifest);
        write_u16_str(&mut out, &self.reason)?;
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        if raw.len() < 2 {
            return Err(invalid_data("authorize: truncated response header"));
        }
        let allowed = raw[0] == 1;
        let flags = raw[1];
        let mut pos = 2usize;
        let repo_key = read_u16_str(raw, &mut pos)?;
        let default_branch = read_u16_str(raw, &mut pos)?;
        let s3_endpoint = read_u16_str(raw, &mut pos)?;
        let refs_blob = read_u32_bytes(raw, &mut pos)?;
        let pack_manifest = read_u32_bytes(raw, &mut pos)?;
        let reason = read_u16_str(raw, &mut pos)?;
        if pos != raw.len() {
            return Err(invalid_data("authorize: trailing bytes in response"));
        }
        Ok(Self {
            allowed,
            flags,
            repo_key,
            default_branch,
            s3_endpoint,
            refs_blob,
            pack_manifest,
            reason,
        })
    }
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn write_u16_str(dst: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let b = s.as_bytes();
    if b.len() > u16::MAX as usize {
        return Err(invalid_data("authorize: string exceeds u16::MAX"));
    }
    dst.extend_from_slice(&(b.len() as u16).to_le_bytes());
    dst.extend_from_slice(b);
    Ok(())
}

fn read_u16_str(raw: &[u8], pos: &mut usize) -> io::Result<String> {
    let len_end = pos
        .checked_add(2)
        .ok_or_else(|| invalid_data("authorize: offset overflow"))?;
    let hdr = raw
        .get(*pos..len_end)
        .ok_or_else(|| invalid_data("authorize: truncated u16 length"))?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
    let end = len_end
        .checked_add(len)
        .ok_or_else(|| invalid_data("authorize: string length overflow"))?;
    let bytes = raw
        .get(len_end..end)
        .ok_or_else(|| invalid_data("authorize: truncated string"))?;
    *pos = end;
    std::str::from_utf8(bytes)
        .map(str::to_string)
        .map_err(|_| invalid_data("authorize: invalid utf-8"))
}

fn read_u32_bytes(raw: &[u8], pos: &mut usize) -> io::Result<Vec<u8>> {
    let len_end = pos
        .checked_add(4)
        .ok_or_else(|| invalid_data("authorize: offset overflow"))?;
    let hdr = raw
        .get(*pos..len_end)
        .ok_or_else(|| invalid_data("authorize: truncated u32 length"))?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let end = len_end
        .checked_add(len)
        .ok_or_else(|| invalid_data("authorize: bytes length overflow"))?;
    let bytes = raw
        .get(len_end..end)
        .ok_or_else(|| invalid_data("authorize: truncated bytes"))?;
    *pos = end;
    Ok(bytes.to_vec())
}

// ---------------------------------------------------------------------------
// Authorizer & PackDispatcher traits + Pure-PQ ZAP implementations
// ---------------------------------------------------------------------------

/// Authorization decision returned by `cloud` `/v1/ssh/authorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthGrant {
    pub repo_key: String,
    pub default_branch: String,
    pub s3_endpoint: String,
    pub refs_blob: Vec<u8>,
    pub pack_manifest: Vec<u8>,
}

/// Authorizes `(identity, command)` against `cloud` before spawning a `git-worker`.
pub trait Authorizer: Send + Sync {
    fn authorize(
        &self,
        identity: &VerifiedIdentity,
        cmd: &ParsedGitCommand,
    ) -> Result<AuthGrant, String>;
}

/// Dispatches one authorized Git operation to an ephemeral `git-worker`.
pub trait PackDispatcher: Send + Sync {
    fn dispatch(
        &self,
        cmd: &ParsedGitCommand,
        grant: &AuthGrant,
        git_protocol: &str,
        stdin: Box<dyn Read + Send>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> io::Result<i32>;
}

/// Pure-PQ binary ZAP v2 client for `cloud` `POST /v1/ssh/authorize`.
pub struct CloudZapAuthorizer {
    target: ZapTarget,
    server_name: String,
    tls_config: Option<Arc<ClientConfig>>,
}

impl CloudZapAuthorizer {
    pub fn new(
        target: ZapTarget,
        server_name: String,
        tls_config: Option<Arc<ClientConfig>>,
    ) -> io::Result<Self> {
        if matches!(target, ZapTarget::PurePqTcp(_)) && tls_config.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Pure-PQ mTLS 1.3 bundle is required for network cloud ZAP endpoints",
            ));
        }
        Ok(Self {
            target,
            server_name,
            tls_config,
        })
    }

    fn exchange_authorize<S: Read + Write>(
        stream: &mut S,
        identity: &VerifiedIdentity,
        cmd: &ParsedGitCommand,
    ) -> Result<AuthGrant, String> {
        let req = AuthorizeRequest {
            op: cmd.kind.to_git_op(),
            actor: identity.principal.clone(),
            key_id: identity.key_id.clone(),
            org: cmd.org.clone(),
            project: cmd.project.clone(),
            repo: cmd.repo.clone(),
        };
        let payload = req
            .encode()
            .map_err(|e| format!("encode authorize request: {e}"))?;
        let orgs_csv = identity.orgs.join(",");
        let stream_id = format!(
            "ssh-auth-{}",
            NEXT_AUTH_STREAM_ID.fetch_add(1, Ordering::Relaxed)
        );
        let headers = [
            ("X-Org-Id", cmd.org.as_str()),
            ("X-User-Id", identity.principal.as_str()),
            ("X-Git-Orgs", orgs_csv.as_str()),
            ("Content-Type", "application/octet-stream"),
        ];
        let frame = encode_op_request(0, AUTHORIZE_OP_ID, &stream_id, &headers, &payload);
        let mut wbuf = Vec::with_capacity(frame.len() + 4);
        write_zap_frame(stream, &mut wbuf, &frame)
            .map_err(|e| format!("send authorize ZAP frame: {e}"))?;

        let mut rbuf = Vec::with_capacity(4096);
        let got = read_zap_frame(stream, &mut rbuf)
            .map_err(|e| format!("read authorize ZAP response: {e}"))?;
        if !got {
            return Err("cloud authorize closed connection before response".to_string());
        }
        let op_resp =
            decode_op_response(&rbuf).map_err(|e| format!("decode authorize OpResponse: {e}"))?;
        if op_resp.status != 200 {
            let reason = AuthorizeResponse::decode(op_resp.payload)
                .ok()
                .map(|r| r.reason)
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| format!("authorization denied (status {})", op_resp.status));
            return Err(reason);
        }
        let decoded = AuthorizeResponse::decode(op_resp.payload)
            .map_err(|e| format!("decode authorize payload: {e}"))?;
        if !decoded.allowed {
            let reason = if decoded.reason.is_empty() {
                "authorization denied".to_string()
            } else {
                decoded.reason
            };
            return Err(reason);
        }

        let s3_lower = decoded.s3_endpoint.trim().to_ascii_lowercase();
        for forbidden in ["http://", "tcp://", "zap://", "zap-http://", "zap+http://"] {
            if s3_lower.starts_with(forbidden) {
                return Err(format!(
                    "authorize returned forbidden plaintext s3_endpoint {:?}",
                    decoded.s3_endpoint
                ));
            }
        }

        let repo_key = if decoded.repo_key.is_empty() {
            cmd.repo_key()
        } else {
            decoded.repo_key
        };
        Ok(AuthGrant {
            repo_key,
            default_branch: decoded.default_branch,
            s3_endpoint: decoded.s3_endpoint,
            refs_blob: decoded.refs_blob,
            pack_manifest: decoded.pack_manifest,
        })
    }
}

impl Authorizer for CloudZapAuthorizer {
    fn authorize(
        &self,
        identity: &VerifiedIdentity,
        cmd: &ParsedGitCommand,
    ) -> Result<AuthGrant, String> {
        // Local fail-closed org check before making any RPC.
        if !identity.orgs.iter().any(|o| o == &cmd.org) {
            return Err(format!(
                "tenant org '{}' not authorized by IAM SSH certificate",
                cmd.org
            ));
        }

        match &self.target {
            ZapTarget::PurePqTcp(addr) => {
                let tls = self
                    .tls_config
                    .as_ref()
                    .ok_or_else(|| "missing Pure-PQ TLS config".to_string())?;
                let mut stream = dial_pure_pq_stream(
                    addr,
                    &self.server_name,
                    tls,
                    DEFAULT_CONNECT_TIMEOUT,
                    Some(DEFAULT_AUTH_IO_TIMEOUT),
                )
                .map_err(|e| format!("dial cloud Pure-PQ ZAP {addr}: {e}"))?;
                Self::exchange_authorize(&mut stream, identity, cmd)
            }
            ZapTarget::Unix(path) => {
                #[cfg(unix)]
                {
                    let mut stream = git_worker::vsock::unix_socket::connect_unix(path)
                        .map_err(|e| format!("dial cloud unix ZAP {}: {e}", path.display()))?;
                    let _ = stream.set_read_timeout(Some(DEFAULT_AUTH_IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(DEFAULT_AUTH_IO_TIMEOUT));
                    Self::exchange_authorize(&mut stream, identity, cmd)
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err("unix socket transport unsupported on this platform".to_string())
                }
            }
            ZapTarget::Vsock { cid, port } => {
                #[cfg(target_os = "linux")]
                {
                    let mut stream = git_worker::vsock::linux_vsock::connect_vsock(
                        *cid,
                        *port,
                        DEFAULT_CONNECT_TIMEOUT,
                    )
                    .map_err(|e| format!("dial cloud vsock {cid}:{port}: {e}"))?;
                    let _ = stream.set_read_timeout(Some(DEFAULT_AUTH_IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(DEFAULT_AUTH_IO_TIMEOUT));
                    Self::exchange_authorize(&mut stream, identity, cmd)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (cid, port);
                    Err("AF_VSOCK requires Linux".to_string())
                }
            }
        }
    }
}

/// Pure-PQ ZAP v2 dispatcher bridging SSH channels to ephemeral per-op `git-worker` sandboxes.
pub struct GitWorkerZapDispatcher {
    target: ZapTarget,
    server_name: String,
    tls_config: Option<Arc<ClientConfig>>,
}

impl GitWorkerZapDispatcher {
    pub fn new(
        target: ZapTarget,
        server_name: String,
        tls_config: Option<Arc<ClientConfig>>,
    ) -> io::Result<Self> {
        if matches!(target, ZapTarget::PurePqTcp(_)) && tls_config.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Pure-PQ mTLS 1.3 bundle is required for network git-worker ZAP endpoints",
            ));
        }
        Ok(Self {
            target,
            server_name,
            tls_config,
        })
    }

    fn build_worker_request(cmd: &ParsedGitCommand, grant: &AuthGrant) -> GitWorkerRequest {
        GitWorkerRequest {
            op: cmd.kind.to_git_op(),
            flags: REQ_FLAG_HAS_STDIN | REQ_FLAG_SINGLE_SHOT,
            repo_key: grant.repo_key.clone(),
            refs_blob: grant.refs_blob.clone(),
            s3_endpoint: grant.s3_endpoint.clone(),
            pack_manifest: grant.pack_manifest.clone(),
        }
    }
}

impl PackDispatcher for GitWorkerZapDispatcher {
    fn dispatch(
        &self,
        cmd: &ParsedGitCommand,
        grant: &AuthGrant,
        git_protocol: &str,
        stdin: Box<dyn Read + Send>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> io::Result<i32> {
        let req = Self::build_worker_request(cmd, grant);
        let resp = match &self.target {
            ZapTarget::Unix(path) => {
                #[cfg(unix)]
                {
                    let mut reader = git_worker::vsock::unix_socket::connect_unix(path)?;
                    let writer = reader.try_clone()?;
                    execute_on_split_stream(&mut reader, writer, &req, git_protocol, stdin, stdout)?
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, git_protocol, stdin, stdout);
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "unix socket transport unsupported on this platform",
                    ));
                }
            }
            ZapTarget::Vsock { cid, port } => {
                #[cfg(target_os = "linux")]
                {
                    let mut reader = git_worker::vsock::linux_vsock::connect_vsock(
                        *cid,
                        *port,
                        DEFAULT_CONNECT_TIMEOUT,
                    )?;
                    let _ = reader.set_read_timeout(None);
                    let _ = reader.set_write_timeout(None);
                    let writer = reader.try_clone()?;
                    execute_on_split_stream(&mut reader, writer, &req, git_protocol, stdin, stdout)?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (cid, port, git_protocol, stdin, stdout);
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "AF_VSOCK requires Linux",
                    ));
                }
            }
            ZapTarget::PurePqTcp(addr) => {
                let tls = self.tls_config.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "missing Pure-PQ TLS config",
                    )
                })?;
                let mut stream = dial_pure_pq_stream(
                    addr,
                    &self.server_name,
                    tls,
                    DEFAULT_CONNECT_TIMEOUT,
                    Some(Duration::from_millis(20)),
                )?;
                execute_on_duplex_tls(&mut stream, &req, git_protocol, stdin, stdout)?
            }
        };

        if !resp.stderr.is_empty() {
            let capped = &resp.stderr[..resp.stderr.len().min(MAX_STDERR_BYTES)];
            let _ = stderr.write_all(capped);
            let _ = stderr.flush();
        }
        Ok(resp.exit_code)
    }
}

/// Drive full-duplex ZAP v2 `0x82`/`0x83`/`0x84` streaming over a split Unix or
/// `AF_VSOCK` stream without deadlocking when `git-worker` emits `OpResponse` before
/// the SSH peer sends `SSH_MSG_CHANNEL_EOF`.
#[cfg(any(unix, target_os = "linux"))]
fn execute_on_split_stream<R, W>(
    reader: &mut R,
    mut writer: W,
    req: &GitWorkerRequest,
    git_protocol: &str,
    mut stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> io::Result<GitWorkerResponse>
where
    R: Read,
    W: Write + Send + 'static,
{
    use std::sync::atomic::AtomicBool;
    let stream_id = format!(
        "ssh-gw-{}",
        NEXT_AUTH_STREAM_ID.fetch_add(1, Ordering::Relaxed)
    );
    let payload = req.encode()?;
    let hdrs: Vec<(&str, &str)> = if git_protocol.is_empty() {
        Vec::new()
    } else {
        vec![("Git-Protocol", git_protocol)]
    };
    let op_frame = encode_op_request(
        EDGE_FLAG_STREAMING,
        req.op.as_op_id(),
        &stream_id,
        &hdrs,
        &payload,
    );
    let mut wbuf = Vec::with_capacity(op_frame.len() + 4);
    write_zap_frame(&mut writer, &mut wbuf, &op_frame)?;

    let done = Arc::new(AtomicBool::new(false));
    let done_clone = Arc::clone(&done);
    let sid = stream_id;
    let _ = std::thread::Builder::new()
        .name("ssh-worker-stdin-zap".into())
        .spawn(move || {
            let mut swbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
            let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
            let mut seq: u64 = 0;
            loop {
                if done_clone.load(Ordering::Acquire) {
                    break;
                }
                match stdin.read(&mut chunk) {
                    Ok(0) => {
                        let eof = encode_stream_frame(&sid, seq, STREAM_FLAG_END, &[]);
                        let _ = write_zap_frame(&mut writer, &mut swbuf, &eof);
                        break;
                    }
                    Ok(n) => {
                        if done_clone.load(Ordering::Acquire) {
                            break;
                        }
                        let sf = encode_stream_frame(&sid, seq, STREAM_FLAG_DATA, &chunk[..n]);
                        seq += 1;
                        if write_zap_frame(&mut writer, &mut swbuf, &sf).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let eof = encode_stream_frame(&sid, seq, STREAM_FLAG_END, &[]);
                        let _ = write_zap_frame(&mut writer, &mut swbuf, &eof);
                        break;
                    }
                }
            }
        })?;

    let mut rbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
    let result = loop {
        if !read_zap_frame(reader, &mut rbuf)? {
            break Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "git-worker: connection closed before OpResponse",
            ));
        }
        let msg = ZapMessageView::parse(&rbuf)?;
        match msg.msg_type() {
            MSG_TYPE_STREAM_FRAME => {
                let sf = decode_stream_frame(&rbuf)?;
                if sf.flags & STREAM_FLAG_CANCEL != 0 {
                    break Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "git-worker: stream cancelled",
                    ));
                }
                if sf.flags & STREAM_FLAG_ARTIFACT == 0 && !sf.data.is_empty() {
                    stdout.write_all(sf.data)?;
                    stdout.flush()?;
                }
            }
            MSG_TYPE_OP_RESPONSE => {
                let op_resp = decode_op_response(&rbuf)?;
                break GitWorkerResponse::decode(op_resp.payload);
            }
            _ => {
                break Err(invalid_data("git-worker: unexpected ZAP message type"));
            }
        }
    };

    done.store(true, Ordering::Release);
    stdout.flush()?;
    result
}

/// Drive full-duplex ZAP v2 `0x82`/`0x83`/`0x84` streaming over a single Pure-PQ TLS
/// `StreamOwned` without lock contention or read/write deadlock.
fn execute_on_duplex_tls(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    req: &GitWorkerRequest,
    git_protocol: &str,
    mut stdin: Box<dyn Read + Send>,
    stdout: &mut dyn Write,
) -> io::Result<GitWorkerResponse> {
    let stream_id = format!(
        "ssh-gw-{}",
        NEXT_AUTH_STREAM_ID.fetch_add(1, Ordering::Relaxed)
    );
    let payload = req.encode()?;
    let hdrs: Vec<(&str, &str)> = if git_protocol.is_empty() {
        Vec::new()
    } else {
        vec![("Git-Protocol", git_protocol)]
    };
    let op_frame = encode_op_request(
        EDGE_FLAG_STREAMING,
        req.op.as_op_id(),
        &stream_id,
        &hdrs,
        &payload,
    );
    let mut wbuf = Vec::with_capacity(op_frame.len() + 4);
    write_zap_frame(stream, &mut wbuf, &op_frame)?;

    let (tx, rx) = mpsc::sync_channel::<Option<Vec<u8>>>(8);
    let feeder = std::thread::Builder::new()
        .name("ssh-worker-stdin".into())
        .spawn(move || {
            let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(None);
                        break;
                    }
                    Ok(n) => {
                        if tx.send(Some(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = tx.send(None);
                        break;
                    }
                }
            }
        })?;

    let mut stdin_done = false;
    let mut seq: u64 = 0;
    let mut rbuf = Vec::with_capacity(STREAM_CHUNK_SIZE + 128);
    let mut len_hdr = [0u8; 4];
    let mut len_filled = 0usize;

    let result = loop {
        while !stdin_done {
            match rx.try_recv() {
                Ok(Some(chunk)) => {
                    let sf = encode_stream_frame(&stream_id, seq, STREAM_FLAG_DATA, &chunk);
                    seq += 1;
                    write_zap_frame(stream, &mut wbuf, &sf)?;
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    let eof = encode_stream_frame(&stream_id, seq, STREAM_FLAG_END, &[]);
                    write_zap_frame(stream, &mut wbuf, &eof)?;
                    stdin_done = true;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }

        // Non-blocking / short-timeout read of the 4-byte length prefix so stdin chunks drain promptly.
        if len_filled < 4 {
            match stream.read(&mut len_hdr[len_filled..]) {
                Ok(0) => {
                    break Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "git-worker: connection closed before OpResponse",
                    ));
                }
                Ok(n) => {
                    len_filled += n;
                    if len_filled < 4 {
                        continue;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => break Err(e),
            }
        }

        let frame_len = u32::from_be_bytes(len_hdr) as usize;
        len_filled = 0;
        if frame_len == 0 || frame_len > git_worker::protocol::MAX_FRAME_SIZE {
            break Err(invalid_data("git-worker: ZAP frame length out of bounds"));
        }
        rbuf.resize(frame_len, 0);
        // Once the frame length is read, read the full frame payload cleanly.
        let mut got = 0usize;
        let mut body_err: Option<io::Error> = None;
        while got < frame_len {
            match stream.read(&mut rbuf[got..]) {
                Ok(0) => {
                    body_err = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "git-worker: truncated ZAP frame",
                    ));
                    break;
                }
                Ok(n) => got += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    body_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = body_err {
            break Err(e);
        }

        let msg = ZapMessageView::parse(&rbuf)?;
        match msg.msg_type() {
            MSG_TYPE_STREAM_FRAME => {
                let sf = decode_stream_frame(&rbuf)?;
                if sf.flags & STREAM_FLAG_CANCEL != 0 {
                    break Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "git-worker: stream cancelled",
                    ));
                }
                if sf.flags & STREAM_FLAG_ARTIFACT == 0 && !sf.data.is_empty() {
                    stdout.write_all(sf.data)?;
                    stdout.flush()?;
                }
            }
            MSG_TYPE_OP_RESPONSE => {
                let op_resp = decode_op_response(&rbuf)?;
                break GitWorkerResponse::decode(op_resp.payload);
            }
            _ => {
                break Err(invalid_data("git-worker: unexpected ZAP message type"));
            }
        }
    };

    // Drop rx without blocking on feeder.join(): the SSH peer may not close stdin until
    // ssh.rs sends exit-status/EOF/CLOSE after dispatch() returns, which closes StdinQueue
    // and wakes feeder immediately.
    drop(rx);
    let _ = feeder;
    stdout.flush()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{PublicKeyAlg, SshPublicKey};
    use crate::command::{parse_git_command, GitCommandKind};
    use git_worker::protocol::{decode_op_request, encode_op_response};

    #[test]
    fn zap_target_rejects_plaintext_and_legacy_schemes() {
        for bad in [
            "",
            "http://cloud.zt:8000",
            "https://api.hanzo.ai",
            "zap://cloud.zt:9653",
            "zap-http://cloud.zt:9653",
            "zap+http://cloud.zt:9653",
            "tcp://127.0.0.1:5252",
            "ftp://example.com",
            "vsock://bad",
        ] {
            assert!(
                ZapTarget::parse(bad).is_err(),
                "expected scheme rejection for {bad:?}"
            );
        }

        assert_eq!(
            ZapTarget::parse("zap+pq://cloud.zt:9653").unwrap(),
            ZapTarget::PurePqTcp("cloud.zt:9653".to_string())
        );
        assert_eq!(
            ZapTarget::parse("zap+native+pq+zt://git.zt:9653/").unwrap(),
            ZapTarget::PurePqTcp("git.zt:9653".to_string())
        );
        assert_eq!(
            ZapTarget::parse("vsock://2:5252").unwrap(),
            ZapTarget::Vsock { cid: 2, port: 5252 }
        );
        assert_eq!(
            ZapTarget::parse("unix:///tmp/git-worker.sock").unwrap(),
            ZapTarget::Unix(PathBuf::from("/tmp/git-worker.sock"))
        );
    }

    #[test]
    fn authorize_binary_codec_roundtrip() {
        let req = AuthorizeRequest {
            op: GitOp::ReceivePack,
            actor: "usr_alice".to_string(),
            key_id: "hanzo:acme/alice:usr_alice".to_string(),
            org: "acme".to_string(),
            project: "web".to_string(),
            repo: "site".to_string(),
        };
        let enc = req.encode().expect("encode auth req");
        let dec = AuthorizeRequest::decode(&enc).expect("decode auth req");
        assert_eq!(dec, req);

        // GitOp::Repack (3) is forbidden on /v1/ssh/authorize (parity with cloud).
        let mut repack_raw = enc.clone();
        repack_raw[0] = GitOp::Repack as u8;
        assert!(AuthorizeRequest::decode(&repack_raw).is_err());

        let resp = AuthorizeResponse {
            allowed: true,
            flags: 0,
            repo_key: "acme/web/site".to_string(),
            default_branch: "main".to_string(),
            s3_endpoint: "zap+pq://s3.zt:9005".to_string(),
            refs_blob: b"0000".to_vec(),
            pack_manifest: vec![1, 2, 3],
            reason: String::new(),
        };
        let renc = resp.encode().expect("encode auth resp");
        let rdec = AuthorizeResponse::decode(&renc).expect("decode auth resp");
        assert_eq!(rdec, resp);
    }

    #[test]
    fn pure_pq_crypto_provider_enforces_mlkem1024_and_mldsa_only() {
        let provider = pure_pq_zap_crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::MLKEM1024);
        assert!(provider
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
        assert_eq!(provider.signature_verification_algorithms.all.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn authorize_and_git_worker_handoff_over_zap_unix_socket() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("ssh-worker-zap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        // 1. Mock cloud /v1/ssh/authorize over ZAP v2 unix socket.
        let auth_sock = dir.join("cloud-auth.sock");
        let auth_ln = UnixListener::bind(&auth_sock).expect("bind auth sock");
        let auth_thread = std::thread::spawn(move || {
            let (mut s, _) = auth_ln.accept().expect("accept auth");
            let mut rbuf = Vec::new();
            assert!(read_zap_frame(&mut s, &mut rbuf).expect("read auth frame"));
            let op_req = decode_op_request(&rbuf).expect("decode op req");
            assert_eq!(op_req.op_id, AUTHORIZE_OP_ID);
            let areq = AuthorizeRequest::decode(op_req.payload).expect("decode auth req");
            assert_eq!(areq.org, "acme");
            assert_eq!(areq.repo, "app");
            assert_eq!(areq.actor, "usr_alice");
            let aresp = AuthorizeResponse {
                allowed: true,
                flags: 0,
                repo_key: "acme/_/app".to_string(),
                default_branch: "main".to_string(),
                s3_endpoint: "zap+pq://s3.zt:9005".to_string(),
                refs_blob: Vec::new(),
                pack_manifest: Vec::new(),
                reason: String::new(),
            };
            let frame = encode_op_response(200, 0, &[], &aresp.encode().unwrap());
            let mut wbuf = Vec::new();
            write_zap_frame(&mut s, &mut wbuf, &frame).expect("write auth resp");
        });

        let authorizer = CloudZapAuthorizer::new(
            ZapTarget::Unix(auth_sock),
            DEFAULT_ZAP_SERVER_NAME.to_string(),
            None,
        )
        .expect("build authorizer");
        let identity = VerifiedIdentity {
            principal: "usr_alice".to_string(),
            key_id: "hanzo:acme/alice:usr_alice".to_string(),
            serial: 7,
            valid_after: 100,
            valid_before: 200,
            orgs: vec!["acme".to_string()],
            user_key: SshPublicKey {
                alg: PublicKeyAlg::Ed25519,
                raw: vec![0u8; 32],
            },
        };
        let cmd = parse_git_command("git-upload-pack 'acme/app.git'").unwrap();
        let grant = authorizer.authorize(&identity, &cmd).expect("authorized");
        assert_eq!(grant.repo_key, "acme/_/app");
        assert_eq!(grant.default_branch, "main");
        auth_thread.join().expect("auth thread");

        // Cross-tenant org fails closed locally before any RPC.
        let other_cmd = parse_git_command("git-upload-pack 'other/secret.git'").unwrap();
        assert!(authorizer.authorize(&identity, &other_cmd).is_err());

        // 2. Mock git-worker over ZAP v2 unix socket proving stdin/stdout/stderr/exit handoff.
        let gw_sock = dir.join("git-worker.sock");
        let gw_ln = UnixListener::bind(&gw_sock).expect("bind gw sock");
        let gw_thread = std::thread::spawn(move || {
            let (mut s, _) = gw_ln.accept().expect("accept gw");
            let mut rbuf = Vec::new();
            assert!(read_zap_frame(&mut s, &mut rbuf).expect("read gw req"));
            let (stream_id, is_upload, is_single_shot, has_stdin) = {
                let op_req = decode_op_request(&rbuf).expect("decode gw op req");
                let gw_req = GitWorkerRequest::decode(op_req.payload).expect("decode gw req");
                assert_eq!(gw_req.repo_key, "acme/_/app");
                (
                    op_req.stream_id.to_owned(),
                    gw_req.op == GitOp::UploadPack,
                    gw_req.single_shot(),
                    gw_req.has_stdin(),
                )
            };
            assert!(is_upload);
            assert!(is_single_shot);
            assert!(has_stdin);

            let mut received_stdin = Vec::new();
            loop {
                assert!(read_zap_frame(&mut s, &mut rbuf).expect("read stdin frame"));
                let sf = decode_stream_frame(&rbuf).expect("decode sf");
                received_stdin.extend_from_slice(sf.data);
                if sf.flags & STREAM_FLAG_END != 0 {
                    break;
                }
            }
            assert_eq!(received_stdin, b"0000want-pack");

            let mut wbuf = Vec::new();
            let out_sf = encode_stream_frame(&stream_id, 0, STREAM_FLAG_DATA, b"PACK-BYTES");
            write_zap_frame(&mut s, &mut wbuf, &out_sf).expect("write stdout sf");
            let gw_resp = GitWorkerResponse {
                exit_code: 0,
                stderr: b"remote: ok\n".to_vec(),
                updated_refs: Vec::new(),
                pack_artifacts: Vec::new(),
            };
            let op_resp = encode_op_response(200, 0, &[], &gw_resp.encode().unwrap());
            write_zap_frame(&mut s, &mut wbuf, &op_resp).expect("write gw resp");
        });

        let dispatcher = GitWorkerZapDispatcher::new(
            ZapTarget::Unix(gw_sock),
            DEFAULT_ZAP_SERVER_NAME.to_string(),
            None,
        )
        .expect("build dispatcher");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert_eq!(cmd.kind, GitCommandKind::UploadPack);
        let code = dispatcher
            .dispatch(
                &cmd,
                &grant,
                "version=2",
                Box::new(io::Cursor::new(b"0000want-pack".to_vec())),
                &mut stdout,
                &mut stderr,
            )
            .expect("dispatch");
        assert_eq!(code, 0);
        assert_eq!(stdout, b"PACK-BYTES");
        assert_eq!(stderr, b"remote: ok\n");
        gw_thread.join().expect("gw thread");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
