use std::sync::Arc;

use lru::LruCache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// TLS key-exchange policy for the local guest <-> host secret-injection proxy.
///
/// The proxy always enforces TLS 1.3 only (no TLS 1.2) and defaults to strict
/// pure post-quantum key exchange (`MLKEM1024` only, zero hybrid or classical
/// fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GuestTlsPolicy {
    /// Strict TLS 1.3 + pure PQ key exchange (`MLKEM1024`) only (unconditional
    /// default). Rejects hybrid (`X25519MLKEM768`), classical (`X25519`, NIST
    /// P-curves), and TLS 1.2 clients fail-closed.
    #[default]
    PqStrict,
    /// Explicit legacy opt-out: TLS 1.3 only, prioritizing PQ `X25519MLKEM768`
    /// first with classical `X25519` fallback (zero TLS 1.2 and zero NIST
    /// P-curves).
    ///
    /// # Security Warning
    /// Classical `X25519` key exchange is vulnerable to harvest-now-decrypt-later
    /// quantum attacks and is disabled by default. Opt in explicitly ONLY for
    /// legacy guest runtimes whose TLS stacks do not yet support `MLKEM1024`.
    LegacyClassicalFallback,
}

fn crypto_provider_for(policy: GuestTlsPolicy) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match policy {
        GuestTlsPolicy::PqStrict => vec![aws_lc_rs::kx_group::MLKEM1024],
        GuestTlsPolicy::LegacyClassicalFallback => vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ],
    };
    Arc::new(provider)
}

/// Manages a root CA and generates per-domain TLS certificates for MITM.
pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    policy: GuestTlsPolicy,
    provider: Arc<CryptoProvider>,
    cache: LruCache<String, Arc<ServerConfig>>,
}

impl CertificateAuthority {
    /// Generate a new self-signed root CA enforcing strict TLS 1.3 + pure PQ
    /// key exchange (`MLKEM1024`, zero hybrid or classical fallback) by default.
    pub fn new() -> anyhow::Result<Self> {
        Self::with_policy(GuestTlsPolicy::PqStrict)
    }

    /// Explicit opt-out: generate a self-signed root CA that allows classical
    /// `X25519` fallback alongside `X25519MLKEM768` (still TLS 1.3-only, zero
    /// NIST P-curves).
    ///
    /// # Security Warning
    /// Classical `X25519` fallback weakens post-quantum confidentiality and is
    /// disabled by default. Use this constructor ONLY when hosting legacy
    /// guests whose TLS stack does not yet support `X25519MLKEM768`.
    pub fn new_with_legacy_classical_fallback() -> anyhow::Result<Self> {
        Self::with_policy(GuestTlsPolicy::LegacyClassicalFallback)
    }

    /// Generate a new self-signed root CA with an explicit [`GuestTlsPolicy`].
    pub fn with_policy(policy: GuestTlsPolicy) -> anyhow::Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(KeyUsagePurpose::CrlSign);
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Hanzo VM Proxy CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Hanzo");

        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;

        Ok(CertificateAuthority {
            ca_cert: cert,
            ca_key: key,
            policy,
            provider: crypto_provider_for(policy),
            cache: LruCache::new(std::num::NonZeroUsize::new(256).unwrap()),
        })
    }

    /// Returns the active guest TLS key-exchange policy.
    pub fn policy(&self) -> GuestTlsPolicy {
        self.policy
    }

    /// Get the CA certificate in PEM format (for injecting into the guest trust store).
    pub fn ca_cert_pem(&self) -> Vec<u8> {
        self.ca_cert.pem().into_bytes()
    }

    /// Get or create a TLS ServerConfig for the given domain.
    pub fn server_config_for_domain(&mut self, domain: &str) -> anyhow::Result<Arc<ServerConfig>> {
        if let Some(config) = self.cache.get(domain) {
            return Ok(config.clone());
        }

        let config = self.generate_server_config(domain)?;
        let config = Arc::new(config);
        self.cache.put(domain.to_string(), config.clone());
        Ok(config)
    }

    /// Get a TlsAcceptor for the given domain.
    pub fn acceptor_for_domain(&mut self, domain: &str) -> anyhow::Result<TlsAcceptor> {
        let config = self.server_config_for_domain(domain)?;
        Ok(TlsAcceptor::from(config))
    }

    fn generate_server_config(&self, domain: &str) -> anyhow::Result<ServerConfig> {
        let mut params = CertificateParams::new(vec![domain.to_string()])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, domain);

        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)?;

        let cert_der = CertificateDer::from(cert.der().to_vec());
        let ca_cert_der = CertificateDer::from(self.ca_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

        let mut config = ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der, ca_cert_der], key_der)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection};

    fn init_crypto() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn run_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
        domain: &str,
    ) -> Result<NamedGroup, rustls::Error> {
        let mut server = ServerConnection::new(server_cfg)?;
        let server_name = ServerName::try_from(domain.to_string()).unwrap();
        let mut client = ClientConnection::new(client_cfg, server_name)?;

        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..16 {
            while client.wants_write() {
                client.write_tls(&mut c2s).unwrap();
            }
            if !c2s.is_empty() {
                let mut slice = c2s.as_slice();
                server.read_tls(&mut slice).unwrap();
                c2s.clear();
                server.process_new_packets()?;
            }
            while server.wants_write() {
                server.write_tls(&mut s2c).unwrap();
            }
            if !s2c.is_empty() {
                let mut slice = s2c.as_slice();
                client.read_tls(&mut slice).unwrap();
                s2c.clear();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert_eq!(server.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        Ok(server.negotiated_key_exchange_group().unwrap().name())
    }

    fn client_cfg_with_kx(
        ca_der: CertificateDer<'static>,
        kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[test]
    fn test_server_config_alpn_h1_only() {
        init_crypto();
        let mut ca = CertificateAuthority::new().unwrap();
        let config = ca.server_config_for_domain("example.com").unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn test_server_config_cached() {
        init_crypto();
        let mut ca = CertificateAuthority::new().unwrap();
        let c1 = ca.server_config_for_domain("example.com").unwrap();
        let c2 = ca.server_config_for_domain("example.com").unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));
    }

    fn tls12_client_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version: TLS 1.2
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        // supported_versions extension offering only TLS 1.2 (0x0303)
        let ext = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03];
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x03]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn test_default_is_strict_pq_mlkem1024_and_rejects_hybrid_classical_and_tls12() {
        init_crypto();
        assert_eq!(GuestTlsPolicy::default(), GuestTlsPolicy::PqStrict);

        let mut ca = CertificateAuthority::new().unwrap();
        assert_eq!(ca.policy(), GuestTlsPolicy::PqStrict);
        let srv = ca.server_config_for_domain("api.example.com").unwrap();
        let ca_der = CertificateDer::from(ca.ca_cert.der().to_vec());

        // Pure PQ MLKEM1024 negotiates over TLS 1.3.
        let pq_client = client_cfg_with_kx(
            ca_der.clone(),
            vec![aws_lc_rs::kx_group::MLKEM1024],
        );
        let group = run_handshake(srv.clone(), pq_client, "api.example.com").unwrap();
        assert_eq!(group, NamedGroup::MLKEM1024);

        // Hybrid X25519MLKEM768-only TLS 1.3 client is rejected fail-closed by default.
        let hybrid_client = client_cfg_with_kx(
            ca_der.clone(),
            vec![aws_lc_rs::kx_group::X25519MLKEM768],
        );
        assert!(run_handshake(srv.clone(), hybrid_client, "api.example.com").is_err());

        // Classical X25519-only TLS 1.3 client is rejected fail-closed by default.
        let classical_client = client_cfg_with_kx(ca_der.clone(), vec![aws_lc_rs::kx_group::X25519]);
        assert!(run_handshake(srv.clone(), classical_client, "api.example.com").is_err());

        // NIST P-256-only client is rejected fail-closed by default.
        let p256_client = client_cfg_with_kx(ca_der, vec![aws_lc_rs::kx_group::SECP256R1]);
        assert!(run_handshake(srv.clone(), p256_client, "api.example.com").is_err());

        // TLS 1.2 ClientHello is rejected fail-closed.
        let mut server = ServerConnection::new(srv).unwrap();
        let hello = tls12_client_hello();
        let mut slice = hello.as_slice();
        server.read_tls(&mut slice).unwrap();
        assert!(server.process_new_packets().is_err());
    }

    #[test]
    fn test_explicit_legacy_classical_fallback_opt_out() {
        init_crypto();
        let mut ca = CertificateAuthority::new_with_legacy_classical_fallback().unwrap();
        assert_eq!(ca.policy(), GuestTlsPolicy::LegacyClassicalFallback);
        let srv = ca.server_config_for_domain("api.example.com").unwrap();
        let ca_der = CertificateDer::from(ca.ca_cert.der().to_vec());

        // Still prefers X25519MLKEM768 when client supports PQ.
        let pq_client = client_cfg_with_kx(
            ca_der.clone(),
            vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519],
        );
        let group = run_handshake(srv.clone(), pq_client, "api.example.com").unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);

        // Classical X25519-only client succeeds only under explicit legacy opt-out.
        let classical_client = client_cfg_with_kx(ca_der.clone(), vec![aws_lc_rs::kx_group::X25519]);
        let group = run_handshake(srv.clone(), classical_client, "api.example.com").unwrap();
        assert_eq!(group, NamedGroup::X25519);

        // NIST P-256-only client remains rejected even with legacy X25519 opt-out.
        let p256_client = client_cfg_with_kx(ca_der, vec![aws_lc_rs::kx_group::SECP256R1]);
        assert!(run_handshake(srv, p256_client, "api.example.com").is_err());
    }
}
