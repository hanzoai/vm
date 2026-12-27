use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use boring::ssl::{SslConnector, SslMethod};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::config::ProxyConfig;
use crate::dns;
use crate::reach;
use crate::secrets::SecretResolver;
use crate::stack::{ConnectionId, StackCommand, StackEvent, StackSender, TcpConnection};
use crate::stream::ChannelStream;
use crate::substitute::RequestStream;
use crate::tls::CertificateAuthority;
use crate::AllowedIps;

/// How often a live relay re-resolves its secrets, so a rotation reaches a
/// long-lived connection without waiting for it to reconnect.
const SECRET_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Connect to a TCP upstream with `TCP_NODELAY` enabled unconditionally to avoid
/// 40ms Nagle / delayed-ACK stalls on small RPC and TLS handshake packets.
async fn connect_tcp_nodelay(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// The async proxy engine.
///
/// Receives events from the smoltcp NetworkStack and proxies TCP connections
/// to the real internet, with optional MITM for secret injection.
///
/// Uses BoringSSL (Chrome's TLS stack) for upstream connections so that
/// Cloudflare-protected sites accept the TLS fingerprint. The client-side
/// (guest <-> proxy) uses rustls with our generated CA cert.
pub struct ProxyEngine {
    config: Arc<ProxyConfig>,
    event_rx: mpsc::UnboundedReceiver<StackEvent>,
    cmd_tx: StackSender,
    connections: HashMap<ConnectionId, mpsc::UnboundedSender<Vec<u8>>>,
    secrets: Arc<SecretResolver>,
    ca: Arc<tokio::sync::Mutex<CertificateAuthority>>,
    upstream_ssl: SslConnector,
    allowed_ips: AllowedIps,
}

impl ProxyEngine {
    pub fn new(
        config: ProxyConfig,
        event_rx: mpsc::UnboundedReceiver<StackEvent>,
        cmd_tx: StackSender,
        ca: CertificateAuthority,
        placeholders: HashMap<String, String>,
        allowed_ips: AllowedIps,
    ) -> Self {
        // BoringSSL upstream connector — Chrome's TLS stack so Cloudflare
        // doesn't reject our MITM connections based on JA3/JA4 fingerprint.
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("SslConnector");
        builder.set_alpn_protos(b"\x08http/1.1").expect("ALPN");
        let upstream_ssl = builder.build();

        let config = Arc::new(config);
        let secrets = Arc::new(SecretResolver::new(config.clone(), placeholders));

        ProxyEngine {
            config,
            event_rx,
            cmd_tx,
            connections: HashMap::new(),
            secrets,
            ca: Arc::new(tokio::sync::Mutex::new(ca)),
            upstream_ssl,
            allowed_ips,
        }
    }

    /// Run the proxy event loop.
    pub async fn run(&mut self) {
        info!("proxy engine started");
        while let Some(event) = self.event_rx.recv().await {
            match event {
                StackEvent::NewConnection(conn) => {
                    self.handle_new_connection(conn);
                }
                StackEvent::Data { id, payload } => {
                    if let Some(tx) = self.connections.get(&id) {
                        if tx.send(payload).is_err() {
                            self.connections.remove(&id);
                        }
                    }
                }
                StackEvent::Closed { id } => {
                    self.connections.remove(&id);
                }
                StackEvent::DnsQuery { src, payload } => {
                    let cmd_tx = self.cmd_tx.clone();
                    let config = self.config.clone();
                    let allowed_ips = self.allowed_ips.clone();
                    tokio::spawn(async move {
                        dns::handle_dns_query(src, payload, cmd_tx, &config, &allowed_ips).await;
                    });
                }
            }
        }
    }

    fn handle_new_connection(&mut self, conn: TcpConnection) {
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        self.connections.insert(conn.id, data_tx);

        let cmd_tx = self.cmd_tx.clone();
        let config = self.config.clone();
        let ca = self.ca.clone();
        let secrets = self.secrets.clone();
        let upstream_ssl = self.upstream_ssl.clone();
        let allowed_ips = self.allowed_ips.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_connection(
                conn.id,
                conn.dst,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                upstream_ssl,
                &allowed_ips,
            )
            .await
            {
                debug!("connection to {} ended: {e}", conn.dst);
            }
        });
    }
}

/// Handle a single proxied TCP connection.
#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    id: ConnectionId,
    dst: SocketAddr,
    mut data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cmd_tx: StackSender,
    config: &ProxyConfig,
    ca: Arc<tokio::sync::Mutex<CertificateAuthority>>,
    secrets: Arc<SecretResolver>,
    upstream_ssl: SslConnector,
    allowed_ips: &AllowedIps,
) -> anyhow::Result<()> {
    // Check Zero Trust service mappings first (before any raw internet/allowlist/host check).
    if let std::net::IpAddr::V4(ipv4) = dst.ip() {
        if let Some(svc) = config.zt_service_by_dst(ipv4, dst.port()) {
            debug!(
                "zero-trust: {}:{} ({}) -> {}",
                ipv4,
                dst.port(),
                svc.domain,
                svc.upstream
            );
            let upstream = match connect_tcp_nodelay(svc.upstream).await {
                Ok(stream) => stream,
                Err(e) => {
                    let _ = cmd_tx.send(StackCommand::Close { id });
                    return Err(e.into());
                }
            };
            let (mut upstream_rd, mut upstream_wr) = upstream.into_split();
            return blind_relay(id, &mut upstream_rd, &mut upstream_wr, data_rx, cmd_tx).await;
        }
    }

    // Check if this is a connection to an exposed host port (host.vm.internal).
    if let std::net::IpAddr::V4(ipv4) = dst.ip() {
        if let Some(host_port) = config.exposed_host_port(ipv4, dst.port()) {
            debug!(
                "expose-host: guest :{} -> localhost:{}",
                dst.port(),
                host_port
            );
            let local_dst = SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                host_port,
            );
            let upstream = connect_tcp_nodelay(local_dst).await?;
            let (mut upstream_rd, mut upstream_wr) = upstream.into_split();
            return blind_relay(id, &mut upstream_rd, &mut upstream_wr, data_rx, cmd_tx).await;
        }
    }

    // Strict Zero Trust fail-closed dark network: refuse any connection that did
    // not match a registered ZT (vip, port) or explicitly exposed host port.
    if config.zero_trust.enabled {
        debug!("zero-trust dark network blocked connection to {dst}");
        let _ = cmd_tx.send(StackCommand::Close { id });
        return Err(anyhow::anyhow!(
            "connection to {dst} blocked: zero-trust dark network allows only registered ZT services"
        ));
    }

    // Where the guest may connect is decided by the address it dials, never by
    // the name it used: with an allowlist, only addresses DNS resolved for an
    // allowed domain (so a hardcoded IP cannot bypass it); without one, only
    // the public internet. Loopback, link-local (cloud metadata), private
    // ranges and the host's own addresses need an allowlist entry that names
    // them. The gateway is the proxy itself, so an unexposed gateway port is
    // refused here, not dialed on whatever machine holds that address.
    let std::net::IpAddr::V4(ipv4) = dst.ip() else {
        let _ = cmd_tx.send(StackCommand::Close { id });
        return Err(anyhow::anyhow!("connection to {dst} blocked: not IPv4"));
    };
    let own = reach::host_addrs();
    if !own
        .as_deref()
        .is_some_and(|own| reach::may_dial(config, allowed_ips, ipv4, own))
    {
        debug!("destination not permitted, rejecting: {dst}");
        let _ = cmd_tx.send(StackCommand::Close { id });
        return Err(anyhow::anyhow!(
            "connection to {dst} blocked: not an allowed destination"
        ));
    }

    let is_tls = dst.port() == 443;

    if is_tls {
        // Buffer data until we have a complete TLS ClientHello record.
        // The ClientHello may span multiple TCP segments.
        let mut tls_buf = data_rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("connection closed before data"))?;

        // TLS record header: type(1) + version(2) + length(2) = 5 bytes
        // Keep reading until we have the full record
        while tls_buf.len() >= 5 {
            let record_len = u16::from_be_bytes([tls_buf[3], tls_buf[4]]) as usize;
            if tls_buf.len() >= 5 + record_len {
                break; // have the complete record
            }
            match data_rx.recv().await {
                Some(chunk) => tls_buf.extend_from_slice(&chunk),
                None => break, // connection closed
            }
        }

        let sni = extract_sni(&tls_buf);
        debug!("TLS to {dst}, SNI: {sni:?}");

        // When a domain allowlist is active, verify the SNI matches an
        // allowed domain. This prevents connecting to non-allowed services
        // that happen to share an IP with an allowed domain (e.g. CDN/Cloudflare).
        if config.network.has_allowlist() {
            match &sni {
                Some(domain) if !config.is_domain_allowed(domain) => {
                    debug!("SNI not in allowlist, rejecting: {domain}");
                    let _ = cmd_tx.send(StackCommand::Close { id });
                    return Err(anyhow::anyhow!(
                        "TLS to {dst} blocked: SNI '{domain}' not in allowlist"
                    ));
                }
                None => {
                    debug!("no SNI in ClientHello, rejecting connection to {dst}");
                    let _ = cmd_tx.send(StackCommand::Close { id });
                    return Err(anyhow::anyhow!("TLS to {dst} blocked: no SNI"));
                }
                _ => {}
            }
        }

        if let Some(domain) = sni {
            // Resolved per connection, so a rotated secret is picked up by the
            // next connection to the domain without the guest noticing.
            let substitutions = match secrets.substitutions_for_domain(&domain).await {
                Ok(substitutions) => substitutions,
                Err(e) => {
                    // Warn rather than debug: the guest only sees a dropped
                    // TLS connection, so this is the sole account of why.
                    warn!("TLS to {domain} blocked: {e:#}");
                    let _ = cmd_tx.send(StackCommand::Close { id });
                    return Err(e.context(format!("TLS to {domain} blocked")));
                }
            };
            if !substitutions.is_empty() {
                debug!("MITM: {domain}");
                return handle_mitm(
                    id,
                    dst,
                    domain,
                    tls_buf,
                    data_rx,
                    cmd_tx,
                    ca,
                    secrets,
                    substitutions,
                    upstream_ssl,
                )
                .await;
            }
        }

        // Blind tunnel: forward the buffered data and relay the rest
        debug!("blind tunnel to {dst}");
        let upstream = connect_tcp_nodelay(dst).await?;
        let (mut upstream_rd, mut upstream_wr) = upstream.into_split();

        // Send the buffered TLS data
        upstream_wr.write_all(&tls_buf).await?;

        return blind_relay(id, &mut upstream_rd, &mut upstream_wr, data_rx, cmd_tx).await;
    }

    // Non-TLS: blind tunnel
    debug!("TCP tunnel to {dst}");
    let upstream = connect_tcp_nodelay(dst).await?;
    let (mut upstream_rd, mut upstream_wr) = upstream.into_split();

    blind_relay(id, &mut upstream_rd, &mut upstream_wr, data_rx, cmd_tx).await
}

/// Blind bidirectional relay (no inspection).
async fn blind_relay(
    id: ConnectionId,
    upstream_rd: &mut tokio::net::tcp::OwnedReadHalf,
    upstream_wr: &mut tokio::net::tcp::OwnedWriteHalf,
    mut data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cmd_tx: StackSender,
) -> anyhow::Result<()> {
    let cmd_tx_clone = cmd_tx.clone();
    let upstream_to_guest = async {
        let mut buf = vec![0u8; 65536];
        loop {
            match upstream_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if cmd_tx_clone
                        .send(StackCommand::Send {
                            id,
                            payload: buf[..n].to_vec(),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    };

    let guest_to_upstream = async {
        while let Some(payload) = data_rx.recv().await {
            if upstream_wr.write_all(&payload).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = upstream_to_guest => {},
        _ = guest_to_upstream => {},
    }

    let _ = cmd_tx.send(StackCommand::Close { id });
    Ok(())
}

/// MITM: terminate TLS on both sides, relay HTTP/1.1 with secret substitution.
#[allow(clippy::too_many_arguments)]
async fn handle_mitm(
    id: ConnectionId,
    dst: SocketAddr,
    domain: String,
    first_chunk: Vec<u8>,
    data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cmd_tx: StackSender,
    ca: Arc<tokio::sync::Mutex<CertificateAuthority>>,
    secrets: Arc<SecretResolver>,
    substitutions: Vec<(String, String)>,
    upstream_ssl: SslConnector,
) -> anyhow::Result<()> {
    let acceptor = {
        let mut ca = ca.lock().await;
        ca.acceptor_for_domain(&domain)?
    };

    let mut guest_stream = ChannelStream::new(id, data_rx, cmd_tx.clone());
    guest_stream.prepend(first_chunk);

    // Client-side: rustls with our generated CA cert
    let guest_tls = acceptor.accept(guest_stream).await?;

    // Upstream: BoringSSL — Chrome's TLS fingerprint passes Cloudflare
    let upstream_tcp = connect_tcp_nodelay(dst).await?;
    let upstream_tls = tokio_boring::connect(upstream_ssl.configure()?, &domain, upstream_tcp)
        .await
        .map_err(|e| anyhow::anyhow!("BoringSSL connect to {domain}: {e}"))?;

    // HTTP/1.1 text-based relay with secret substitution
    let (mut guest_rd, mut guest_wr) = tokio::io::split(guest_tls);
    let (mut upstream_rd, mut upstream_wr) = tokio::io::split(upstream_tls);

    let guest_to_upstream = async move {
        let mut buf = vec![0u8; 65536];
        let mut requests = RequestStream::new(substitutions);
        let mut last_refresh = std::time::Instant::now();

        loop {
            match guest_rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    // A head held here belongs to a request the guest
                    // abandoned. Forward it rather than swallow it.
                    let pending = requests.take_pending();
                    if !pending.is_empty() {
                        let _ = upstream_wr.write_all(&pending).await;
                    }
                    break;
                }
                Ok(n) => {
                    // Pick up a rotated secret without waiting for the guest
                    // to open a new connection. Cheap while the cached value
                    // is live; a re-mint costs this connection what it would
                    // have cost at connection setup.
                    if !requests.is_tunnel() && last_refresh.elapsed() >= SECRET_REFRESH_INTERVAL {
                        if let Ok(fresh) = secrets.substitutions_for_domain(&domain).await {
                            requests.update(fresh);
                        }
                        last_refresh = std::time::Instant::now();
                    }

                    let out = requests.push(&buf[..n]);
                    if !out.is_empty() && upstream_wr.write_all(&out).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let upstream_to_guest = async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match upstream_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if guest_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    tokio::select! {
        _ = guest_to_upstream => {},
        _ = upstream_to_guest => {},
    }

    let _ = cmd_tx.send(StackCommand::Close { id });
    Ok(())
}

/// Extract SNI from a TLS ClientHello.
pub fn extract_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + record_len {
        return None;
    }

    let hs = &data[5..];
    if hs.is_empty() || hs[0] != 0x01 {
        return None;
    }

    if hs.len() < 38 {
        return None;
    }
    let mut pos = 38;

    // Session ID
    if pos >= hs.len() {
        return None;
    }
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;

    // Cipher suites
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;

    // Compression methods
    if pos >= hs.len() {
        return None;
    }
    let cm_len = hs[pos] as usize;
    pos += 1 + cm_len;

    // Extensions
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_len;

    while pos + 4 <= ext_end && pos + 4 <= hs.len() {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 {
            if ext_data_len >= 5 && pos + ext_data_len <= hs.len() {
                let name_type = hs[pos + 2];
                if name_type == 0x00 {
                    let name_len = u16::from_be_bytes([hs[pos + 3], hs[pos + 4]]) as usize;
                    if pos + 5 + name_len <= hs.len() {
                        return String::from_utf8(hs[pos + 5..pos + 5 + name_len].to_vec()).ok();
                    }
                }
            }
            return None;
        }

        pos += ext_data_len;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{allocate_zt_vip, ExposeHostMapping, ZeroTrustConfig, ZtServiceMapping};
    use lru::LruCache;
    use std::net::Ipv4Addr;
    use std::num::NonZeroUsize;
    use std::sync::RwLock;
    use tokio::net::TcpListener;

    fn test_runtime_parts(
        config: Arc<ProxyConfig>,
    ) -> (
        Arc<tokio::sync::Mutex<CertificateAuthority>>,
        Arc<SecretResolver>,
        SslConnector,
        AllowedIps,
    ) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca = Arc::new(tokio::sync::Mutex::new(
            CertificateAuthority::new().unwrap(),
        ));
        let secrets = Arc::new(SecretResolver::new(config, HashMap::new()));
        let ssl = SslConnector::builder(SslMethod::tls()).unwrap().build();
        let allowed_ips = Arc::new(RwLock::new(LruCache::new(NonZeroUsize::new(16).unwrap())));
        (ca, secrets, ssl, allowed_ips)
    }

    #[test]
    fn test_extract_sni_none_for_non_tls() {
        assert_eq!(extract_sni(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(extract_sni(&[]), None);
    }

    #[tokio::test]
    async fn allow_net_without_an_allowlist_refuses_the_host_and_its_neighbours() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let config = Arc::new(ProxyConfig::default());

        let mut blocked = vec![
            local,
            "169.254.169.254:80".parse().unwrap(),
            "10.0.0.1:6443".parse().unwrap(),
            "192.168.1.1:22".parse().unwrap(),
        ];
        let own = reach::host_addrs().unwrap();
        if let Some(lan) = own.iter().find(|ip| !ip.is_loopback()) {
            blocked.push(SocketAddr::new((*lan).into(), local.port()));
        }

        for dst in blocked {
            let (ca, secrets, ssl, allowed_ips) = test_runtime_parts(config.clone());
            let (_data_tx, data_rx) = mpsc::unbounded_channel();
            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
            let id = ConnectionId::dummy();

            let err = handle_connection(
                id,
                dst,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                ssl,
                &allowed_ips,
            )
            .await
            .expect_err(&format!("expected {dst} to be refused"));
            assert!(
                err.to_string().contains("not an allowed destination"),
                "unexpected error for {dst}: {err}"
            );
            assert!(matches!(
                cmd_rx.try_recv(),
                Ok(StackCommand::Close { id: closed }) if closed == id
            ));
        }

        let dialed =
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept()).await;
        assert!(dialed.is_err(), "the proxy dialed a host address");
    }

    #[tokio::test]
    async fn an_allowlist_entry_that_names_an_address_opens_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let config = Arc::new(ProxyConfig {
            network: crate::config::NetworkConfig {
                allow: vec!["127.0.0.1".into()],
                ..Default::default()
            },
            ..Default::default()
        });
        let (ca, secrets, ssl, allowed_ips) = test_runtime_parts(config.clone());
        let (_data_tx, data_rx) = mpsc::unbounded_channel();
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel();

        let proxy = tokio::spawn(async move {
            handle_connection(
                ConnectionId::dummy(),
                local,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                ssl,
                &allowed_ips,
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
            .await
            .expect("the proxy did not dial an address the allowlist names")
            .unwrap();
        proxy.abort();
    }

    #[tokio::test]
    async fn zt_relays_registered_service_to_host_upstream() {
        // Mock host-side `zt tunnel proxy` loopback listener
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello zero-trust");
            sock.write_all(b"ack from zt host").await.unwrap();
        });

        let vip = allocate_zt_vip(0);
        let config = Arc::new(ProxyConfig {
            zero_trust: ZeroTrustConfig {
                enabled: true,
                services: vec![ZtServiceMapping {
                    domain: "api.hanzo.zt".into(),
                    vip,
                    port: 443,
                    upstream: upstream_addr,
                }],
            },
            ..Default::default()
        });
        let (ca, secrets, ssl, allowed_ips) = test_runtime_parts(config.clone());

        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let id = ConnectionId::dummy();
        let dst = SocketAddr::new(std::net::IpAddr::V4(vip), 443);

        data_tx.send(b"hello zero-trust".to_vec()).unwrap();

        let handle = tokio::spawn(async move {
            handle_connection(
                id,
                dst,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                ssl,
                &allowed_ips,
            )
            .await
        });

        let mut received = Vec::new();
        let mut saw_close = false;
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                StackCommand::Send { payload, .. } => received.extend_from_slice(&payload),
                StackCommand::Close { .. } => {
                    saw_close = true;
                    break;
                }
                StackCommand::DnsResponse { .. } => {}
            }
        }

        assert_eq!(received, b"ack from zt host");
        assert!(saw_close);
        server.await.unwrap();
        handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn zt_rejects_raw_internet_lan_and_wrong_port() {
        let vip = allocate_zt_vip(0);
        let config = Arc::new(ProxyConfig {
            zero_trust: ZeroTrustConfig {
                enabled: true,
                services: vec![ZtServiceMapping {
                    domain: "api.hanzo.zt".into(),
                    vip,
                    port: 443,
                    upstream: "127.0.0.1:19999".parse().unwrap(),
                }],
            },
            ..Default::default()
        });

        let blocked_targets = [
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(10, 0, 0, 19)), 5432),
            SocketAddr::new(std::net::IpAddr::V4(vip), 8443),
            SocketAddr::new(std::net::IpAddr::V4(config.guest_cidr.gateway_ip()), 8080),
        ];

        for dst in blocked_targets {
            let (ca, secrets, ssl, allowed_ips) = test_runtime_parts(config.clone());
            let (_data_tx, data_rx) = mpsc::unbounded_channel();
            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
            let id = ConnectionId::dummy();

            let err = handle_connection(
                id,
                dst,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                ssl,
                &allowed_ips,
            )
            .await
            .expect_err(&format!("expected {dst} to be rejected"));
            assert!(
                err.to_string().contains("zero-trust dark network"),
                "unexpected error for {dst}: {err}"
            );

            match cmd_rx.try_recv() {
                Ok(StackCommand::Close { id: closed_id }) => assert_eq!(closed_id, id),
                other => panic!(
                    "expected StackCommand::Close for {dst}, got {:?}",
                    other.is_ok()
                ),
            }
        }
    }

    #[tokio::test]
    async fn zt_allows_explicit_expose_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let config = Arc::new(ProxyConfig {
            expose_host: vec![ExposeHostMapping {
                host_port,
                guest_port: 8080,
            }],
            zero_trust: ZeroTrustConfig {
                enabled: true,
                services: vec![],
            },
            ..Default::default()
        });
        let (ca, secrets, ssl, allowed_ips) = test_runtime_parts(config.clone());
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let id = ConnectionId::dummy();
        let dst = SocketAddr::new(std::net::IpAddr::V4(config.guest_cidr.gateway_ip()), 8080);

        data_tx.send(b"ping".to_vec()).unwrap();

        let handle = tokio::spawn(async move {
            handle_connection(
                id,
                dst,
                data_rx,
                cmd_tx.into(),
                &config,
                ca,
                secrets,
                ssl,
                &allowed_ips,
            )
            .await
        });

        let mut received = Vec::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                StackCommand::Send { payload, .. } => received.extend_from_slice(&payload),
                StackCommand::Close { .. } => break,
                StackCommand::DnsResponse { .. } => {}
            }
        }

        assert_eq!(received, b"pong");
        server.await.unwrap();
        handle.await.unwrap().unwrap();
    }
}
