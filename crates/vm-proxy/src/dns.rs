use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use simple_dns::{Packet, PacketFlag};
use smoltcp::wire::IpEndpoint;
use tokio::sync::mpsc;
use tracing::debug;

use crate::config::ProxyConfig;
use crate::reach;
use crate::stack::StackCommand;
use crate::AllowedIps;

/// Handle a DNS query from the guest.
///
/// Resolves the query on the host and sends the response back via the stack.
/// When the domain allowlist is active, resolved IPs are added to the
/// allowed set so the proxy can enforce IP-level filtering.
pub async fn handle_dns_query(
    src: IpEndpoint,
    payload: Vec<u8>,
    cmd_tx: mpsc::UnboundedSender<StackCommand>,
    config: &ProxyConfig,
    allowed_ips: &AllowedIps,
) {
    let response = match resolve_query(&payload, config, allowed_ips).await {
        Ok(resp) => resp,
        Err(e) => {
            debug!("DNS resolution failed: {e}");
            return;
        }
    };

    let _ = cmd_tx.send(StackCommand::DnsResponse {
        dst: src,
        payload: response,
    });
}

async fn resolve_query(
    query_bytes: &[u8],
    config: &ProxyConfig,
    allowed_ips: &AllowedIps,
) -> anyhow::Result<Vec<u8>> {
    let query = Packet::parse(query_bytes)?;

    let question = query
        .questions
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty DNS query"))?;

    let qname = question.qname.to_string();
    let domain = qname.trim_end_matches('.');
    let qtype = question.qtype;

    // Zero Trust services resolve locally to synthetic VIPs with zero upstream DNS.
    if let Some(svc) = config.zt_service_by_domain(domain) {
        if qtype == simple_dns::QTYPE::TYPE(simple_dns::TYPE::A) {
            debug!("DNS zero-trust: {domain} -> {}", svc.vip);
            return build_a_response(query_bytes, svc.vip);
        }
        // IPv4-only stack (and non-A record types like AAAA/HTTPS/SVCB):
        // return empty NOERROR so guest resolvers fall back to the A record
        // without ever touching upstream DNS.
        debug!("DNS zero-trust non-A empty ({qtype:?}): {domain}");
        return build_empty_response(query_bytes);
    }

    // Resolve host.vm.internal to the gateway IP so the guest can reach
    // explicitly exposed host ports without knowing the raw IP.
    // Under Zero Trust dark-network mode, only expose host.vm.internal when
    // host ports were explicitly exposed.
    if domain.eq_ignore_ascii_case("host.vm.internal")
        && (!config.zero_trust.enabled || !config.expose_host.is_empty())
    {
        if qtype == simple_dns::QTYPE::TYPE(simple_dns::TYPE::AAAA) {
            debug!("DNS AAAA empty (IPv4-only): {domain}");
            return build_empty_response(query_bytes);
        }
        let gw = config.guest_cidr.gateway_ip();
        debug!("DNS host.vm.internal -> {gw}");
        return build_a_response(query_bytes, gw);
    }

    // Strict Zero Trust dark-network mode: refuse all other DNS queries
    // immediately without ever forwarding upstream (blocks DNS tunneling).
    if config.zero_trust.enabled {
        debug!("DNS blocked (zero-trust dark network): {domain}");
        return build_refused_response(query_bytes);
    }

    // The VM network stack is IPv4-only (smoltcp proto-ipv4).
    // Return empty NOERROR for AAAA queries — musl's getaddrinfo treats
    // REFUSED as a hard failure (EAI_AGAIN), but empty NOERROR means
    // "no AAAA records" and falls back to A records gracefully.
    if qtype == simple_dns::QTYPE::TYPE(simple_dns::TYPE::AAAA) {
        debug!("DNS AAAA empty (IPv4-only): {domain}");
        return build_empty_response(query_bytes);
    }

    debug!("DNS query: {domain}");

    if !config.is_domain_allowed(domain) {
        debug!("DNS blocked: {domain}");
        return build_refused_response(query_bytes);
    }

    // Resolve on the host by forwarding to the configured upstream resolver.
    let response_bytes = tokio::task::spawn_blocking({
        let query = query_bytes.to_vec();
        let resolver = config.dns_resolver;
        move || forward_to_system_resolver(&query, resolver)
    })
    .await??;

    // Pin resolved IPs so the proxy allows direct connections to them.
    if config.network.has_allowlist() {
        pin_resolved_ips(&response_bytes, domain, config, allowed_ips);
    }

    Ok(response_bytes)
}

/// Extract A record IPs from a DNS response and add them to the allowed set.
///
/// An answer outside the public internet (loopback, private, link-local, the
/// host's own address) is pinned only for a domain the allowlist names in
/// full. A wildcard entry covers names an outsider can register, and a name
/// that resolves to the metadata endpoint must not become a way to reach it.
fn pin_resolved_ips(response: &[u8], domain: &str, config: &ProxyConfig, allowed_ips: &AllowedIps) {
    let packet = match Packet::parse(response) {
        Ok(p) => p,
        Err(_) => return,
    };
    let Some(own) = reach::host_addrs() else {
        return;
    };

    let mut ips = Vec::new();
    for answer in &packet.answers {
        if let simple_dns::rdata::RData::A(a) = &answer.rdata {
            let ip = Ipv4Addr::from(a.address);
            if reach::may_pin(config, domain, ip, &own) {
                ips.push(ip);
            } else {
                debug!("DNS pin refused: {domain} -> {ip}");
            }
        }
    }

    if !ips.is_empty() {
        let mut cache = allowed_ips.write().expect("allowed_ips lock poisoned");
        for ip in &ips {
            debug!("DNS pin: {ip}");
            cache.put(*ip, ());
        }
    }
}

/// Forward a raw DNS query over UDP to the configured IPv4 resolver on port 53
/// and return the raw response. This does not consult the host resolver API.
///
/// The name is intentional: using the host's resolver configuration remains
/// the desired long-term behavior for this operation.
fn forward_to_system_resolver(query: &[u8], resolver: Ipv4Addr) -> anyhow::Result<Vec<u8>> {
    forward(query, (resolver, 53).into(), Duration::from_secs(5))
}

/// Ask `resolver` and return the datagram that answers `query`. The socket is
/// connected, so the kernel drops datagrams from any other address or port.
/// The query goes out under a transaction id the proxy draws at random, not
/// the one the guest chose, and the answer must carry that id and the
/// question, so a packet aimed at the socket's random port by someone else is
/// not taken for it. The guest's id is put back on the answer. The time limit
/// covers the whole wait, not each datagram.
fn forward(query: &[u8], resolver: SocketAddr, wait: Duration) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(query.len() >= 12, "DNS query too short");
    let mut sent = query.to_vec();
    sent[..2].copy_from_slice(&random_id()?);
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(resolver)?;
    sock.send(&sent)?;
    let until = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    loop {
        let left = until
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| anyhow::anyhow!("DNS resolver {resolver} did not answer"))?;
        sock.set_read_timeout(Some(left))?;
        let n = sock.recv(&mut buf)?;
        if answers(&sent, &buf[..n]) {
            let mut reply = buf[..n].to_vec();
            reply[..2].copy_from_slice(&query[..2]);
            return Ok(reply);
        }
        debug!("DNS datagram that does not answer the query ignored");
    }
}

fn random_id() -> anyhow::Result<[u8; 2]> {
    use std::io::Read;
    let mut id = [0u8; 2];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(id)
}

/// Whether `response` is a response to `query`: same transaction id, same
/// question (names compare without regard to ASCII case, as a resolver may
/// fold it).
fn answers(query: &[u8], response: &[u8]) -> bool {
    let (Ok(query), Ok(response)) = (Packet::parse(query), Packet::parse(response)) else {
        return false;
    };
    query.id() == response.id()
        && response.has_flags(PacketFlag::RESPONSE)
        && query.questions.len() == response.questions.len()
        && query
            .questions
            .iter()
            .zip(&response.questions)
            .all(|(asked, echoed)| {
                asked.qtype == echoed.qtype
                    && asked.qclass == echoed.qclass
                    && asked
                        .qname
                        .to_string()
                        .eq_ignore_ascii_case(&echoed.qname.to_string())
            })
}

/// Build a DNS response with the given RCODE and no answer records.
fn build_response_with_rcode(query_bytes: &[u8], rcode: u8) -> anyhow::Result<Vec<u8>> {
    let mut response = query_bytes.to_vec();
    if response.len() < 12 {
        return Err(anyhow::anyhow!("query too short"));
    }
    // Set QR=1 (response), keep opcode, set RCODE
    response[2] |= 0x80;
    response[3] = (response[3] & 0xF0) | (rcode & 0x0F);
    Ok(response)
}

fn build_empty_response(query_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    build_response_with_rcode(query_bytes, 0)
}

/// Build a DNS A-record response pointing to the given IPv4 address.
fn build_a_response(query_bytes: &[u8], addr: Ipv4Addr) -> anyhow::Result<Vec<u8>> {
    use simple_dns::{rdata, ResourceRecord, CLASS};

    let query = Packet::parse(query_bytes)?;
    let qname = query
        .questions
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty DNS query"))?
        .qname
        .clone();

    let mut reply = query.into_reply();
    reply.answers.push(ResourceRecord::new(
        qname,
        CLASS::IN,
        60,
        rdata::RData::A(rdata::A::from(addr)),
    ));

    Ok(reply.build_bytes_vec()?)
}

fn build_refused_response(query_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    build_response_with_rcode(query_bytes, 5)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lru::LruCache;
    use std::num::NonZeroUsize;
    use std::sync::{Arc, RwLock};

    fn new_allowed(cap: usize) -> AllowedIps {
        Arc::new(RwLock::new(LruCache::new(NonZeroUsize::new(cap).unwrap())))
    }

    /// Build a minimal DNS query of the given record type for testing.
    fn build_query(domain: &str, qtype: simple_dns::TYPE) -> Vec<u8> {
        use simple_dns::{Name, Packet, Question, QCLASS, QTYPE};
        let mut packet = Packet::new_query(1);
        packet.questions.push(Question::new(
            Name::new_unchecked(domain),
            QTYPE::TYPE(qtype),
            QCLASS::CLASS(simple_dns::CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    }

    /// Build a minimal DNS A query for testing.
    fn build_a_query(domain: &str) -> Vec<u8> {
        build_query(domain, simple_dns::TYPE::A)
    }

    fn query_with_id(domain: &str, id: u16) -> Vec<u8> {
        let mut bytes = build_a_query(domain);
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        bytes
    }

    #[test]
    fn only_a_response_with_the_same_id_and_question_answers() {
        let query = query_with_id("example.com", 0x1234);
        let reply = build_a_response(&query, Ipv4Addr::new(93, 184, 216, 34)).unwrap();
        assert!(answers(&query, &reply));

        let mut other_id = reply.clone();
        other_id[..2].copy_from_slice(&0x1235u16.to_be_bytes());
        assert!(!answers(&query, &other_id));

        let other_name = build_a_response(
            &query_with_id("example.org", 0x1234),
            Ipv4Addr::new(93, 184, 216, 34),
        )
        .unwrap();
        assert!(!answers(&query, &other_name));

        // The query itself, echoed back, is not a response.
        assert!(!answers(&query, &query));
        assert!(!answers(&query, b"not a dns packet"));
    }

    #[test]
    fn forwarding_skips_datagrams_that_do_not_answer_and_ignores_other_senders() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        let query = query_with_id("example.com", 0x4242);
        let addr = Ipv4Addr::new(93, 184, 216, 34);

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, client) = resolver.recv_from(&mut buf).unwrap();
            let asked = buf[..n].to_vec();
            let good = build_a_response(&asked, addr).unwrap();
            let mut forged = good.clone();
            let wrong = u16::from_be_bytes([good[0], good[1]]) ^ 1;
            forged[..2].copy_from_slice(&wrong.to_be_bytes());
            // A stranger on another port sends a well-formed answer first.
            let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
            stranger.send_to(&good, client).unwrap();
            // The resolver itself answers with the wrong id, then the right one.
            resolver.send_to(&forged, client).unwrap();
            resolver.send_to(&good, client).unwrap();
        });

        let got = forward(&query, resolver_addr, Duration::from_secs(5)).unwrap();
        // The guest sees its own id on the answer.
        assert_eq!(got, build_a_response(&query, addr).unwrap());
        server.join().unwrap();
    }

    #[test]
    fn the_resolver_is_asked_under_an_id_the_guest_did_not_choose() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        resolver
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let query = query_with_id("example.com", 0x4242);
        let mut ids = std::collections::HashSet::new();
        for _ in 0..8 {
            // Nobody answers: only the datagram the proxy sends matters.
            assert!(forward(&query, resolver_addr, Duration::from_millis(20)).is_err());
            let mut buf = [0u8; 512];
            let (n, _) = resolver.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[2..n], &query[2..], "only the id is rewritten");
            ids.insert(u16::from_be_bytes([buf[0], buf[1]]));
        }
        assert!(ids.len() > 1, "the id is drawn afresh for every query");
        assert!(ids.iter().any(|id| *id != 0x4242));
    }

    #[test]
    fn forwarding_gives_up_when_only_forgeries_arrive() {
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        let query = query_with_id("example.com", 0x4242);

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, client) = resolver.recv_from(&mut buf).unwrap();
            // The guest's own id is the one a forger can read off the query.
            let mut forged = build_a_response(&buf[..n], Ipv4Addr::new(6, 6, 6, 6)).unwrap();
            forged[..2].copy_from_slice(&0x4242u16.to_be_bytes());
            for _ in 0..20 {
                resolver.send_to(&forged, client).unwrap();
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let start = Instant::now();
        assert!(forward(&query, resolver_addr, Duration::from_millis(300)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }

    #[test]
    fn pin_resolved_ips_extracts_a_records() {
        let query = build_a_query("example.com");
        let response = build_a_response(&query, Ipv4Addr::new(93, 184, 216, 34)).unwrap();

        let allowed = new_allowed(16);
        pin_resolved_ips(&response, "example.com", &ProxyConfig::default(), &allowed);

        let cache = allowed.read().unwrap();
        assert!(cache.contains(&Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn pin_resolved_ips_ignores_invalid_response() {
        let allowed = new_allowed(16);
        pin_resolved_ips(
            b"not a dns packet",
            "example.com",
            &ProxyConfig::default(),
            &allowed,
        );

        assert!(allowed.read().unwrap().is_empty());
    }

    #[test]
    fn pin_resolved_ips_ignores_empty_response() {
        let query = build_a_query("example.com");
        let response = build_empty_response(&query).unwrap();

        let allowed = new_allowed(16);
        pin_resolved_ips(&response, "example.com", &ProxyConfig::default(), &allowed);

        assert!(allowed.read().unwrap().is_empty());
    }

    #[test]
    fn pin_resolved_ips_evicts_oldest_when_full() {
        let allowed = new_allowed(2);
        let config = ProxyConfig::default();
        let q = build_a_query("example.com");

        let r1 = build_a_response(&q, Ipv4Addr::new(1, 1, 1, 1)).unwrap();
        let r2 = build_a_response(&q, Ipv4Addr::new(2, 2, 2, 2)).unwrap();
        let r3 = build_a_response(&q, Ipv4Addr::new(3, 3, 3, 3)).unwrap();

        pin_resolved_ips(&r1, "example.com", &config, &allowed);
        pin_resolved_ips(&r2, "example.com", &config, &allowed);
        pin_resolved_ips(&r3, "example.com", &config, &allowed);

        let cache = allowed.read().unwrap();
        assert_eq!(cache.len(), 2);
        assert!(!cache.contains(&Ipv4Addr::new(1, 1, 1, 1)));
        assert!(cache.contains(&Ipv4Addr::new(2, 2, 2, 2)));
        assert!(cache.contains(&Ipv4Addr::new(3, 3, 3, 3)));
    }

    #[test]
    fn pin_resolved_ips_refuses_private_answers_for_wildcard_names() {
        use crate::config::NetworkConfig;
        let config = ProxyConfig {
            network: NetworkConfig {
                allow: vec!["*.example.com".into(), "intranet.example.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let q = build_a_query("evil.example.com");
        let metadata = build_a_response(&q, Ipv4Addr::new(169, 254, 169, 254)).unwrap();
        let loopback = build_a_response(&q, Ipv4Addr::LOCALHOST).unwrap();
        let public = build_a_response(&q, Ipv4Addr::new(93, 184, 216, 34)).unwrap();
        let private = build_a_response(&q, Ipv4Addr::new(10, 1, 2, 3)).unwrap();

        let allowed = new_allowed(16);
        pin_resolved_ips(&metadata, "evil.example.com", &config, &allowed);
        pin_resolved_ips(&loopback, "evil.example.com", &config, &allowed);
        pin_resolved_ips(&private, "evil.example.com", &config, &allowed);
        assert!(allowed.read().unwrap().is_empty());

        pin_resolved_ips(&public, "evil.example.com", &config, &allowed);
        pin_resolved_ips(&private, "intranet.example.com", &config, &allowed);
        let cache = allowed.read().unwrap();
        assert!(cache.contains(&Ipv4Addr::new(93, 184, 216, 34)));
        assert!(cache.contains(&Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(cache.len(), 2);
    }

    fn zt_proxy_config() -> ProxyConfig {
        use crate::config::{allocate_zt_vip, ZeroTrustConfig, ZtServiceMapping};
        ProxyConfig {
            // Unreachable resolver (RFC 5737 TEST-NET-1): any accidental upstream
            // DNS attempt would time out / fail.
            dns_resolver: Ipv4Addr::new(192, 0, 2, 1),
            zero_trust: ZeroTrustConfig {
                enabled: true,
                services: vec![
                    ZtServiceMapping {
                        domain: "api.hanzo.zt".into(),
                        vip: allocate_zt_vip(0),
                        port: 443,
                        upstream: "127.0.0.1:19001".parse().unwrap(),
                    },
                    ZtServiceMapping {
                        domain: "db.hanzo.zt".into(),
                        vip: allocate_zt_vip(1),
                        port: 5432,
                        upstream: "127.0.0.1:19002".parse().unwrap(),
                    },
                ],
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn zt_resolves_registered_service_without_upstream() {
        let config = zt_proxy_config();
        let allowed = new_allowed(16);

        // Exact match returns synthetic VIP 100.64.10.1
        let query = build_a_query("api.hanzo.zt");
        let resp = resolve_query(&query, &config, &allowed).await.unwrap();
        let packet = Packet::parse(&resp).unwrap();
        assert_eq!(packet.rcode(), simple_dns::RCODE::NoError);
        assert_eq!(packet.answers.len(), 1);
        match &packet.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => {
                assert_eq!(Ipv4Addr::from(a.address), Ipv4Addr::new(100, 64, 10, 1));
            }
            other => panic!("expected A record, got {other:?}"),
        }

        // Case-insensitive match returns 100.64.10.2
        let query_upper = build_a_query("DB.HANZO.ZT");
        let resp_upper = resolve_query(&query_upper, &config, &allowed)
            .await
            .unwrap();
        let packet_upper = Packet::parse(&resp_upper).unwrap();
        assert_eq!(packet_upper.rcode(), simple_dns::RCODE::NoError);
        match &packet_upper.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => {
                assert_eq!(Ipv4Addr::from(a.address), Ipv4Addr::new(100, 64, 10, 2));
            }
            other => panic!("expected A record, got {other:?}"),
        }

        // AAAA query for registered ZT service returns empty NOERROR (IPv4-only fallback)
        let aaaa_query = build_query("api.hanzo.zt", simple_dns::TYPE::AAAA);
        let aaaa_resp = resolve_query(&aaaa_query, &config, &allowed).await.unwrap();
        let aaaa_pkt = Packet::parse(&aaaa_resp).unwrap();
        assert_eq!(aaaa_pkt.rcode(), simple_dns::RCODE::NoError);
        assert!(aaaa_pkt.answers.is_empty());
    }

    #[tokio::test]
    async fn zt_refuses_unregistered_domains_and_blocks_dns_tunneling() {
        let config = zt_proxy_config();
        let allowed = new_allowed(16);

        for (domain, qtype) in [
            ("example.com", simple_dns::TYPE::A),
            ("evil.tunnel.com", simple_dns::TYPE::A),
            (
                "exfil-secret-payload.evil.tunnel.com",
                simple_dns::TYPE::TXT,
            ),
            ("example.com", simple_dns::TYPE::AAAA),
            ("unregistered.hanzo.zt", simple_dns::TYPE::A),
        ] {
            let query = build_query(domain, qtype);
            let resp = resolve_query(&query, &config, &allowed).await.unwrap();
            let packet = Packet::parse(&resp).unwrap();
            assert_eq!(
                packet.rcode(),
                simple_dns::RCODE::Refused,
                "expected REFUSED for {domain} ({qtype:?})"
            );
            assert!(packet.answers.is_empty());
        }
    }

    #[tokio::test]
    async fn zt_host_vm_internal_only_resolves_when_exposed() {
        let mut config = zt_proxy_config();
        let allowed = new_allowed(16);

        // No expose_host configured -> host.vm.internal is refused in dark-network mode
        let query = build_a_query("host.vm.internal");
        let resp = resolve_query(&query, &config, &allowed).await.unwrap();
        assert_eq!(
            Packet::parse(&resp).unwrap().rcode(),
            simple_dns::RCODE::Refused
        );

        // Explicitly exposed host port -> host.vm.internal resolves to gateway IP (default 100.64.250.1)
        config.expose_host.push(crate::config::ExposeHostMapping {
            host_port: 3000,
            guest_port: 8080,
        });
        let resp = resolve_query(&query, &config, &allowed).await.unwrap();
        let packet = Packet::parse(&resp).unwrap();
        assert_eq!(packet.rcode(), simple_dns::RCODE::NoError);
        match &packet.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => {
                assert_eq!(Ipv4Addr::from(a.address), Ipv4Addr::new(100, 64, 250, 1));
            }
            other => panic!("expected A record, got {other:?}"),
        }

        // Custom guest CIDR updates host.vm.internal gateway resolution cleanly
        config.guest_cidr = "172.28.40.0/24".parse().unwrap();
        let resp = resolve_query(&query, &config, &allowed).await.unwrap();
        let packet = Packet::parse(&resp).unwrap();
        assert_eq!(packet.rcode(), simple_dns::RCODE::NoError);
        match &packet.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => {
                assert_eq!(Ipv4Addr::from(a.address), Ipv4Addr::new(172, 28, 40, 1));
            }
            other => panic!("expected A record, got {other:?}"),
        }
    }
}
