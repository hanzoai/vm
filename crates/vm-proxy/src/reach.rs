//! Where a guest may connect.
//!
//! The proxy opens real sockets on the host's behalf, so what it will dial is
//! what the guest can reach: the host's own services on loopback and on its
//! LAN address, the cloud metadata endpoint, every machine on the host's
//! network. With no allowlist the guest gets the public internet and nothing
//! else. An address outside it is reachable only when the operator names it:
//! an IP literal in the allowlist, or a domain written out in full (no
//! wildcard) that resolves to it.

use std::net::Ipv4Addr;

use crate::config::ProxyConfig;
use crate::AllowedIps;

/// True for an address that routes on the public internet. Loopback, private,
/// link-local (cloud metadata lives here), carrier-grade NAT (tailnets),
/// multicast, broadcast and reserved space are not.
pub(crate) fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b))
        || a >= 224)
}

/// Every IPv4 address configured on the host's interfaces. None when they
/// cannot be listed, which callers treat as a refusal.
pub(crate) fn host_addrs() -> Option<Vec<Ipv4Addr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list that freeifaddrs releases;
    // the list is only read between the two calls.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut addrs = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() && i32::from((*addr).sa_family) == libc::AF_INET {
                let sin = &*(addr as *const libc::sockaddr_in);
                addrs.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(head);
        Some(addrs)
    }
}

/// Whether DNS may pin `ip` as an answer for `domain`: public addresses
/// always, anything else only for a domain the operator named exactly
/// (never when `public_only` is set).
pub(crate) fn may_pin(config: &ProxyConfig, domain: &str, ip: Ipv4Addr, own: &[Ipv4Addr]) -> bool {
    let public = is_public(ip) && !own.contains(&ip);
    if config.network.public_only {
        return public;
    }
    public || config.network.names_exactly(domain)
}

/// Whether the proxy may open a connection to `ip`.
pub(crate) fn may_dial(
    config: &ProxyConfig,
    pinned: &AllowedIps,
    ip: Ipv4Addr,
    own: &[Ipv4Addr],
) -> bool {
    let public = is_public(ip) && !own.contains(&ip);
    if config.network.public_only && !public {
        return false;
    }
    if config.network.names_address(ip) {
        return true;
    }
    if config.network.has_allowlist() {
        // Only what DNS resolved for an allowed domain: a hardcoded address
        // is not a name. Recency is bumped so active addresses stay pinned.
        return pinned
            .write()
            .expect("allowed_ips lock poisoned")
            .get(&ip)
            .is_some();
    }
    public
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkConfig;
    use lru::LruCache;
    use std::num::NonZeroUsize;
    use std::sync::{Arc, RwLock};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn pinned(ips: &[&str]) -> AllowedIps {
        let mut cache = LruCache::new(NonZeroUsize::new(16).unwrap());
        for s in ips {
            cache.put(ip(s), ());
        }
        Arc::new(RwLock::new(cache))
    }

    fn config(allow: &[&str]) -> ProxyConfig {
        ProxyConfig {
            network: NetworkConfig {
                allow: allow.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    const HOST: [Ipv4Addr; 2] = [
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(192, 168, 1, 20),
    ];

    #[test]
    fn public_and_not_public() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "192.169.0.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
        ] {
            assert!(is_public(ip(s)), "{s} should be public");
        }
        for s in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public(ip(s)), "{s} should not be public");
        }
    }

    #[test]
    fn no_allowlist_means_the_public_internet_only() {
        let config = config(&[]);
        let none = pinned(&[]);
        assert!(may_dial(&config, &none, ip("93.184.216.34"), &HOST));
        for s in [
            "127.0.0.1",
            "10.0.0.1",
            "10.0.0.5",
            "192.168.1.20",
            "192.168.1.1",
            "169.254.169.254",
            "172.20.0.1",
            "100.64.0.1",
            "0.0.0.0",
            // The host's own public address is the host, not the internet.
            "203.0.113.7",
        ] {
            assert!(
                !may_dial(&config, &none, ip(s), &HOST),
                "{s} must be refused"
            );
        }
    }

    #[test]
    fn an_allowlist_admits_only_what_dns_pinned() {
        let config = config(&["*.example.com"]);
        let seen = pinned(&["93.184.216.34"]);
        assert!(may_dial(&config, &seen, ip("93.184.216.34"), &HOST));
        assert!(!may_dial(&config, &seen, ip("93.184.216.35"), &HOST));
        assert!(!may_dial(&config, &seen, ip("10.0.0.1"), &HOST));
        assert!(!may_dial(&config, &seen, ip("169.254.169.254"), &HOST));
    }

    #[test]
    fn an_ip_literal_in_the_allowlist_opens_exactly_that_address() {
        let config = config(&["192.168.1.50"]);
        let none = pinned(&[]);
        assert!(may_dial(&config, &none, ip("192.168.1.50"), &HOST));
        assert!(!may_dial(&config, &none, ip("192.168.1.51"), &HOST));
        assert!(!may_dial(&config, &none, ip("127.0.0.1"), &HOST));
    }

    #[test]
    fn dns_pins_a_private_answer_only_for_a_domain_named_in_full() {
        let exact = config(&["intranet.example.com", "*.example.com"]);
        let wild = config(&["*.example.com", "*"]);
        let private = ip("10.1.2.3");
        let metadata = ip("169.254.169.254");
        let public = ip("93.184.216.34");

        assert!(may_pin(&exact, "intranet.example.com", private, &HOST));
        assert!(!may_pin(&exact, "evil.example.com", private, &HOST));
        assert!(!may_pin(&exact, "evil.example.com", metadata, &HOST));
        assert!(!may_pin(&wild, "evil.example.com", private, &HOST));
        assert!(!may_pin(&wild, "anything", ip("127.0.0.1"), &HOST));
        assert!(may_pin(&wild, "evil.example.com", public, &HOST));
        // A wildcard match does not pin the host's own public address.
        assert!(!may_pin(
            &wild,
            "evil.example.com",
            ip("203.0.113.7"),
            &HOST
        ));
    }

    #[test]
    fn public_only_refuses_private_metadata_and_host_even_when_named_exactly() {
        let mut cfg = config(&["rebind.example.com", "127.0.0.1", "10.0.0.19"]);
        cfg.network.public_only = true;
        let seen = pinned(&["93.184.216.34", "127.0.0.1", "169.254.169.254", "10.0.0.19", "203.0.113.7"]);
        assert!(may_pin(&cfg, "rebind.example.com", ip("93.184.216.34"), &HOST));
        assert!(may_dial(&cfg, &seen, ip("93.184.216.34"), &HOST));
        for bad in ["127.0.0.1", "10.0.0.19", "169.254.169.254", "100.64.0.1", "203.0.113.7"] {
            assert!(!may_pin(&cfg, "rebind.example.com", ip(bad), &HOST), "pin {bad}");
            assert!(!may_dial(&cfg, &seen, ip(bad), &HOST), "dial {bad}");
        }
    }

    #[test]
    fn the_host_lists_its_own_loopback() {
        assert!(host_addrs().unwrap().contains(&Ipv4Addr::LOCALHOST));
    }
}
