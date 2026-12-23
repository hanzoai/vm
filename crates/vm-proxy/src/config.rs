use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// A Zero Trust service mapped into the guest's dark network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZtServiceMapping {
    /// Guest-visible .zt domain (e.g. "api.hanzo.zt", normalized lowercase without trailing dot).
    pub domain: String,
    /// Synthetic IPv4 VIP inside 100.64.0.0/10 returned to the guest by vm-proxy DNS.
    pub vip: Ipv4Addr,
    /// Guest-visible TCP port (default 443 or explicit port).
    pub port: u16,
    /// Host-side loopback address where host-managed `zt tunnel proxy` listens.
    pub upstream: SocketAddr,
}

/// Zero Trust dark-network configuration for `vm-proxy`.
#[derive(Debug, Clone, Default)]
pub struct ZeroTrustConfig {
    /// When true, vm-proxy operates in strict dark-network mode:
    /// - ONLY registered ZT service domains resolve (returning their synthetic VIP); all other DNS returns REFUSED (zero upstream DNS, zero DNS tunneling).
    /// - ONLY TCP connections to registered (vip, port) pairs are forwarded to their host-side ZT tunnel upstream; all other TCP connections are refused/dropped.
    pub enabled: bool,
    pub services: Vec<ZtServiceMapping>,
}

/// Deterministically allocate a synthetic IPv4 VIP inside `100.64.0.0/10`
/// starting at `100.64.10.1`.
pub fn allocate_zt_vip(index: usize) -> Ipv4Addr {
    const BASE: u32 = u32::from_be_bytes([100, 64, 10, 1]);
    const MAX_OFFSET: u32 = u32::from_be_bytes([100, 127, 255, 254]) - BASE;
    let offset = u32::try_from(index)
        .ok()
        .filter(|&n| n <= MAX_OFFSET)
        .expect("zero-trust VIP pool exhausted");
    Ipv4Addr::from(BASE + offset)
}

/// Default RFC 6598 guest network CIDR for `vm-proxy`.
/// Avoids colliding with RFC 1918 LAN subnets on the host.
pub const DEFAULT_GUEST_CIDR: &str = "100.64.250.0/24";

/// IPv4 CIDR block for the host-guest virtual Ethernet link.
///
/// The gateway (host smoltcp stack & DNS responder) takes `.1` (`network + 1`)
/// and the guest takes `.2` (`network + 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestCidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl GuestCidr {
    /// RFC 6598 default (`100.64.250.0/24`: gateway `.1`, guest `.2`).
    pub const DEFAULT: Self = Self {
        network: Ipv4Addr::new(100, 64, 250, 0),
        prefix_len: 24,
    };

    /// Parse and validate an IPv4 network CIDR (e.g. `"100.64.250.0/24"`).
    /// Prefix length must be in `1..=30` (so `.1` gateway and `.2` guest exist)
    /// and host bits must be zero.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (ip_str, prefix_str) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("invalid guest CIDR '{s}': expected A.B.C.D/PREFIX"))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv4 address in guest CIDR '{s}'"))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|_| format!("invalid prefix length in guest CIDR '{s}'"))?;
        if !(1..=30).contains(&prefix_len) {
            return Err(format!(
                "invalid guest CIDR '{s}': prefix length must be in 1..=30"
            ));
        }
        let mask = u32::MAX << (32 - prefix_len);
        let raw = u32::from(ip);
        if raw & !mask != 0 {
            let canonical = Ipv4Addr::from(raw & mask);
            return Err(format!(
                "invalid guest CIDR '{s}': host bits must be zero (did you mean {canonical}/{prefix_len}?)"
            ));
        }
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            return Err(format!(
                "invalid guest CIDR '{s}': reserved network address"
            ));
        }
        Ok(Self {
            network: ip,
            prefix_len,
        })
    }

    pub const fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Host-side gateway and DNS IP (`network + 1`).
    pub const fn gateway_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network.to_bits() + 1)
    }

    /// Guest-side IP (`network + 2`).
    pub const fn guest_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network.to_bits() + 2)
    }

    /// Guest IP with prefix length (e.g. `"100.64.250.2/24"`).
    pub fn guest_addr_cidr(&self) -> String {
        format!("{}/{}", self.guest_ip(), self.prefix_len)
    }
}

impl Default for GuestCidr {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl std::fmt::Display for GuestCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl std::str::FromStr for GuestCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// A host port exposed to the guest via host.vm.internal.
#[derive(Debug, Clone)]
pub struct ExposeHostMapping {
    /// Port on the host (127.0.0.1:host_port).
    pub host_port: u16,
    /// Port the guest connects to (host.vm.internal:guest_port).
    pub guest_port: u16,
}

/// Configuration for the proxy engine.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// IPv4 CIDR for the host-guest virtual network (default: 100.64.250.0/24).
    pub guest_cidr: GuestCidr,
    /// IPv4 DNS server used for upstream queries.
    pub dns_resolver: Ipv4Addr,
    /// Secrets to inject. Key is the env var name visible to the guest.
    /// The guest gets a random placeholder token; the proxy substitutes
    /// the real value only when the request targets an allowed host.
    pub secrets: HashMap<String, SecretConfig>,
    /// Network access rules.
    pub network: NetworkConfig,
    /// Host ports exposed to the guest via host.vm.internal.
    pub expose_host: Vec<ExposeHostMapping>,
    /// Zero Trust dark-network configuration (hanzozt).
    pub zero_trust: ZeroTrustConfig,
    /// Working directory for secret provider commands. Normally the directory
    /// holding the resolved vm.json, so relative paths in a config behave
    /// the same wherever hanzo-vm is invoked from. None inherits the process cwd.
    pub config_dir: Option<PathBuf>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            guest_cidr: GuestCidr::default(),
            dns_resolver: Ipv4Addr::new(8, 8, 8, 8),
            secrets: HashMap::new(),
            network: NetworkConfig::default(),
            expose_host: Vec::new(),
            zero_trust: ZeroTrustConfig::default(),
            config_dir: None,
        }
    }
}

/// A secret that the proxy injects into HTTP requests.
///
/// The value comes from exactly one source: a host environment variable
/// (`from`), a command that mints it (`command`), or a literal (`value`).
#[derive(Debug, Clone, Default)]
pub struct SecretConfig {
    /// Host environment variable to read the real value from.
    pub from: Option<String>,
    /// Command to run to mint the value, as argv. Never passed to a shell.
    /// Re-run once the minted value approaches its expiry.
    pub command: Option<Vec<String>>,
    /// Lifetime to assume when a command reports no expiry of its own.
    pub ttl: Option<Duration>,
    /// Domain patterns where this secret may be sent (e.g., "api.openai.com").
    /// The proxy only substitutes the placeholder on requests to these hosts.
    pub hosts: Vec<String>,
    /// If set, use this value directly instead of reading from the host env var.
    pub value: Option<String>,
}

impl SecretConfig {
    /// Secret backed by a host environment variable.
    pub fn from_env(var: impl Into<String>, hosts: Vec<String>) -> Self {
        Self {
            from: Some(var.into()),
            hosts,
            ..Default::default()
        }
    }

    /// Secret minted by running a command.
    pub fn from_command(command: Vec<String>, hosts: Vec<String>) -> Self {
        Self {
            command: Some(command),
            hosts,
            ..Default::default()
        }
    }

    /// True if this secret is bound to `domain`.
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.hosts
            .iter()
            .any(|pattern| domain_matches(pattern, domain))
    }
}

/// Network access policy.
#[derive(Debug, Clone, Default)]
pub struct NetworkConfig {
    /// Allowed domain patterns, or IPv4 addresses. Empty = every domain, and
    /// the public internet only: loopback, private, link-local and the host's
    /// own addresses stay unreachable unless an entry names them (see `reach`).
    /// Supports wildcards: "*.openai.com", "registry.npmjs.org". An entry
    /// opens every port of the addresses it covers.
    pub allow: Vec<String>,
    /// When true, even an exact hostname or IP literal in `allow` cannot open
    /// loopback, private, link-local (metadata), CGNAT, reserved, or host IPs.
    pub public_only: bool,
}

impl NetworkConfig {
    /// Returns true if a domain allowlist is configured.
    pub fn has_allowlist(&self) -> bool {
        !self.allow.is_empty()
    }

    /// True when an entry is exactly `domain`: not `*`, not `*.suffix`.
    pub(crate) fn names_exactly(&self, domain: &str) -> bool {
        self.allow.iter().any(|entry| {
            entry != "*" && !entry.starts_with("*.") && entry.eq_ignore_ascii_case(domain)
        })
    }

    /// True when an entry is the IPv4 address `ip`.
    pub(crate) fn names_address(&self, ip: Ipv4Addr) -> bool {
        self.allow.iter().any(|entry| entry.parse() == Ok(ip))
    }
}

impl ProxyConfig {
    /// Check if a domain is allowed by the network policy.
    /// Empty allowlist means every domain may be resolved; where the guest may
    /// then connect is decided by `reach`, not by the name.
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        if self.network.allow.is_empty() {
            return true;
        }
        self.network
            .allow
            .iter()
            .any(|pattern| domain_matches(pattern, domain))
    }

    /// Look up whether a connection to the gateway IP on `guest_port` should
    /// be forwarded to a host port. Returns the host port if matched.
    pub fn exposed_host_port(&self, dst_ip: Ipv4Addr, guest_port: u16) -> Option<u16> {
        if dst_ip != self.guest_cidr.gateway_ip() {
            return None;
        }
        self.expose_host
            .iter()
            .find(|m| m.guest_port == guest_port)
            .map(|m| m.host_port)
    }

    /// Look up a registered Zero Trust service by guest-queried domain
    /// (case-insensitive, trailing dot ignored).
    pub fn zt_service_by_domain(&self, domain: &str) -> Option<&ZtServiceMapping> {
        let query = domain.trim_end_matches('.');
        self.zero_trust
            .services
            .iter()
            .find(|svc| svc.domain.trim_end_matches('.').eq_ignore_ascii_case(query))
    }

    /// Look up a registered Zero Trust service by synthetic destination VIP and port.
    pub fn zt_service_by_dst(&self, ip: Ipv4Addr, port: u16) -> Option<&ZtServiceMapping> {
        self.zero_trust
            .services
            .iter()
            .find(|svc| svc.vip == ip && svc.port == port)
    }
}

/// Simple wildcard domain matching.
/// "*" matches any domain (catch-all).
/// "*.example.com" matches "api.example.com" but not "example.com".
/// "example.com" matches exactly "example.com".
pub(crate) fn domain_matches(pattern: &str, domain: &str) -> bool {
    if pattern == "*" {
        true
    } else if let Some(suffix) = pattern.strip_prefix("*.") {
        domain.ends_with(suffix)
            && domain.len() > suffix.len()
            && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
    } else {
        pattern == domain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exposed_host_port() {
        use std::net::Ipv4Addr;
        let config = ProxyConfig {
            expose_host: vec![
                ExposeHostMapping {
                    host_port: 3000,
                    guest_port: 8080,
                },
                ExposeHostMapping {
                    host_port: 5432,
                    guest_port: 5432,
                },
            ],
            ..Default::default()
        };
        let gw = config.guest_cidr.gateway_ip();
        assert_eq!(gw, Ipv4Addr::new(100, 64, 250, 1));
        // Gateway IP match
        assert_eq!(config.exposed_host_port(gw, 8080), Some(3000));
        assert_eq!(config.exposed_host_port(gw, 5432), Some(5432));
        // No mapping for this port
        assert_eq!(config.exposed_host_port(gw, 9999), None);
        // Non-gateway IP
        assert_eq!(
            config.exposed_host_port(Ipv4Addr::new(1, 2, 3, 4), 8080),
            None
        );
    }

    #[test]
    fn test_domain_matching() {
        assert!(domain_matches("*", "anything.com"));
        assert!(domain_matches("*", "api.example.com"));
        assert!(domain_matches("example.com", "example.com"));
        assert!(!domain_matches("example.com", "api.example.com"));
        assert!(domain_matches("*.example.com", "api.example.com"));
        assert!(domain_matches("*.example.com", "deep.api.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("*.example.com", "notexample.com"));
    }

    #[test]
    fn test_has_allowlist() {
        let empty = NetworkConfig::default();
        assert!(!empty.has_allowlist());

        let with_entries = NetworkConfig {
            allow: vec!["api.example.com".into()],
            ..Default::default()
        };
        assert!(with_entries.has_allowlist());
    }

    #[test]
    fn default_dns_resolver_is_google_public_dns() {
        assert_eq!(
            ProxyConfig::default().dns_resolver,
            Ipv4Addr::new(8, 8, 8, 8)
        );
    }

    #[test]
    fn allocate_zt_vip_is_deterministic_in_cgnat_range() {
        assert_eq!(allocate_zt_vip(0), Ipv4Addr::new(100, 64, 10, 1));
        assert_eq!(allocate_zt_vip(1), Ipv4Addr::new(100, 64, 10, 2));
        assert_eq!(allocate_zt_vip(255), Ipv4Addr::new(100, 64, 11, 0));
    }

    #[test]
    fn zt_service_lookups_match_domain_and_dst() {
        let upstream: SocketAddr = "127.0.0.1:19000".parse().unwrap();
        let vip = allocate_zt_vip(0);
        let config = ProxyConfig {
            zero_trust: ZeroTrustConfig {
                enabled: true,
                services: vec![ZtServiceMapping {
                    domain: "api.hanzo.zt".into(),
                    vip,
                    port: 443,
                    upstream,
                }],
            },
            ..Default::default()
        };

        assert_eq!(
            config.zt_service_by_domain("api.hanzo.zt").map(|s| s.vip),
            Some(vip)
        );
        assert_eq!(
            config.zt_service_by_domain("API.HANZO.ZT.").map(|s| s.vip),
            Some(vip)
        );
        assert!(config.zt_service_by_domain("other.hanzo.zt").is_none());

        assert_eq!(
            config.zt_service_by_dst(vip, 443).map(|s| s.upstream),
            Some(upstream)
        );
        assert!(config.zt_service_by_dst(vip, 8443).is_none());
        assert!(config
            .zt_service_by_dst(Ipv4Addr::new(100, 64, 10, 2), 443)
            .is_none());
    }

    #[test]
    fn guest_cidr_defaults_to_rfc6598_and_parses_custom() {
        let def = ProxyConfig::default().guest_cidr;
        assert_eq!(def.to_string(), "100.64.250.0/24");
        assert_eq!(def.network(), Ipv4Addr::new(100, 64, 250, 0));
        assert_eq!(def.prefix_len(), 24);
        assert_eq!(def.gateway_ip(), Ipv4Addr::new(100, 64, 250, 1));
        assert_eq!(def.guest_ip(), Ipv4Addr::new(100, 64, 250, 2));
        assert_eq!(def.guest_addr_cidr(), "100.64.250.2/24");

        let custom: GuestCidr = "172.28.40.0/24".parse().unwrap();
        assert_eq!(custom.network(), Ipv4Addr::new(172, 28, 40, 0));
        assert_eq!(custom.prefix_len(), 24);
        assert_eq!(custom.gateway_ip(), Ipv4Addr::new(172, 28, 40, 1));
        assert_eq!(custom.guest_ip(), Ipv4Addr::new(172, 28, 40, 2));
        assert_eq!(custom.guest_addr_cidr(), "172.28.40.2/24");

        let cfg = ProxyConfig {
            guest_cidr: custom,
            expose_host: vec![ExposeHostMapping {
                host_port: 8443,
                guest_port: 443,
            }],
            ..Default::default()
        };
        assert_eq!(
            cfg.exposed_host_port(Ipv4Addr::new(172, 28, 40, 1), 443),
            Some(8443)
        );
        assert_eq!(
            cfg.exposed_host_port(Ipv4Addr::new(100, 64, 250, 1), 443),
            None
        );

        // Reject invalid CIDRs
        assert!(GuestCidr::parse("100.64.250.1/24").is_err()); // non-zero host bits
        assert!(GuestCidr::parse("100.64.250.0/31").is_err()); // too small for .1 and .2
        assert!(GuestCidr::parse("100.64.250.0/0").is_err());
        assert!(GuestCidr::parse("127.0.0.0/24").is_err()); // loopback
        assert!(GuestCidr::parse("not-a-cidr").is_err());
    }
}
