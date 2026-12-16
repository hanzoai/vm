use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use anyhow::{bail, Context, Result};
use vm_proxy::config::{allocate_zt_vip, ProxyConfig, ZtServiceMapping};

/// Default guest-visible TCP port when `--zt-service` omits `:PORT`.
const DEFAULT_ZT_PORT: u16 = 443;

/// Parsed `--zt-service` specification (`<domain>[:<port>][=<host:port>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZtServiceSpec {
    /// Guest-visible domain, normalized lowercase without trailing dot.
    pub domain: String,
    /// Guest-visible TCP port (defaults to 443).
    pub port: u16,
    /// Pre-bound host upstream (`=HOST:PORT`), if provided.
    /// When `None`, host-side `zt tunnel proxy` is spawned on an ephemeral loopback port.
    pub upstream: Option<SocketAddr>,
}

/// Host-side Zero Trust launch plan resolved before booting the VM.
/// None of these fields (identity path, controller, token command) are ever
/// mounted into or exposed to the guest.
#[derive(Debug, Clone, Default)]
pub(crate) struct ZtPlan {
    pub identity: Option<PathBuf>,
    pub controller: Option<String>,
    pub token_command: Option<String>,
    pub services: Vec<ZtServiceSpec>,
}

/// Guard owning the host-side `zt tunnel proxy` subprocess.
/// Kills and reaps the child cleanly when dropped on VM exit.
pub(crate) struct ZtTunnelGuard {
    child: Child,
}

impl Drop for ZtTunnelGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Parse a `--zt-service` spec in `<domain>[:<port>][=<host:port>]` format.
///
/// Examples:
/// - `api.myorg.zt` -> domain `api.myorg.zt`, port `443`, managed tunnel
/// - `db.myorg.zt:5432` -> domain `db.myorg.zt`, port `5432`, managed tunnel
/// - `api.myorg.zt:443=127.0.0.1:19000` -> pre-bound local proxy upstream
/// - `api.myorg.zt=127.0.0.1:19000` -> port `443`, pre-bound local proxy upstream
pub(crate) fn parse_zt_service_spec(raw: &str) -> Result<ZtServiceSpec> {
    let spec = raw.trim();
    if spec.is_empty() {
        bail!("empty Zero Trust service spec (expected DOMAIN[:PORT][=HOST:PORT])");
    }

    let (guest_part, upstream) = match spec.split_once('=') {
        Some((left, right)) => {
            let addr: SocketAddr = right.trim().parse().with_context(|| {
                format!(
                    "invalid upstream address '{}' in --zt-service '{}' (expected HOST:PORT)",
                    right.trim(),
                    raw
                )
            })?;
            (left.trim(), Some(addr))
        }
        None => (spec, None),
    };

    let (raw_domain, port) = match guest_part.rsplit_once(':') {
        Some((dom, port_str)) => {
            let port: u16 = port_str.parse().with_context(|| {
                format!("invalid port '{}' in --zt-service '{}'", port_str, raw)
            })?;
            if port == 0 {
                bail!("port must be greater than zero in --zt-service '{}'", raw);
            }
            (dom, port)
        }
        None => (guest_part, DEFAULT_ZT_PORT),
    };

    let domain = normalize_domain(raw_domain)
        .with_context(|| format!("invalid domain in --zt-service '{}'", raw))?;

    Ok(ZtServiceSpec {
        domain,
        port,
        upstream,
    })
}

fn normalize_domain(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        bail!("domain cannot be empty");
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        bail!("malformed domain '{}'", raw);
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        bail!("domain '{}' contains invalid characters", raw);
    }
    Ok(trimmed)
}

/// Build argv for host-side `zt tunnel proxy`.
pub(crate) fn build_zt_tunnel_args(
    plan: &ZtPlan,
    managed: &[(String, u16)],
    verbose: bool,
) -> Vec<String> {
    let mut args = vec![
        "tunnel".to_string(),
        "proxy".to_string(),
        "--cli-agent=false".to_string(),
    ];

    if let Some(ref identity) = plan.identity {
        args.push("--identity".to_string());
        args.push(identity.to_string_lossy().into_owned());
    }
    if let Some(ref controller) = plan.controller {
        args.push("--controller".to_string());
        args.push(controller.clone());
    }
    if let Some(ref token_cmd) = plan.token_command {
        args.push("--token-command".to_string());
        args.push(token_cmd.clone());
    }
    if verbose {
        args.push("--verbose".to_string());
    }

    for (service, local_port) in managed {
        args.push(format!("{service}:{local_port}"));
    }

    args
}

/// Populate `proxy_config.zero_trust.services` with deterministic VIPs and
/// spawn host-side `zt tunnel proxy` for any services without an explicit
/// `=HOST:PORT` upstream.
pub(crate) fn start_tunnels(
    plan: &ZtPlan,
    proxy_config: &mut ProxyConfig,
    verbose: bool,
) -> Result<Option<ZtTunnelGuard>> {
    let mut domain_vips: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut next_vip_index = 0usize;
    let mut reserved_listeners: Vec<TcpListener> = Vec::new();
    let mut managed: Vec<(String, u16)> = Vec::new();
    let mut mappings: Vec<ZtServiceMapping> = Vec::with_capacity(plan.services.len());

    for spec in &plan.services {
        let vip = *domain_vips.entry(spec.domain.clone()).or_insert_with(|| {
            let addr = allocate_zt_vip(next_vip_index);
            next_vip_index += 1;
            addr
        });

        let upstream = match spec.upstream {
            Some(addr) => addr,
            None => {
                // Hold the listener until all managed ports are reserved so two
                // services never receive the same ephemeral port.
                let listener = TcpListener::bind("127.0.0.1:0")
                    .context("allocating host loopback port for Zero Trust tunnel")?;
                let local_addr = listener.local_addr()?;
                let local_port = local_addr.port();
                reserved_listeners.push(listener);
                managed.push((spec.domain.clone(), local_port));
                local_addr
            }
        };

        if verbose {
            eprintln!(
                "hanzo-vm: zt service {}:{} -> {} -> {}",
                spec.domain, spec.port, vip, upstream
            );
        }

        mappings.push(ZtServiceMapping {
            domain: spec.domain.clone(),
            vip,
            port: spec.port,
            upstream,
        });
    }

    proxy_config.zero_trust.services = mappings;

    // Release reserved ephemeral ports immediately before spawning `zt tunnel proxy`.
    drop(reserved_listeners);

    if managed.is_empty() {
        return Ok(None);
    }

    let zt_bin = std::env::var("HANZO_ZT_BIN").unwrap_or_else(|_| "zt".to_string());
    let args = build_zt_tunnel_args(plan, &managed, verbose);

    if verbose {
        eprintln!(
            "hanzo-vm: starting host Zero Trust tunnel ({} service(s))...",
            managed.len()
        );
    }

    let child = Command::new(&zt_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if verbose {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .with_context(|| {
            format!(
                "failed to spawn '{} tunnel proxy' (ensure Hanzo Zero Trust CLI `zt` is installed on PATH, or provide explicit =HOST:PORT upstreams)",
                zt_bin
            )
        })?;

    Ok(Some(ZtTunnelGuard { child }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_domain_with_default_port() {
        let spec = parse_zt_service_spec("api.myorg.zt").unwrap();
        assert_eq!(spec.domain, "api.myorg.zt");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.upstream, None);
    }

    #[test]
    fn normalizes_uppercase_and_trailing_dot() {
        let spec = parse_zt_service_spec("API.MyOrg.ZT.").unwrap();
        assert_eq!(spec.domain, "api.myorg.zt");
        assert_eq!(spec.port, 443);
    }

    #[test]
    fn parses_domain_with_explicit_port() {
        let spec = parse_zt_service_spec("db.myorg.zt:5432").unwrap();
        assert_eq!(spec.domain, "db.myorg.zt");
        assert_eq!(spec.port, 5432);
        assert_eq!(spec.upstream, None);
    }

    #[test]
    fn parses_domain_port_and_prebound_upstream() {
        let spec = parse_zt_service_spec("api.myorg.zt:443=127.0.0.1:19000").unwrap();
        assert_eq!(spec.domain, "api.myorg.zt");
        assert_eq!(spec.port, 443);
        assert_eq!(spec.upstream, Some("127.0.0.1:19000".parse().unwrap()));

        // Omitting guest port before '=' defaults to 443
        let spec_default = parse_zt_service_spec("api.myorg.zt=127.0.0.1:19000").unwrap();
        assert_eq!(spec_default.domain, "api.myorg.zt");
        assert_eq!(spec_default.port, 443);
        assert_eq!(
            spec_default.upstream,
            Some("127.0.0.1:19000".parse().unwrap())
        );
    }

    #[test]
    fn rejects_malformed_service_specs() {
        for bad in [
            "",
            ":443",
            "api.myorg.zt:0",
            "api.myorg.zt:99999",
            "api.myorg.zt:abc",
            "api.myorg.zt=",
            "api.myorg.zt=not-a-socket-addr",
            "bad domain.zt",
            "api..myorg.zt",
            "http://api.myorg.zt",
        ] {
            assert!(
                parse_zt_service_spec(bad).is_err(),
                "expected '{}' to be rejected",
                bad
            );
        }
    }

    #[test]
    fn builds_zt_tunnel_proxy_args() {
        let plan = ZtPlan {
            identity: Some(PathBuf::from("/etc/hanzozt/agent.json")),
            controller: Some("https://zt-api.hanzo.ai".into()),
            token_command: Some("hanzo auth token".into()),
            services: vec![],
        };
        let managed = vec![
            ("api.myorg.zt".to_string(), 19001),
            ("db.myorg.zt".to_string(), 19002),
        ];
        let args = build_zt_tunnel_args(&plan, &managed, false);
        assert_eq!(
            args,
            vec![
                "tunnel",
                "proxy",
                "--cli-agent=false",
                "--identity",
                "/etc/hanzozt/agent.json",
                "--controller",
                "https://zt-api.hanzo.ai",
                "--token-command",
                "hanzo auth token",
                "api.myorg.zt:19001",
                "db.myorg.zt:19002",
            ]
        );
    }

    #[test]
    fn prebound_services_populate_proxy_without_spawning_zt() {
        let plan = ZtPlan {
            services: vec![
                parse_zt_service_spec("api.myorg.zt:443=127.0.0.1:19001").unwrap(),
                parse_zt_service_spec("api.myorg.zt:8443=127.0.0.1:19002").unwrap(),
                parse_zt_service_spec("db.myorg.zt:5432=127.0.0.1:19003").unwrap(),
            ],
            ..Default::default()
        };
        let mut proxy = ProxyConfig::default();
        proxy.zero_trust.enabled = true;

        let guard = start_tunnels(&plan, &mut proxy, false).unwrap();
        assert!(guard.is_none());
        assert_eq!(proxy.zero_trust.services.len(), 3);
        // Same domain shares a synthetic VIP across ports
        assert_eq!(
            proxy.zero_trust.services[0].vip,
            Ipv4Addr::new(100, 64, 10, 1)
        );
        assert_eq!(
            proxy.zero_trust.services[1].vip,
            Ipv4Addr::new(100, 64, 10, 1)
        );
        assert_eq!(proxy.zero_trust.services[1].port, 8443);
        // Distinct domain gets next VIP
        assert_eq!(
            proxy.zero_trust.services[2].vip,
            Ipv4Addr::new(100, 64, 10, 2)
        );
        assert_eq!(proxy.zero_trust.services[2].port, 5432);
    }
}
