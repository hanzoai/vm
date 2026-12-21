//! `--net tap=IFACE,mac=AA:BB:CC:DD:EE:FF,ip=A.B.C.D/N,gw=A.B.C.D[,dns=A.B.C.D]`
//!
//! The guest's only NIC is a pre-created TAP on the host's LAN, with the MAC
//! it is given and the address it is told to take. That is a different guest
//! from one behind the filtering proxy, so the two never combine: every flag
//! that configures the proxy, in the command line or in `vm.json`, is refused
//! next to it before anything starts.

use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};
use vm::Tap;
use vm_proto::net::Net;

use crate::cli::VmArgs;
use crate::config::Config;

/// The TAP `--net` or `vm.json` asks for, if either does.
pub(crate) fn resolve(vm: &VmArgs, cfg: &Config) -> Result<Option<Tap>> {
    let Some(spec) = vm.net.as_deref().or(cfg.net.as_deref()) else {
        return Ok(None);
    };
    let clashes = conflicts(vm, cfg);
    if !clashes.is_empty() {
        bail!(
            "--net puts the guest on a TAP of its own and cannot be combined with {}",
            clashes.join(", ")
        );
    }
    if cfg!(not(target_os = "linux")) {
        bail!("--net attaches a TAP and is supported on Linux hosts only");
    }
    parse(spec)
        .map(Some)
        .with_context(|| format!("invalid --net '{spec}'"))
}

/// What is asked for that only makes sense behind the proxy.
fn conflicts(vm: &VmArgs, cfg: &Config) -> Vec<&'static str> {
    let zt = cfg.zero_trust.as_ref();
    let asked = [
        ("--allow-net", vm.allow_net),
        ("--zt", vm.zt),
        ("--zt-identity", vm.zt_identity.is_some()),
        ("--zt-controller", vm.zt_controller.is_some()),
        ("--zt-token-command", vm.zt_token_command.is_some()),
        ("--zt-service", !vm.zt_service.is_empty()),
        ("--secret", !vm.secret.is_empty()),
        ("--allow-host", !vm.allow_host.is_empty()),
        ("--dns-resolver", vm.dns_resolver.is_some()),
        ("--expose-host", !vm.expose_host.is_empty()),
        ("vm.json allow_net", cfg.allow_net == Some(true)),
        (
            "vm.json secrets",
            cfg.secrets.as_ref().is_some_and(|s| !s.is_empty()),
        ),
        (
            "vm.json network.allow",
            cfg.network
                .as_ref()
                .and_then(|n| n.allow.as_ref())
                .is_some_and(|a| !a.is_empty()),
        ),
        (
            "vm.json expose_host",
            cfg.expose_host.as_ref().is_some_and(|e| !e.is_empty()),
        ),
        (
            "vm.json zero_trust",
            zt.is_some_and(|z| {
                z.enabled == Some(true)
                    || z.identity.is_some()
                    || z.controller.is_some()
                    || z.token_command.is_some()
                    || z.services.as_ref().is_some_and(|s| !s.is_empty())
            }),
        ),
    ];
    asked
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect()
}

/// Read `tap=IFACE,mac=...,ip=A.B.C.D/N,gw=...[,dns=...]`. Every key but
/// `dns` is required; none may repeat; an unknown key is an error.
pub(crate) fn parse(spec: &str) -> Result<Tap> {
    let (mut tap, mut mac, mut ip, mut gw, mut dns) = (None, None, None, None, None);
    for part in spec.split(',') {
        let (key, value) = part
            .split_once('=')
            .with_context(|| format!("'{part}' is not key=value"))?;
        let slot = match key {
            "tap" => &mut tap,
            "mac" => &mut mac,
            "ip" => &mut ip,
            "gw" => &mut gw,
            "dns" => &mut dns,
            _ => bail!("unknown key '{key}' (expected tap, mac, ip, gw, dns)"),
        };
        if slot.replace(value).is_some() {
            bail!("'{key}' is given more than once");
        }
    }
    let need =
        |value: Option<&str>, key: &str| value.with_context(|| format!("'{key}' is missing"));

    let iface = interface(need(tap, "tap")?)?;
    let mac = hardware(need(mac, "mac")?)?;
    let (addr, prefix) = need(ip, "ip")?
        .split_once('/')
        .context("'ip' is not A.B.C.D/N")?;
    let addr: Ipv4Addr = addr.parse().context("'ip' is not an IPv4 address")?;
    let prefix: u8 = prefix.parse().context("'ip' has no prefix length")?;
    let gw: Ipv4Addr = need(gw, "gw")?
        .parse()
        .context("'gw' is not an IPv4 address")?;
    let dns = dns
        .map(|d| {
            d.parse::<Ipv4Addr>()
                .context("'dns' is not an IPv4 address")
        })
        .transpose()?;
    let net = Net::new(addr, prefix, gw, dns).map_err(anyhow::Error::msg)?;
    Ok(Tap { iface, mac, net })
}

/// A name the kernel takes for an interface: at most 15 bytes of printable
/// ASCII, none of them `/`, `:` or a space, and not `.` or `..`.
fn interface(name: &str) -> Result<String> {
    let ok = !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':');
    if !ok {
        bail!(
            "'{name}' is not an interface name (1 to {} printable characters, no '/' or ':')",
            libc::IFNAMSIZ - 1
        );
    }
    Ok(name.to_string())
}

/// Six colon-separated hex octets naming a unicast address.
fn hardware(text: &str) -> Result<[u8; 6]> {
    let bad = || format!("'{text}' is not a MAC address (AA:BB:CC:DD:EE:FF)");
    let mut mac = [0u8; 6];
    let mut octets = text.split(':');
    for byte in &mut mac {
        let octet = octets.next().with_context(bad)?;
        if octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(bad());
        }
        *byte = u8::from_str_radix(octet, 16).with_context(bad)?;
    }
    if octets.next().is_some() {
        bail!(bad());
    }
    if mac[0] & 1 != 0 {
        bail!("'{text}' is a group address; a NIC needs a unicast one");
    }
    if mac == [0; 6] {
        bail!("'{text}' is the all-zero address");
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    const GOOD: &str = "tap=hvtap0,mac=02:aa:bb:cc:dd:ee,ip=10.1.2.3/24,gw=10.1.2.1";

    fn args(extra: &[&str]) -> VmArgs {
        let mut argv = vec!["hanzo-vm", "run"];
        argv.extend(extra);
        match crate::cli::Cli::try_parse_from(argv).unwrap().command {
            crate::cli::Commands::Run { vm, .. } => vm,
            _ => unreachable!(),
        }
    }

    fn refusal(spec: &str) -> String {
        format!("{:#}", parse(spec).err().expect(spec))
    }

    #[test]
    fn a_complete_spec_is_read_whole() {
        let tap = parse(&format!("{GOOD},dns=10.1.2.2")).unwrap();
        assert_eq!(tap.iface, "hvtap0");
        assert_eq!(tap.mac, [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        assert_eq!(tap.net.addr, Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(tap.net.prefix, 24);
        assert_eq!(tap.net.gw, Ipv4Addr::new(10, 1, 2, 1));
        assert_eq!(tap.net.dns, Some(Ipv4Addr::new(10, 1, 2, 2)));
        assert_eq!(parse(GOOD).unwrap().net.dns, None);
    }

    #[test]
    fn keys_may_come_in_any_order_and_upper_case_hex_is_a_mac() {
        let tap = parse("gw=10.0.0.1,ip=10.0.0.9/8,mac=02:AA:BB:CC:DD:EE,tap=x").unwrap();
        assert_eq!(tap.mac[1], 0xaa);
        assert_eq!(tap.iface, "x");
    }

    #[test]
    fn a_missing_key_is_named() {
        for key in ["tap", "mac", "ip", "gw"] {
            let spec = GOOD
                .split(',')
                .filter(|p| !p.starts_with(&format!("{key}=")))
                .collect::<Vec<_>>()
                .join(",");
            assert!(
                refusal(&spec).contains(&format!("'{key}' is missing")),
                "{key}"
            );
        }
    }

    #[test]
    fn unknown_repeated_and_malformed_parts_are_refused() {
        assert!(refusal(&format!("{GOOD},mtu=1500")).contains("unknown key 'mtu'"));
        assert!(refusal(&format!("{GOOD},gw=10.1.2.9")).contains("'gw' is given more than once"));
        assert!(refusal(&format!("{GOOD},")).contains("is not key=value"));
        assert!(refusal("").contains("is not key=value"));
        assert!(refusal("tap").contains("is not key=value"));
    }

    #[test]
    fn interface_names_are_what_the_kernel_takes() {
        for ok in ["hvtap0", "a", "123456789012345", "tap-0.1_x"] {
            assert_eq!(interface(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "1234567890123456",
            ".",
            "..",
            "a/b",
            "a:b",
            "a b",
            "a\tb",
            "tap\u{e9}",
        ] {
            assert!(interface(bad).is_err(), "{bad:?}");
        }
        assert!(refusal(&GOOD.replace("hvtap0", "a/b")).contains("not an interface name"));
    }

    #[test]
    fn a_mac_is_six_unicast_octets() {
        assert_eq!(hardware("02:00:00:00:00:01").unwrap(), [2, 0, 0, 0, 0, 1]);
        for bad in [
            "",
            "02:00:00:00:00",
            "02:00:00:00:00:01:02",
            "02-00-00-00-00-01",
            "2:0:0:0:0:1",
            "02:00:00:00:00:0g",
            "02:00:00:00:00:+1",
            "02:00:00:00:00:001",
        ] {
            assert!(
                hardware(bad).unwrap_err().to_string().contains("not a MAC"),
                "{bad:?}"
            );
        }
        assert!(hardware("01:00:5e:00:00:01")
            .unwrap_err()
            .to_string()
            .contains("group address"));
        assert!(hardware("ff:ff:ff:ff:ff:ff")
            .unwrap_err()
            .to_string()
            .contains("group address"));
        assert!(hardware("00:00:00:00:00:00")
            .unwrap_err()
            .to_string()
            .contains("all-zero"));
    }

    #[test]
    fn the_address_is_a_cidr_the_guest_can_take() {
        for (bad, why) in [
            ("ip=10.1.2.3,", "is not A.B.C.D/N"),
            ("ip=10.1.2.3/,", "no prefix length"),
            ("ip=10.1.2.3/x,", "no prefix length"),
            ("ip=10.1.2.3/33,", "prefix length /33"),
            ("ip=10.1.2.3/0,", "prefix length /0"),
            ("ip=10.1.2/24,", "not an IPv4 address"),
            ("ip=fe80::1/64,", "not an IPv4 address"),
            ("ip=10.1.2.0/24,", "network or broadcast"),
            ("ip=10.1.2.255/24,", "network or broadcast"),
            ("ip=0.0.0.0/24,", "cannot be a guest address"),
            ("ip=127.0.0.1/8,", "cannot be a guest address"),
            ("ip=224.0.0.5/24,", "cannot be a guest address"),
        ] {
            let spec = GOOD.replace("ip=10.1.2.3/24,", bad);
            assert!(refusal(&spec).contains(why), "{bad}: {}", refusal(&spec));
        }
        assert!(refusal(&GOOD.replace("gw=10.1.2.1", "gw=10.1.2.3")).contains("gateway"));
        assert!(refusal(&GOOD.replace("gw=10.1.2.1", "gw=nope")).contains("'gw' is not"));
        assert!(refusal(&format!("{GOOD},dns=nope")).contains("'dns' is not"));
        assert!(refusal(&format!("{GOOD},dns=0.0.0.0")).contains("resolver"));
    }

    #[test]
    fn a_gateway_off_the_subnet_is_allowed() {
        let tap = parse(&GOOD.replace("gw=10.1.2.1", "gw=192.168.0.1")).unwrap();
        assert!(!tap.net.on_link());
    }

    #[test]
    fn net_alone_resolves_on_linux_and_nothing_without_it() {
        let cfg = Config::default();
        assert!(resolve(&args(&[]), &cfg).unwrap().is_none());
        if cfg!(target_os = "linux") {
            let tap = resolve(&args(&["--net", GOOD]), &cfg).unwrap().unwrap();
            assert_eq!(tap.iface, "hvtap0");
        }
    }

    #[test]
    fn vm_json_net_is_read_and_the_flag_wins() {
        let cfg = Config {
            net: Some(GOOD.to_string()),
            ..Config::default()
        };
        if cfg!(target_os = "linux") {
            assert_eq!(resolve(&args(&[]), &cfg).unwrap().unwrap().iface, "hvtap0");
            let other = GOOD.replace("hvtap0", "hvtap1");
            let tap = resolve(&args(&["--net", &other]), &cfg).unwrap().unwrap();
            assert_eq!(tap.iface, "hvtap1");
        }
    }

    #[test]
    fn a_bad_spec_names_the_flag_in_its_error() {
        let err = resolve(&args(&["--net", "tap=x"]), &Config::default())
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("invalid --net 'tap=x'"),
            "{err:#}"
        );
    }

    /// Every way the proxy can be asked for is refused beside a TAP, whether
    /// from the command line or from `vm.json`, and the error names it.
    #[test]
    fn every_proxy_flag_is_refused_beside_net() {
        let flagged: &[(&[&str], &str)] = &[
            (&["--allow-net"], "--allow-net"),
            (&["--zt"], "--zt"),
            (&["--zt-identity", "/id.json"], "--zt-identity"),
            (&["--zt-controller", "https://zt"], "--zt-controller"),
            (&["--zt-token-command", "tok"], "--zt-token-command"),
            (&["--zt-service", "a.zt"], "--zt-service"),
            (&["--secret", "K=E@h.example"], "--secret"),
            (&["--allow-host", "h.example"], "--allow-host"),
            (&["--dns-resolver", "1.1.1.1"], "--dns-resolver"),
            (&["--expose-host", "3000"], "--expose-host"),
        ];
        for (flag, name) in flagged {
            let mut argv = vec!["--net", GOOD];
            argv.extend(*flag);
            let err = resolve(&args(&argv), &Config::default())
                .err()
                .unwrap_or_else(|| panic!("{name} was accepted"));
            let err = format!("{err:#}");
            assert!(
                err.contains(name) && err.contains("cannot be combined"),
                "{err}"
            );
        }
    }

    #[test]
    fn every_proxy_setting_in_vm_json_is_refused_beside_net() {
        let configs = [
            ("vm.json allow_net", r#"{"allow_net": true}"#),
            (
                "vm.json secrets",
                r#"{"secrets": {"K": {"from": "E", "hosts": ["h.example"]}}}"#,
            ),
            (
                "vm.json network.allow",
                r#"{"network": {"allow": ["h.example"]}}"#,
            ),
            ("vm.json expose_host", r#"{"expose_host": ["3000"]}"#),
            ("vm.json zero_trust", r#"{"zero_trust": {"enabled": true}}"#),
            (
                "vm.json zero_trust",
                r#"{"zero_trust": {"services": ["a.zt"]}}"#,
            ),
            (
                "vm.json zero_trust",
                r#"{"zero_trust": {"identity": "/id.json"}}"#,
            ),
        ];
        for (name, json) in configs {
            let cfg: Config = serde_json::from_str(json).unwrap();
            let err = resolve(&args(&["--net", GOOD]), &cfg)
                .err()
                .unwrap_or_else(|| panic!("{json} was accepted"));
            assert!(format!("{err:#}").contains(name), "{json}: {err:#}");
            // The same refusal when the TAP itself comes from vm.json.
            let cfg = Config {
                net: Some(GOOD.to_string()),
                ..cfg
            };
            assert!(resolve(&args(&[]), &cfg).is_err(), "{json}");
        }
    }

    #[test]
    fn settings_that_ask_for_nothing_are_not_conflicts() {
        let cfg: Config = serde_json::from_str(
            r#"{"allow_net": false, "secrets": {}, "network": {"allow": []},
                "expose_host": [], "zero_trust": {"enabled": false},
                "cpus": 2, "ports": ["8080:80"]}"#,
        )
        .unwrap();
        assert!(conflicts(&args(&["--net", GOOD, "-p", "9000:90"]), &cfg).is_empty());
    }
}
