//! The static network a guest is told to bring up, carried on its kernel
//! command line as `hanzo.net=A.B.C.D/N,GW[,DNS]`.
//!
//! The host builds the argument from a validated [`Net`] and the guest parses
//! it back through the same constructor, so an address one side would refuse
//! the other never sees. A guest that finds the argument and cannot read it
//! leaves its NIC unconfigured: the proxy address is for guests that were
//! never given one.

use std::net::Ipv4Addr;

/// The command-line parameter that carries a [`Net`].
pub const PARAM: &str = "hanzo.net";

/// A guest's static IPv4 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub gw: Ipv4Addr,
    pub dns: Option<Ipv4Addr>,
}

/// An address a guest can be given, or told to send to: not this host, not a
/// loopback, not a group, not the broadcast address.
fn usable(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast())
}

impl Net {
    pub fn new(
        addr: Ipv4Addr,
        prefix: u8,
        gw: Ipv4Addr,
        dns: Option<Ipv4Addr>,
    ) -> Result<Net, String> {
        if !(1..=32).contains(&prefix) {
            return Err(format!("prefix length /{prefix} is not between /1 and /32"));
        }
        if !usable(addr) {
            return Err(format!("{addr} cannot be a guest address"));
        }
        if !usable(gw) || gw == addr {
            return Err(format!("{gw} cannot be this guest's gateway"));
        }
        if prefix <= 30 {
            // A subnet's first and last addresses name the subnet, not a host.
            let hosts = u32::MAX >> prefix;
            let edge = |ip: Ipv4Addr| {
                let host = u32::from(ip) & hosts;
                host == 0 || host == hosts
            };
            if edge(addr) {
                return Err(format!(
                    "{addr}/{prefix} is the network or broadcast address"
                ));
            }
            let same_subnet = (u32::from(addr) ^ u32::from(gw)) & !hosts == 0;
            if same_subnet && edge(gw) {
                return Err(format!(
                    "{gw} is the network or broadcast address of {addr}/{prefix}, not a gateway"
                ));
            }
        }
        if let Some(dns) = dns {
            if !usable(dns) {
                return Err(format!("{dns} cannot be this guest's resolver"));
            }
        }
        Ok(Net {
            addr,
            prefix,
            gw,
            dns,
        })
    }

    /// A prefix length as written: one or two digits and no sign or leading
    /// zero, so that one value has one spelling.
    pub fn prefix(text: &str) -> Result<u8, String> {
        let plain = !text.is_empty()
            && text.len() <= 2
            && text.bytes().all(|b| b.is_ascii_digit())
            && !text.starts_with('0');
        match text.parse() {
            Ok(prefix) if plain => Ok(prefix),
            _ => Err("the prefix length is not a number".to_string()),
        }
    }

    /// Whether the gateway is reachable without a route of its own.
    pub fn on_link(&self) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix))
            .unwrap_or(0);
        u32::from(self.addr) & mask == u32::from(self.gw) & mask
    }

    /// The command-line argument that tells a guest this configuration.
    pub fn arg(&self) -> String {
        let mut arg = format!("{PARAM}={}/{},{}", self.addr, self.prefix, self.gw);
        if let Some(dns) = self.dns {
            arg.push_str(&format!(",{dns}"));
        }
        arg
    }

    /// The configuration `cmdline` carries. `Ok(None)` when it names none;
    /// `Err` when it names one that cannot be read, or names two.
    pub fn from_cmdline(cmdline: &str) -> Result<Option<Net>, String> {
        let mut found = None;
        for word in cmdline.split_whitespace() {
            let value = match word.split_once('=') {
                Some((PARAM, value)) => value,
                None if word == PARAM => "",
                _ => continue,
            };
            if found.replace(parse(value)?).is_some() {
                return Err(format!("{PARAM} is given more than once"));
            }
        }
        Ok(found)
    }
}

fn parse(value: &str) -> Result<Net, String> {
    let bad = |what: &str| format!("{PARAM}={value}: {what}");
    let mut parts = value.split(',');
    let (addr, prefix) = parts
        .next()
        .and_then(|cidr| cidr.split_once('/'))
        .ok_or_else(|| bad("expected A.B.C.D/N,GW[,DNS]"))?;
    let addr = addr.parse().map_err(|_| bad("the address is not IPv4"))?;
    let prefix = Net::prefix(prefix).map_err(|e| bad(&e))?;
    let gw = parts
        .next()
        .ok_or_else(|| bad("the gateway is missing"))?
        .parse()
        .map_err(|_| bad("the gateway is not IPv4"))?;
    let dns = parts
        .next()
        .map(|dns| dns.parse().map_err(|_| bad("the resolver is not IPv4")))
        .transpose()?;
    if parts.next().is_some() {
        return Err(bad("more than three fields"));
    }
    Net::new(addr, prefix, gw, dns).map_err(|e| bad(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn net(addr: &str, prefix: u8, gw: &str, dns: Option<&str>) -> Net {
        Net::new(ip(addr), prefix, ip(gw), dns.map(ip)).unwrap()
    }

    #[test]
    fn the_argument_names_address_gateway_and_resolver() {
        let n = net("192.168.1.50", 24, "192.168.1.1", Some("192.168.1.2"));
        assert_eq!(n.arg(), "hanzo.net=192.168.1.50/24,192.168.1.1,192.168.1.2");
        assert_eq!(
            net("10.1.2.3", 16, "10.1.0.1", None).arg(),
            "hanzo.net=10.1.2.3/16,10.1.0.1"
        );
    }

    #[test]
    fn what_the_host_writes_the_guest_reads_back() {
        for n in [
            net("192.168.1.50", 24, "192.168.1.1", Some("192.168.1.2")),
            net("10.1.2.3", 16, "10.1.0.1", None),
            net("203.0.113.9", 32, "198.51.100.1", Some("1.1.1.1")),
            net("10.0.0.2", 31, "10.0.0.3", None),
        ] {
            let cmdline = format!("root=/dev/vda rw quiet {} hanzo.token=ab", n.arg());
            assert_eq!(Net::from_cmdline(&cmdline), Ok(Some(n)), "{cmdline}");
        }
    }

    #[test]
    fn a_cmdline_without_the_parameter_names_no_network() {
        assert_eq!(Net::from_cmdline("root=/dev/vda rw quiet"), Ok(None));
        assert_eq!(Net::from_cmdline(""), Ok(None));
        // Other parameters that merely contain the name are not it.
        assert_eq!(
            Net::from_cmdline("x.hanzo.net=10.0.0.2/24,10.0.0.1 hanzo.network=1"),
            Ok(None)
        );
    }

    #[test]
    fn a_parameter_that_cannot_be_read_is_an_error_never_a_default() {
        for bad in [
            "hanzo.net",
            "hanzo.net=",
            "hanzo.net=10.0.0.5",
            "hanzo.net=10.0.0.5/24",
            "hanzo.net=10.0.0.5/24,",
            "hanzo.net=10.0.0.5/24,gw",
            "hanzo.net=10.0.0.5/x,10.0.0.1",
            "hanzo.net=10.0.0.5/33,10.0.0.1",
            "hanzo.net=10.0.0.5/0,10.0.0.1",
            "hanzo.net=10.0.0.5/+24,10.0.0.1",
            "hanzo.net=10.0.0.5/024,10.0.0.1",
            "hanzo.net=10.0.0.5/-1,10.0.0.1",
            "hanzo.net=10.0.0.5/ 24,10.0.0.1",
            "hanzo.net=10.0.0.5/00,10.0.0.1",
            "hanzo.net=10.0.0.5/24,10.0.0.0",
            "hanzo.net=10.0.0.5/24,10.0.0.255",
            "hanzo.net=10.0.0.500/24,10.0.0.1",
            "hanzo.net=fe80::1/64,fe80::2",
            "hanzo.net=10.0.0.5/24,10.0.0.1,",
            "hanzo.net=10.0.0.5/24,10.0.0.1,dns",
            "hanzo.net=10.0.0.5/24,10.0.0.1,10.0.0.2,10.0.0.3",
            "hanzo.net=10.0.0.5/24,10.0.0.5",
            "hanzo.net=10.0.0.0/24,10.0.0.1",
            "hanzo.net=10.0.0.255/24,10.0.0.1",
            "hanzo.net=0.0.0.0/24,10.0.0.1",
            "hanzo.net=127.0.0.1/8,127.0.0.2",
            "hanzo.net=224.0.0.1/24,10.0.0.1",
            "hanzo.net=10.0.0.5/24,0.0.0.0",
            "hanzo.net=10.0.0.5/24,255.255.255.255",
            "hanzo.net=10.0.0.5/24,10.0.0.1,127.0.0.1",
        ] {
            assert!(Net::from_cmdline(bad).is_err(), "{bad} was accepted");
        }
        let twice = "hanzo.net=10.0.0.5/24,10.0.0.1 hanzo.net=10.0.0.6/24,10.0.0.1";
        assert!(Net::from_cmdline(twice)
            .unwrap_err()
            .contains("more than once"));
    }

    #[test]
    fn prefixes_with_no_host_part_keep_their_addresses() {
        assert!(Net::new(ip("10.0.0.0"), 31, ip("10.0.0.1"), None).is_ok());
        assert!(Net::new(ip("10.0.0.7"), 32, ip("10.0.0.1"), None).is_ok());
        assert!(Net::new(ip("10.0.0.0"), 30, ip("10.0.0.1"), None).is_err());
        assert!(Net::new(ip("10.0.0.3"), 30, ip("10.0.0.1"), None).is_err());
        assert!(Net::new(ip("10.0.0.1"), 30, ip("10.0.0.2"), None).is_ok());
    }

    #[test]
    fn a_gateway_is_not_the_name_of_its_subnet() {
        assert!(Net::new(ip("10.0.0.5"), 24, ip("10.0.0.0"), None).is_err());
        assert!(Net::new(ip("10.0.0.5"), 24, ip("10.0.0.255"), None).is_err());
        assert!(Net::new(ip("10.0.0.5"), 16, ip("10.0.255.255"), None).is_err());
        // Interior addresses that end in .0 or .255 of a wider subnet are hosts.
        assert!(Net::new(ip("10.0.1.5"), 16, ip("10.0.1.0"), None).is_ok());
        assert!(Net::new(ip("10.0.0.5"), 16, ip("10.0.0.255"), None).is_ok());
        // Off the subnet, the gateway's host bits mean nothing here.
        assert!(Net::new(ip("10.0.0.5"), 24, ip("192.168.1.0"), None).is_ok());
        assert!(Net::new(ip("10.0.0.0"), 31, ip("10.0.0.1"), None).is_ok());
    }

    #[test]
    fn a_prefix_has_one_spelling() {
        for good in ["1", "8", "24", "32"] {
            assert_eq!(Net::prefix(good), Ok(good.parse().unwrap()));
        }
        for bad in [
            "",
            "+24",
            "-1",
            "024",
            "00",
            "0x18",
            "24 ",
            " 24",
            "100",
            "256",
            "\u{662}\u{664}",
        ] {
            assert!(Net::prefix(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_gateway_outside_the_subnet_is_not_on_link() {
        assert!(net("192.168.1.50", 24, "192.168.1.1", None).on_link());
        assert!(!net("203.0.113.9", 32, "198.51.100.1", None).on_link());
        assert!(!net("10.0.0.2", 24, "10.0.1.1", None).on_link());
        assert!(net("10.0.0.2", 16, "10.0.1.1", None).on_link());
    }
}
