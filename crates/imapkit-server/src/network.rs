//! Networks written as CIDR blocks, read and matched with `std` alone: the value of `trusted-networks`.
//!
//! An IPv4 network holds IPv4 peers and an IPv6 network IPv6 peers; an IPv4-mapped IPv6 peer is the IPv4 peer it
//! holds, as everywhere in this crate. A network written as an IPv4-mapped address (`::ffff:192.0.2.0/120`) is the
//! IPv4 network it holds (`192.0.2.0/24`), and one with a prefix shorter than the 96 bits of the mapping is refused as
//! unclear.
//!
//! The rules are strict, because a network that is wider than the operator meant trusts strangers:
//!
//! * Bits of the address past the prefix must be zero, so that a typo such as `192.168.1.5/16` is an error and not a
//!   wider network than was meant (and not a narrower one, whichever was meant).
//! * A prefix of 0, which would be every address, is refused: the guard would not guard, and there is no use of it
//!   that a list of real networks does not say better.
//! * The prefix is digits only, at most three of them; no sign, no space, no hexadecimal, no zone, no port.
//! * The list is not empty and holds at most [`MAX_NETWORKS`] networks.
//!
//! No value of the file is quoted in an error.

use std::net::IpAddr;
use std::str::FromStr;

/// Most networks in one list.
pub(crate) const MAX_NETWORKS: usize = 64;

/// A network of IP addresses, as `trusted-networks` names them: an address, a slash and a prefix length, or an
/// address alone for that one host.
///
/// An IPv4 peer, and an IPv6 peer that holds one (`::ffff:a.b.c.d`), is matched against IPv4 networks; any other
/// IPv6 peer against IPv6 networks. Bits of the address past the prefix must be zero, and a prefix of 0 is refused
/// (see the module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// Whether `peer` is in the network.
    #[must_use]
    pub fn contains(&self, peer: IpAddr) -> bool {
        match (self.address, peer.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(peer)) => {
                mask32(self.prefix) & peer.to_bits() == network.to_bits()
            }
            (IpAddr::V6(network), IpAddr::V6(peer)) => {
                mask128(self.prefix) & peer.to_bits() == network.to_bits()
            }
            _ => false,
        }
    }
}

/// The top `prefix` bits of 32.
fn mask32(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0)
}

/// The top `prefix` bits of 128.
fn mask128(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix.min(128)))
        .unwrap_or(0)
}

/// A prefix length: one to three digits, no more than `width`.
fn prefix_length(text: &str, width: u8) -> Result<u8, &'static str> {
    const BAD: &str = "trusted-networks: a prefix length out of range, or not a number";
    if text.is_empty() || text.len() > 3 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    text.parse().ok().filter(|n| *n <= width).ok_or(BAD)
}

impl FromStr for Network {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| "trusted-networks: not an address or an address/prefix")?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(prefix) => prefix_length(prefix, width)?,
        };
        // `::ffff:a.b.c.d/n`, n of 96 or more, is the IPv4 network, which is what a peer of it is matched as.
        let (address, prefix) = match address {
            IpAddr::V6(v6) if prefix >= 96 && v6.to_ipv4_mapped().is_some() => {
                (v6.to_canonical(), prefix - 96)
            }
            _ => (address, prefix),
        };
        if prefix == 0 {
            return Err("trusted-networks: a prefix of 0 would trust every address");
        }
        let host_bits_are_zero = match address {
            IpAddr::V4(a) => a.to_bits() & !mask32(prefix) == 0,
            IpAddr::V6(a) => a.to_bits() & !mask128(prefix) == 0,
        };
        if !host_bits_are_zero {
            return Err("trusted-networks: bits set past the prefix length");
        }
        Ok(Self { address, prefix })
    }
}

/// The value of `trusted-networks`: networks separated by white space or commas. An empty list is an error: the
/// setting is left out instead.
pub(crate) fn parse_list(value: &str) -> Result<Vec<Network>, &'static str> {
    let mut list = Vec::new();
    for item in value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|item| !item.is_empty())
    {
        if list.len() >= MAX_NETWORKS {
            return Err("trusted-networks: too many networks");
        }
        list.push(item.parse()?);
    }
    if list.is_empty() {
        return Err("trusted-networks: no network given");
    }
    Ok(list)
}

/// Whether any network of `list` holds `peer`.
pub(crate) fn any_contains(list: &[Network], peer: IpAddr) -> bool {
    list.iter().any(|network| network.contains(peer))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> Network {
        text.parse().unwrap()
    }

    #[test]
    fn a_network_holds_the_addresses_of_its_prefix_and_of_its_family() {
        let v4 = net("10.1.0.0/16");
        assert!(v4.contains(ip("10.1.0.0")) && v4.contains(ip("10.1.255.255")));
        assert!(!v4.contains(ip("10.2.0.0")) && !v4.contains(ip("10.0.255.255")));
        // An IPv4 peer that arrives as IPv6 is the IPv4 peer.
        assert!(v4.contains(ip("::ffff:10.1.2.3")));
        assert!(!v4.contains(ip("::ffff:10.2.2.3")));
        let host = net("192.0.2.7");
        assert!(host.contains(ip("192.0.2.7")) && !host.contains(ip("192.0.2.8")));
        let v6 = net("2001:db8:1::/48");
        assert!(v6.contains(ip("2001:db8:1:ffff::1")) && !v6.contains(ip("2001:db8:2::1")));
        // The families are apart.
        assert!(!v6.contains(ip("10.1.0.1")) && !v4.contains(ip("2001:db8:1::1")));
        assert!(net("::1").contains(ip("::1")) && !net("::1").contains(ip("::2")));
        // The ends of the range: the shortest prefix there is, and a host.
        assert!(net("0.0.0.0/1").contains(ip("127.0.0.1")));
        assert!(!net("0.0.0.0/1").contains(ip("128.0.0.1")));
        assert!(net("::/1").contains(ip("::1")) && !net("::/1").contains(ip("8000::")));
        let host6 = net("2001:db8::5/128");
        assert!(host6.contains(ip("2001:db8::5")) && !host6.contains(ip("2001:db8::4")));
        assert_eq!(net("192.0.2.5"), net("192.0.2.5/32"));
        assert_eq!(net("2001:db8::5"), host6);
    }

    #[test]
    fn an_ipv4_mapped_network_is_the_ipv4_network_it_holds() {
        let mapped = net("::ffff:10.0.0.0/104");
        assert!(mapped.contains(ip("10.9.9.9")) && !mapped.contains(ip("11.0.0.1")));
        assert!(mapped.contains(ip("::ffff:10.9.9.9")));
        assert_eq!(mapped, net("10.0.0.0/8"));
        assert_eq!(net("::ffff:192.0.2.5"), net("192.0.2.5/32"));
        // Shorter than the mapping is neither an IPv4 nor a clear IPv6 network.
        for bad in [
            "::ffff:10.0.0.0/95",
            "::ffff:10.0.0.0/64",
            "::ffff:10.0.0.0/129",
        ] {
            assert!(bad.parse::<Network>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_network_is_read_strictly_and_never_quoted() {
        for bad in [
            "",
            "/8",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/ 8",
            "10.0.0.0/0x8",
            "10.0.0.0/0008",
            "10.0.0.0/999",
            "10.0.0.0/256",
            "10.0.0.0/33",
            "10.0.0.0/0",
            "10.0.0.0/8/8",
            "::/0",
            "::/129",
            "2001:db8::/129",
            "10.0.0.1/8",
            "2001:db8::1/32",
            "10.0.0/8",
            "10.0.0.0.1/8",
            "256.0.0.1",
            "fe80::1%eth0",
            "[2001:db8::]/32",
            "10.0.0.0:25",
            "example.org",
            "a.b.c.d",
            "::ffff:0.0.0.0/96",
        ] {
            let error = bad.parse::<Network>().unwrap_err();
            assert!(error.starts_with("trusted-networks: "), "{bad:?}");
            assert!(
                !error.contains("10.0") && !error.contains("example"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_list_is_separated_by_commas_or_white_space_and_bounded() {
        let list = parse_list("10.0.0.0/8,\t192.0.2.1  ,::1 2001:db8::/32").unwrap();
        assert_eq!(list.len(), 4);
        assert!(any_contains(&list, ip("10.1.1.1")) && any_contains(&list, ip("::1")));
        assert!(!any_contains(&list, ip("192.0.2.2")));
        assert!(!any_contains(&[], ip("10.0.0.1")));
        assert_eq!(
            parse_list(" , ").unwrap_err(),
            "trusted-networks: no network given"
        );
        assert!(parse_list("10.0.0.0/8 nonsense").is_err());
        let many = vec!["192.0.2.1"; MAX_NETWORKS + 1].join(" ");
        assert_eq!(
            parse_list(&many).unwrap_err(),
            "trusted-networks: too many networks"
        );
        assert_eq!(
            parse_list(&many[.."192.0.2.1 ".len() * MAX_NETWORKS])
                .unwrap()
                .len(),
            MAX_NETWORKS
        );
    }
}
