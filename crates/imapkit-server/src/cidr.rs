//! Networks written as CIDR blocks, read and matched with `std` alone.
//!
//! An IPv4 block holds IPv4 peers and an IPv6 block IPv6 peers; an IPv4-mapped IPv6 peer is the IPv4 peer it holds,
//! as everywhere in this crate. A block written as an IPv4-mapped address (`::ffff:192.0.2.0/120`) is the IPv4 block
//! it holds (`192.0.2.0/24`), and one with a prefix shorter than the 96 bits of the mapping is refused as unclear.
//! Bits of the address past the prefix are dropped, so `192.0.2.77/24` is `192.0.2.0/24`.

use std::net::IpAddr;

/// Most blocks in one list.
pub(crate) const MAX_NETWORKS: usize = 64;

/// One block of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cidr {
    v4: bool,
    /// The network, as the low 32 bits for IPv4, with the host bits clear.
    bits: u128,
    prefix: u8,
}

impl Cidr {
    fn mask(v4: bool, prefix: u8) -> u128 {
        let width = if v4 { 32 } else { 128 };
        let all = if v4 { u128::from(u32::MAX) } else { u128::MAX };
        if prefix == 0 {
            0
        } else {
            all & (all << (width - u32::from(prefix)))
        }
    }

    fn of(address: IpAddr) -> (bool, u128) {
        match address.to_canonical() {
            IpAddr::V4(a) => (true, u128::from(a.to_bits())),
            IpAddr::V6(a) => (false, a.to_bits()),
        }
    }

    /// One block, `address` alone (a host) or `address/prefix`. The text is never quoted in an error.
    pub(crate) fn parse(text: &str) -> Result<Self, &'static str> {
        let (host, prefix) = match text.split_once('/') {
            Some((host, prefix)) => (host, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = host.parse().map_err(|_| "not an address")?;
        let (v4, bits) = Self::of(address);
        let mapped = matches!(address, IpAddr::V6(_)) && v4;
        let prefix = match prefix {
            None => {
                if v4 {
                    32
                } else {
                    128
                }
            }
            Some(p) => {
                // Digits only: no sign, no space, no more than three of them.
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("a prefix length that is not a number");
                }
                let n: u8 = p
                    .parse()
                    .map_err(|_| "a prefix length longer than the address")?;
                // A mapped address is written with the 96 bits of the mapping counted in.
                let n = if mapped {
                    n.checked_sub(96)
                        .ok_or("a prefix shorter than the 96 bits of an IPv4-mapped address")?
                } else {
                    n
                };
                if n > if v4 { 32 } else { 128 } {
                    return Err("a prefix length longer than the address");
                }
                n
            }
        };
        Ok(Self {
            v4,
            bits: bits & Self::mask(v4, prefix),
            prefix,
        })
    }

    /// Whether `address` is in the block.
    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        let (v4, bits) = Self::of(address);
        v4 == self.v4 && bits & Self::mask(v4, self.prefix) == self.bits
    }
}

/// A list of blocks separated by commas, white space or both. An empty list is an error: the setting is left out
/// instead.
pub(crate) fn parse_list(text: &str) -> Result<Vec<Cidr>, &'static str> {
    let mut list = Vec::new();
    for item in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        if list.len() >= MAX_NETWORKS {
            return Err("too many networks");
        }
        list.push(Cidr::parse(item)?);
    }
    if list.is_empty() {
        return Err("no network");
    }
    Ok(list)
}

/// Whether any block of `list` holds `address`.
pub(crate) fn any_contains(list: &[Cidr], address: IpAddr) -> bool {
    list.iter().any(|c| c.contains(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    #[test]
    fn a_block_holds_its_addresses_and_no_others() {
        let block = net("192.0.2.0/24");
        assert!(block.contains(ip("192.0.2.0")) && block.contains(ip("192.0.2.255")));
        assert!(!block.contains(ip("192.0.3.0")) && !block.contains(ip("192.0.1.255")));
        // Bits past the prefix are dropped.
        assert_eq!(net("192.0.2.77/24"), block);
        let v6 = net("2001:db8::/32");
        assert!(v6.contains(ip("2001:db8:ffff::1")) && !v6.contains(ip("2001:db9::")));
        // The families are apart: no IPv4 block holds an IPv6 peer, and an IPv6 /0 holds no IPv4 peer.
        assert!(!block.contains(ip("2001:db8::1")) && !v6.contains(ip("192.0.2.1")));
        assert!(!net("::/0").contains(ip("192.0.2.1")));
        assert!(!net("0.0.0.0/0").contains(ip("::1")));
    }

    #[test]
    fn the_ends_of_the_prefix_range() {
        let all = net("0.0.0.0/0");
        assert!(all.contains(ip("255.255.255.255")) && all.contains(ip("0.0.0.0")));
        assert!(net("::/0").contains(ip("2001:db8::1")));
        // /0 drops every bit of the address, so the address written is no matter.
        assert_eq!(net("10.1.2.3/0"), all);
        let host = net("192.0.2.5/32");
        assert!(host.contains(ip("192.0.2.5")) && !host.contains(ip("192.0.2.4")));
        assert!(!host.contains(ip("192.0.2.6")));
        let host6 = net("2001:db8::5/128");
        assert!(host6.contains(ip("2001:db8::5")) && !host6.contains(ip("2001:db8::4")));
        assert!(!host6.contains(ip("2001:db8::6")));
        // No prefix is a host.
        assert_eq!(net("192.0.2.5"), host);
        assert_eq!(net("2001:db8::5"), host6);
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_ipv4_address_it_holds() {
        // A mapped peer is in an IPv4 block, and a mapped block is an IPv4 block.
        assert!(net("192.0.2.0/24").contains(ip("::ffff:192.0.2.7")));
        assert_eq!(net("::ffff:192.0.2.0/120"), net("192.0.2.0/24"));
        assert!(net("::ffff:192.0.2.0/120").contains(ip("192.0.2.200")));
        assert_eq!(net("::ffff:192.0.2.5"), net("192.0.2.5/32"));
        assert!(net("::ffff:0.0.0.0/96").contains(ip("203.0.113.9")));
        // Shorter than the mapping is neither an IPv4 nor a clear IPv6 block.
        assert!(Cidr::parse("::ffff:192.0.2.0/95").is_err());
        assert!(Cidr::parse("::ffff:192.0.2.0/64").is_err());
        assert!(Cidr::parse("::ffff:192.0.2.0/129").is_err());
    }

    #[test]
    fn malformed_blocks_are_refused_without_quoting_them() {
        for bad in [
            "",
            "/24",
            "192.0.2.0/",
            "192.0.2.0/33",
            "192.0.2.0/-1",
            "192.0.2.0/+8",
            "192.0.2.0/ 8",
            "192.0.2.0/8/8",
            "192.0.2.0/0x8",
            "192.0.2.0/0008",
            "192.0.2.0/999",
            "192.0.2.0/256",
            "2001:db8::/129",
            "256.0.0.1",
            "192.0.2",
            "192.0.2.0.1/8",
            "example.org",
            "2001:db8::g/64",
            "[2001:db8::]/32",
            "192.0.2.0:25",
        ] {
            let error = Cidr::parse(bad).unwrap_err();
            assert!(
                !error.contains("192") && !error.contains("example"),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_list_is_separated_by_commas_or_white_space() {
        let list = parse_list("192.0.2.0/24,2001:db8::/32  10.0.0.1 ,\t::1").unwrap();
        assert_eq!(list.len(), 4);
        assert!(any_contains(&list, ip("10.0.0.1")) && any_contains(&list, ip("::1")));
        assert!(!any_contains(&list, ip("10.0.0.2")));
        assert!(!any_contains(&[], ip("10.0.0.1")));
        assert_eq!(parse_list(" , ,").unwrap_err(), "no network");
        assert!(parse_list("192.0.2.0/24 nonsense").is_err());
        // One bad entry is the whole list's error, and the list is bounded.
        let many = vec!["192.0.2.1"; MAX_NETWORKS + 1].join(" ");
        assert_eq!(parse_list(&many).unwrap_err(), "too many networks");
        assert!(parse_list(&many[.."192.0.2.1 ".len() * MAX_NETWORKS]).is_ok());
    }
}
