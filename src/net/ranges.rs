//! Address ranges and classification.
//!
//! "Home network" is everything that stays on the local link or private
//! network; "Internet" is the exact complement of those ranges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where an address lives, from the user's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    ThisPc,
    HomeNetwork,
    Internet,
}

impl Scope {
    /// Human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Scope::ThisPc => "This PC",
            Scope::HomeNetwork => "Home network",
            Scope::Internet => "Internet",
        }
    }
}

const fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

/// Non-Internet IPv4 ranges, inclusive.
const HOME_V4: [(u32, u32); 8] = [
    (v4(0, 0, 0, 0), v4(0, 255, 255, 255)), // 0.0.0.0/8 ("this network", non-routable)
    (v4(10, 0, 0, 0), v4(10, 255, 255, 255)), // 10.0.0.0/8
    (v4(127, 0, 0, 0), v4(127, 255, 255, 255)), // 127.0.0.0/8
    (v4(169, 254, 0, 0), v4(169, 254, 255, 255)), // 169.254.0.0/16
    (v4(172, 16, 0, 0), v4(172, 31, 255, 255)), // 172.16.0.0/12
    (v4(192, 168, 0, 0), v4(192, 168, 255, 255)), // 192.168.0.0/16
    (v4(224, 0, 0, 0), v4(239, 255, 255, 255)), // 224.0.0.0/4
    (v4(255, 255, 255, 255), v4(255, 255, 255, 255)), // 255.255.255.255/32
];

const fn v6_prefix(first: u16, len: u32) -> (u128, u128) {
    let start = (first as u128) << 112;
    let host_bits = 128 - len;
    (start, start | ((1u128 << host_bits) - 1))
}

/// Non-Internet IPv6 ranges, inclusive.
const HOME_V6: [(u128, u128); 5] = [
    (0, 0),                // ::/128
    (1, 1),                // ::1/128
    v6_prefix(0xfc00, 7),  // fc00::/7
    v6_prefix(0xfe80, 10), // fe80::/10
    v6_prefix(0xff00, 8),  // ff00::/8
];

fn in_any<T: PartialOrd + Copy>(ranges: &[(T, T)], x: T) -> bool {
    ranges.iter().any(|&(s, e)| s <= x && x <= e)
}

/// Classifies an address. IPv4-mapped IPv6 addresses are treated as IPv4.
pub fn classify(ip: IpAddr) -> Scope {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return Scope::ThisPc;
    }
    let home = match ip {
        IpAddr::V4(a) => in_any(&HOME_V4, u32::from(a)),
        IpAddr::V6(a) => in_any(&HOME_V6, u128::from(a)),
    };
    if home {
        Scope::HomeNetwork
    } else {
        Scope::Internet
    }
}

/// Complement of `home` within `0..=max`; `home` must be non-overlapping and sorted.
fn complement(home: &[(u128, u128)], max: u128) -> Vec<(u128, u128)> {
    let mut sorted = home.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (s, e) in sorted {
        match merged.last_mut() {
            Some(last) if last.1 == u128::MAX || s <= last.1 + 1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    let mut out = Vec::new();
    let mut cursor = 0u128;
    for (s, e) in merged {
        if s > cursor {
            out.push((cursor, s - 1));
        }
        if e >= max {
            return out;
        }
        cursor = e + 1;
    }
    out.push((cursor, max));
    out
}

/// Inclusive address ranges that make up "the Internet": the exact
/// complement of the home ranges. Sorted, IPv4 first.
pub fn internet_ranges() -> Vec<(IpAddr, IpAddr)> {
    let h4: Vec<(u128, u128)> = HOME_V4
        .iter()
        .map(|&(s, e)| (s as u128, e as u128))
        .collect();
    let mut out: Vec<(IpAddr, IpAddr)> = complement(&h4, u32::MAX as u128)
        .into_iter()
        .map(|(s, e)| {
            (
                IpAddr::V4(Ipv4Addr::from(s as u32)),
                IpAddr::V4(Ipv4Addr::from(e as u32)),
            )
        })
        .collect();
    out.extend(
        complement(&HOME_V6, u128::MAX)
            .into_iter()
            .map(|(s, e)| (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(e)))),
    );
    out
}

/// Internet ranges in Windows Firewall `RemoteAddresses` syntax (`a-b,c-d`).
pub fn internet_remote_addresses() -> String {
    internet_ranges()
        .iter()
        .map(|(a, b)| format!("{a}-{b}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classify_examples() {
        let cases = [
            ("192.168.1.20", Scope::HomeNetwork),
            ("10.1.2.3", Scope::HomeNetwork),
            ("172.31.255.255", Scope::HomeNetwork),
            ("172.32.0.1", Scope::Internet),
            ("169.254.9.9", Scope::HomeNetwork),
            ("239.255.255.250", Scope::HomeNetwork),
            ("127.0.0.1", Scope::ThisPc),
            ("8.8.8.8", Scope::Internet),
            ("100.64.0.1", Scope::Internet),
            ("fe80::1", Scope::HomeNetwork),
            ("fd00::5", Scope::HomeNetwork),
            ("ff02::fb", Scope::HomeNetwork),
            ("::1", Scope::ThisPc),
            ("2001:4860::8888", Scope::Internet),
            ("::ffff:192.168.0.1", Scope::HomeNetwork),
        ];
        for (addr, want) in cases {
            assert_eq!(classify(ip(addr)), want, "{addr}");
        }
    }

    #[test]
    fn labels() {
        assert_eq!(Scope::ThisPc.label(), "This PC");
        assert_eq!(Scope::HomeNetwork.label(), "Home network");
        assert_eq!(Scope::Internet.label(), "Internet");
    }

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }

    #[test]
    fn v4_ranges_exact() {
        let got: Vec<_> = internet_ranges()
            .into_iter()
            .filter(|(a, _)| a.is_ipv4())
            .collect();
        let want = vec![
            (v4("1.0.0.0"), v4("9.255.255.255")),
            (v4("11.0.0.0"), v4("126.255.255.255")),
            (v4("128.0.0.0"), v4("169.253.255.255")),
            (v4("169.255.0.0"), v4("172.15.255.255")),
            (v4("172.32.0.0"), v4("192.167.255.255")),
            (v4("192.169.0.0"), v4("223.255.255.255")),
            (v4("240.0.0.0"), v4("255.255.255.254")),
        ];
        assert_eq!(got, want);
    }

    fn in_ranges(ranges: &[(IpAddr, IpAddr)], ip: IpAddr) -> bool {
        ranges.iter().any(|&(a, b)| match (a, b, ip) {
            (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(x)) => a <= x && x <= b,
            (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(x)) => a <= x && x <= b,
            _ => false,
        })
    }

    #[test]
    fn ranges_are_complement() {
        let ranges = internet_ranges();
        let mut candidates4: Vec<u32> = Vec::new();
        let mut candidates6: Vec<u128> = vec![
            u128::from("2000::1".parse::<Ipv6Addr>().unwrap()),
            u128::from("fe7f:ffff::".parse::<Ipv6Addr>().unwrap()),
            u128::from("fec0::".parse::<Ipv6Addr>().unwrap()),
            u128::from("fbff::".parse::<Ipv6Addr>().unwrap()),
        ];
        for (a, b) in &ranges {
            match (a, b) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    for x in [u32::from(*a), u32::from(*b)] {
                        candidates4.extend([x.wrapping_sub(1), x, x.wrapping_add(1)]);
                    }
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    for x in [u128::from(*a), u128::from(*b)] {
                        candidates6.extend([x.wrapping_sub(1), x, x.wrapping_add(1)]);
                    }
                }
                _ => panic!("mixed range"),
            }
        }
        let mut state: u32 = 12345;
        for _ in 0..10_000 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            candidates4.push(state);
        }
        for x in candidates4 {
            let ip = IpAddr::V4(Ipv4Addr::from(x));
            assert_eq!(
                classify(ip) == Scope::Internet,
                in_ranges(&ranges, ip),
                "{ip}"
            );
        }
        for x in candidates6 {
            let ip = IpAddr::V6(Ipv6Addr::from(x));
            assert_eq!(
                classify(ip) == Scope::Internet,
                in_ranges(&ranges, ip),
                "{ip}"
            );
        }
    }

    #[test]
    fn remote_addresses_format() {
        let s = internet_remote_addresses();
        assert!(s.starts_with("1.0.0.0-9.255.255.255,11.0.0.0-"), "{s}");
        assert!(!s.contains(' '));
    }
}
