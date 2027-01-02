// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Parse once at initialization. Keep disjoint intervals for binary search.

use super::{IpAddr, Result, WSAEINVAL};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Bypass {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl Bypass {
    pub(super) fn parse(value: &str) -> Result<Self> {
        let mut list = Self::default();
        if value.trim().is_empty() {
            return Ok(list);
        }
        for item in value.split(',').map(str::trim) {
            let (literal, prefix) = match item.split_once('/') {
                Some((ip, bits)) if bits.bytes().all(|b| b.is_ascii_digit()) => {
                    (ip, Some(bits.parse::<u32>().map_err(|_| WSAEINVAL)?))
                }
                Some(_) => return Err(WSAEINVAL),
                None => (item, None),
            };
            let ip = literal.parse::<IpAddr>().map_err(|_| WSAEINVAL)?;
            let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
            let host = width
                .checked_sub(prefix.unwrap_or(width))
                .ok_or(WSAEINVAL)?;
            let network = if host <= 32 { ip.to_canonical() } else { ip };
            let (ranges, bits) = match network {
                IpAddr::V4(v4) => (&mut list.v4, u128::from(v4.to_bits())),
                IpAddr::V6(v6) => (&mut list.v6, v6.to_bits()),
            };
            let mask = u128::MAX.checked_shl(host).unwrap_or(0);
            ranges.push((bits & mask, bits | !mask));
        }
        for ranges in [&mut list.v4, &mut list.v6] {
            ranges.sort_unstable();
            ranges.dedup_by(|next, prev| {
                if next.0 > prev.1.saturating_add(1) {
                    return false;
                }
                prev.1 = prev.1.max(next.1);
                true
            });
        }
        Ok(list)
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let (ranges, bits) = match ip.to_canonical() {
            IpAddr::V4(v4) => (&self.v4, u128::from(v4.to_bits())),
            IpAddr::V6(v6) => (&self.v6, v6.to_bits()),
        };
        let index = ranges.partition_point(|&(_, end)| end < bits);
        ranges.get(index).is_some_and(|&(start, _)| start <= bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts_overlaps_and_mapped_addresses() {
        let list = Bypass::parse(
            " 10.1.2.3/16, 10.1.0.0/17, 10.1.2.3, 10.1.0.1/16, \
            ::ffff:192.0.2.65/122, ::ffff:203.0.113.1, 2001:db8:0:1::1/63, fd00::1 ",
        )
        .unwrap();
        assert_eq!(
            list,
            Bypass::parse(
                "fd00::1/128,2001:db8::/63,203.0.113.1/32,\
            192.0.2.64/26,10.1.128.0/17,10.1.0.0/17"
            )
            .unwrap()
        );
        for ip in [
            "10.1.0.0",
            "10.1.255.255",
            "192.0.2.64",
            "::ffff:192.0.2.127",
            "203.0.113.1",
            "2001:db8::",
            "2001:db8:0:1:ffff:ffff:ffff:ffff",
            "fd00::1",
        ] {
            assert!(list.contains(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.0.255.255",
            "10.2.0.0",
            "192.0.2.63",
            "::ffff:192.0.2.128",
            "203.0.113.2",
            "2001:db8:0:2::",
            "fd00::2",
        ] {
            assert!(!list.contains(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn zero_prefixes_are_family_specific() {
        let v4 = Bypass::parse("0.0.0.0/0").unwrap();
        let v6 = Bypass::parse("::/0,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").unwrap();
        assert_eq!(v4, Bypass::parse("::ffff:0.0.0.0/96").unwrap());
        for addr in [
            "0.0.0.0",
            "255.255.255.255",
            "::ffff:192.0.2.1",
            "::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip = addr.parse::<IpAddr>().unwrap();
            assert_eq!(v4.contains(ip), ip.to_canonical().is_ipv4());
            assert_eq!(v6.contains(ip), ip.to_canonical().is_ipv6());
        }
    }

    #[test]
    fn invalid_entries_reject_the_whole_list() {
        for value in ["", "  "] {
            assert_eq!(Bypass::parse(value).unwrap(), Bypass::default());
        }
        for item in [
            ",",
            ",10.0.0.1",
            "10.0.0.1,",
            "10.0.0.1, ,::1",
            "localhost",
            "192.0.2.1:80",
            "[::1]:80",
            "fe80::1%12",
            "10.1.1.256",
            "0.0.0.0/33",
            "::/129",
            "::/0/1",
            "::/+1",
            "::/-1",
            "::/",
            "10.0.0.1/ 8",
            "10.0.0.1,bad",
        ] {
            assert_eq!(Bypass::parse(item), Err(WSAEINVAL), "{item}");
        }
    }
}
