// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Process configuration. Parse and validate every request before installing hooks.

use super::Result;
use super::bypass::Bypass;
use crate::address::{canonical_address, valid_proxy};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;
use windows_sys::Win32::Networking::WinSock::{WSAEACCES, WSAEAFNOSUPPORT, WSAEINVAL};
use winsocks5_core::{Credentials, Socks5Client};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Direct,
    Proxy,
    Block(i32),
}

impl Route {
    fn parse(value: &str, error: i32) -> Result<Self> {
        match value {
            "0" => Ok(Self::Direct),
            "1" => Ok(Self::Proxy),
            "2" => Ok(Self::Block(error)),
            _ => Err(WSAEINVAL),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Config {
    pub(super) client: Socks5Client,
    pub(super) proxy_dns: bool,
    pub(super) dns_address: Option<SocketAddr>,
    pub(super) ipv4: Route,
    pub(super) ipv6: Route,
    pub(super) tcp: Route,
    pub(super) udp: Route,
    pub(super) lan: Route,
    pub(super) bypass: Bypass,
}

type Environment = [Option<String>; 13];

impl Config {
    pub(super) fn family_route(&self, ip: IpAddr) -> Route {
        match ip.to_canonical() {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }

    pub(super) fn dns_target(&self, port: u16) -> Option<SocketAddr> {
        if self.proxy_dns && port == 53 {
            self.dns_address
        } else {
            None
        }
    }

    pub(super) fn from_environment() -> Result<Self> {
        let mut values = Environment::default();
        for (slot, name) in values.iter_mut().zip([
            "SOCKS5_PROXY_ADDRESS",
            "SOCKS5_PROXY_PORT",
            "SOCKS5_PROXY_TIMEOUT",
            "SOCKS5_PROXY_LOGIN",
            "SOCKS5_PROXY_PASSWORD",
            "SOCKS5_PROXY_DNS",
            "SOCKS5_PROXY_IPV6",
            "SOCKS5_PROXY_TCP",
            "SOCKS5_PROXY_UDP",
            "SOCKS5_PROXY_LAN",
            "SOCKS5_PROXY_DNS_ADDRESS",
            "SOCKS5_PROXY_IPV4",
            "SOCKS5_PROXY_BYPASS",
        ]) {
            *slot = match std::env::var(name) {
                Ok(value) => Some(value),
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => return Err(WSAEINVAL),
            };
        }
        parse_environment(values)
    }
}

fn parse_environment(values: Environment) -> Result<Config> {
    let [
        address,
        port,
        timeout,
        username,
        password,
        dns,
        ipv6,
        tcp,
        udp,
        lan,
        dns_address,
        ipv4,
        bypass,
    ] = values;
    let address = address.as_deref().unwrap_or("127.0.0.1");
    let port: u16 = port
        .as_deref()
        .unwrap_or("12334")
        .parse()
        .map_err(|_| WSAEINVAL)?;
    let proxy = match address.parse::<Ipv4Addr>() {
        Ok(ip) => SocketAddr::from((ip, port)),
        Err(_) => SocketAddr::V6(
            format!("[{address}]:{port}")
                .parse::<SocketAddrV6>()
                .map_err(|_| WSAEINVAL)?,
        ),
    };
    let proxy = canonical_address(proxy);
    let seconds: u32 = timeout
        .as_deref()
        .unwrap_or("30")
        .parse()
        .map_err(|_| WSAEINVAL)?;
    let millis = seconds
        .checked_mul(1000)
        .filter(|n| *n != 0)
        .ok_or(WSAEINVAL)?;
    let username = username.unwrap_or_default().into_bytes();
    let password = password.unwrap_or_default().into_bytes();
    let credentials = if username.is_empty() && password.is_empty() {
        None
    } else {
        Some(Credentials { username, password })
    };
    let proxy_dns = match dns.as_deref() {
        Some("1") => true,
        None | Some("0") => false,
        Some(_) => return Err(WSAEINVAL),
    };
    let ipv4 = Route::parse(ipv4.as_deref().unwrap_or("1"), WSAEAFNOSUPPORT)?;
    let ipv6 = Route::parse(ipv6.as_deref().unwrap_or("2"), WSAEAFNOSUPPORT)?;
    let tcp = Route::parse(tcp.as_deref().unwrap_or("1"), WSAEACCES)?;
    let udp = Route::parse(udp.as_deref().unwrap_or("1"), WSAEACCES)?;
    let lan = Route::parse(lan.as_deref().unwrap_or("1"), WSAEACCES)?;
    let dns_address = dns_address
        .map(|value| {
            let ip = value
                .parse::<IpAddr>()
                .map_err(|_| WSAEINVAL)?
                .to_canonical();
            let resolver = SocketAddr::new(ip, 53);
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip == Ipv4Addr::BROADCAST
                || resolver == proxy
            {
                return Err(WSAEINVAL);
            }
            Ok(resolver)
        })
        .transpose()?;
    if !valid_proxy(proxy) {
        return Err(WSAEINVAL);
    }
    let timeout = Duration::from_millis(u64::from(millis));
    let client = Socks5Client::new(proxy, timeout, credentials).map_err(|_| WSAEINVAL)?;
    Ok(Config {
        client,
        proxy_dns,
        dns_address,
        ipv4,
        ipv6,
        tcp,
        udp,
        lan,
        bypass: Bypass::parse(bypass.as_deref().unwrap_or_default())?,
    })
}

#[cfg(test)]
mod environment_tests {
    use super::super::destination_route;
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{SOCK_DGRAM, SOCK_STREAM};

    #[test]
    fn cross_family_dns_policy_matrix() {
        use Route::*;
        let family = [Direct, Proxy, Block(WSAEAFNOSUPPORT)];
        let policy = [Direct, Proxy, Block(WSAEACCES)];
        let mut cfg = parse_environment(Environment::default()).unwrap();
        let router = "192.168.1.1:53".parse().unwrap();
        let mapped = "[::ffff:192.168.1.1]:53".parse().unwrap();
        let resolver = "[2001:db8::1]:53".parse().unwrap();
        for modes in 0..3_usize.pow(5) {
            cfg.ipv4 = family[modes % 3];
            cfg.ipv6 = family[modes / 3 % 3];
            cfg.tcp = policy[modes / 9 % 3];
            cfg.udp = policy[modes / 27 % 3];
            cfg.lan = policy[modes / 81];
            for dns in [false, true] {
                cfg.proxy_dns = dns;
                for target in [None, Some(resolver)] {
                    cfg.dns_address = target;
                    for (bypass, skip_router, skip_resolver) in [
                        ("", false, false),
                        ("192.168.1.0/24", true, false),
                        ("2001:db8::/32", false, true),
                        ("0.0.0.0/0,::/0", true, true),
                    ] {
                        cfg.bypass = Bypass::parse(bypass).unwrap();
                        for (kind, transport) in [(SOCK_STREAM, cfg.tcp), (SOCK_DGRAM, cfg.udp)] {
                            // Original destination restrictions precede any replacement.
                            let expected = match (cfg.ipv4, transport, cfg.lan) {
                                (Block(e), _, _) | (_, Block(e), _) | (_, _, Block(e)) => Block(e),
                                (Direct, _, _) | (_, Direct, _) => Direct,
                                _ if !dns || skip_router => Direct,
                                (_, _, lan) if target.is_none() => lan,
                                _ => match cfg.ipv6 {
                                    Block(e) => Block(e),
                                    Proxy if !skip_resolver => Proxy,
                                    _ => Block(WSAEACCES),
                                },
                            };
                            for addr in [router, mapped] {
                                assert_eq!(
                                    destination_route(&cfg, addr, kind),
                                    expected,
                                    "{modes} {dns} {target:?} {bypass} {kind} {addr}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn bypass_precedence_and_dns_override() {
        use Route::*;
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            let mut vars = Environment::default();
            vars[12] = Some("192.168.1.0/24,203.0.113.53,fd12::/16".into());
            let mut cfg = parse_environment(vars).unwrap();
            let route =
                |cfg: &Config, addr: &str| destination_route(cfg, addr.parse().unwrap(), kind);
            assert_eq!(route(&cfg, "192.168.1.10:443"), Direct);
            assert_eq!(route(&cfg, "[::ffff:192.168.1.10]:80"), Direct);
            assert_eq!(route(&cfg, "192.168.2.10:443"), Proxy);
            assert_eq!(route(&cfg, "[fd12::1]:443"), Block(WSAEAFNOSUPPORT));
            cfg.ipv6 = Proxy;
            assert_eq!(route(&cfg, "[fd12::1]:443"), Direct);
            cfg.proxy_dns = true;
            cfg.dns_address = Some("203.0.113.53:53".parse().unwrap());
            assert_eq!(route(&cfg, "192.0.2.1:53"), Block(WSAEACCES));
            cfg.dns_address = Some("203.0.113.54:53".parse().unwrap());
            assert_eq!(route(&cfg, "192.0.2.1:53"), Proxy);
            assert_eq!(route(&cfg, "192.168.1.1:53"), Direct);
            cfg.lan = Block(WSAEACCES);
            assert_eq!(route(&cfg, "192.168.1.1:53"), Block(WSAEACCES));
            cfg.tcp = Block(WSAEACCES);
            cfg.udp = Block(WSAEACCES);
            assert_eq!(route(&cfg, "203.0.113.53:80"), Block(WSAEACCES));
            cfg.ipv4 = Block(WSAEAFNOSUPPORT);
            assert_eq!(route(&cfg, "203.0.113.53:80"), Block(WSAEAFNOSUPPORT));
        }
    }

    #[test]
    fn dns_address_validation_and_routing() {
        use Route::*;
        let parse = |value: &str| {
            let mut vars = Environment::default();
            vars[0] = Some("192.0.2.1".into());
            vars[1] = Some("53".into());
            vars[10] = Some(value.into());
            parse_environment(vars)
        };
        for value in [
            "",
            "resolver.test",
            "1.1.1.1:53",
            "0.0.0.0",
            "127.0.0.1",
            "::",
            "::1",
            "[2001:db8::1]",
            "fe80::1%12",
            "ff02::1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(matches!(parse(value), Err(WSAEINVAL)), "{value}");
        }
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            let route =
                |cfg: &Config, addr: &str| destination_route(cfg, addr.parse().unwrap(), kind);
            let mut cfg = parse("::ffff:1.1.1.1").unwrap();
            let router = "192.168.1.1:53";
            let public = "192.0.2.2:53";
            assert_eq!(cfg.dns_target(53), None);
            assert_eq!(route(&cfg, public), Direct);
            cfg.proxy_dns = true;
            cfg.lan = Direct;
            assert_eq!(cfg.dns_target(53), Some("1.1.1.1:53".parse().unwrap()));
            assert_eq!(route(&cfg, router), Proxy);
            assert_eq!(route(&cfg, "127.0.0.1:53"), Direct);
            assert_eq!(route(&cfg, "192.0.2.1:53"), Direct);
            for port in [443, 853] {
                assert_eq!(cfg.dns_target(port), None);
                assert_eq!(route(&cfg, &format!("192.168.1.1:{port}")), Direct);
            }
            cfg.lan = Block(WSAEACCES);
            assert_eq!(route(&cfg, router), Block(WSAEACCES));
            cfg.dns_address = Some(router.parse().unwrap());
            for policy in [Direct, Block(WSAEACCES)] {
                cfg.lan = policy;
                assert_eq!(route(&cfg, public), Block(WSAEACCES));
            }
            cfg.dns_address = parse("2001:db8::1").unwrap().dns_address;
            assert_eq!(route(&cfg, public), Block(WSAEAFNOSUPPORT));
            cfg.ipv6 = Direct;
            assert_eq!(route(&cfg, public), Block(WSAEACCES));
            cfg.ipv6 = Proxy;
            assert_eq!(route(&cfg, public), Proxy);
            cfg.tcp = Direct;
            cfg.udp = Direct;
            assert_eq!(route(&cfg, public), Direct);
            cfg.tcp = Block(WSAEACCES);
            cfg.udp = Block(WSAEACCES);
            assert_eq!(route(&cfg, public), Block(WSAEACCES));
        }
    }

    #[test]
    fn lan_ranges_and_neighbors() {
        use super::super::is_lan;
        for (start, end) in [
            ("10.0.0.0", "10.255.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ] {
            for (endpoint, offset) in [(start, -1), (end, 1)] {
                let ip = endpoint.parse().unwrap();
                assert!(is_lan(ip), "{ip}");
                let neighbor = match ip {
                    std::net::IpAddr::V4(v4) => {
                        std::net::IpAddr::V4(v4.to_bits().wrapping_add_signed(offset).into())
                    }
                    std::net::IpAddr::V6(v6) => {
                        std::net::IpAddr::V6(v6.to_bits().wrapping_add_signed(offset.into()).into())
                    }
                };
                assert!(!is_lan(neighbor), "{neighbor}");
            }
        }
        for ip in ["100.64.0.1", "127.0.0.1", "::1", "ff02::1", "2001:db8::1"] {
            assert!(!is_lan(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn lan_policy_and_precedence() {
        use Route::*;
        for (value, expected) in [("0", Direct), ("1", Proxy), ("2", Block(WSAEACCES))] {
            let mut vars = Environment::default();
            vars[0] = Some("10.0.0.1".into());
            vars[9] = Some(value.into());
            let mut cfg = parse_environment(vars).unwrap();
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                let route =
                    |cfg: &Config, addr: &str| destination_route(cfg, addr.parse().unwrap(), kind);
                assert_eq!(route(&cfg, "10.0.0.1:12334"), Direct);
                assert_eq!(route(&cfg, "10.0.0.1:443"), expected);
                assert_eq!(route(&cfg, "[::ffff:192.168.0.1]:443"), expected);
                assert_eq!(route(&cfg, "100.64.0.1:443"), Proxy);
                for dns in [false, true] {
                    cfg.proxy_dns = dns;
                    let result = if !dns && expected == Proxy {
                        Direct
                    } else {
                        expected
                    };
                    assert_eq!(route(&cfg, "192.168.1.1:53"), result);
                }
                for mode in [Block(WSAEAFNOSUPPORT), Direct, Proxy] {
                    cfg.ipv6 = mode;
                    let result = match mode {
                        Block(_) => mode,
                        Direct if expected == Proxy => Direct,
                        _ => expected,
                    };
                    assert_eq!(route(&cfg, "[fd00::1]:443"), result);
                    assert_eq!(route(&cfg, "[fe80::1%12]:443"), result);
                }
                let transport = if kind == SOCK_STREAM {
                    &mut cfg.tcp
                } else {
                    &mut cfg.udp
                };
                *transport = Direct;
                let result = if expected == Proxy { Direct } else { expected };
                assert_eq!(route(&cfg, "172.16.0.1:443"), result);
                cfg.tcp = Block(WSAEACCES);
                cfg.udp = Block(WSAEACCES);
                assert_eq!(route(&cfg, "172.16.0.1:443"), Block(WSAEACCES));
                cfg.tcp = Proxy;
                cfg.udp = Proxy;
            }
        }
    }

    #[test]
    fn ipv4_routes_and_overrides() {
        use Route::*;
        let blocked = Block(WSAEAFNOSUPPORT);
        for (value, expected) in [("0", Direct), ("1", Proxy), ("2", blocked)] {
            let mut vars = Environment::default();
            vars[0] = Some("192.0.2.1".into());
            vars[11] = Some(value.into());
            let cfg = parse_environment(vars.clone()).unwrap();
            assert_eq!(
                destination_route(&cfg, "224.0.0.1:53".parse().unwrap(), SOCK_DGRAM),
                Direct
            );
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                let mut cfg = parse_environment(vars.clone()).unwrap();
                let route =
                    |cfg: &Config, addr: &str| destination_route(cfg, addr.parse().unwrap(), kind);
                assert_eq!(route(&cfg, "0.0.0.0:0"), Direct);
                assert_eq!(route(&cfg, "127.0.0.1:53"), Direct);
                assert_eq!(route(&cfg, "[::ffff:192.0.2.1]:12334"), Direct);
                assert_eq!(route(&cfg, "192.0.2.1:443"), expected);
                assert_eq!(route(&cfg, "[::ffff:192.0.2.2]:443"), expected);
                for v6 in [Direct, Proxy, blocked] {
                    cfg.ipv6 = v6;
                    assert_eq!(route(&cfg, "[2001:db8::1]:443"), v6);
                    assert_eq!(route(&cfg, "[::ffff:192.0.2.2]:443"), expected);
                }
                let bypass = if expected == blocked { blocked } else { Direct };
                assert_eq!(route(&cfg, "192.0.2.2:53"), bypass);
                cfg.proxy_dns = true;
                cfg.lan = Direct;
                assert_eq!(route(&cfg, "192.168.1.1:443"), bypass);
                cfg.dns_address = Some("203.0.113.53:53".parse().unwrap());
                assert_eq!(route(&cfg, "192.168.1.1:53"), expected);
                cfg.ipv6 = Proxy;
                let replacement = if expected == Direct {
                    Block(WSAEACCES)
                } else {
                    expected
                };
                assert_eq!(route(&cfg, "[2001:db8::1]:53"), replacement);
                for policy in [Direct, Block(WSAEACCES)] {
                    let result = if expected == blocked { blocked } else { policy };
                    cfg.lan = policy;
                    assert_eq!(route(&cfg, "10.0.0.1:443"), result);
                    cfg.tcp = policy;
                    cfg.udp = policy;
                    assert_eq!(route(&cfg, "192.0.2.1:443"), result);
                    assert_eq!(route(&cfg, "[2001:db8::1]:443"), policy);
                    cfg.tcp = Proxy;
                    cfg.udp = Proxy;
                }
            }
        }
    }

    #[test]
    fn ipv6_routing_and_dns_priority() {
        use Route::*;
        for (mode, expected) in [("0", Direct), ("1", Proxy), ("2", Block(WSAEAFNOSUPPORT))] {
            let mut vars = Environment::default();
            vars[0] = Some("2001:db8::1".into());
            vars[6] = Some(mode.into());
            let mut cfg = parse_environment(vars).unwrap();
            for dns in [false, true] {
                cfg.proxy_dns = dns;
                let check = |addr: &str, kind, route| {
                    assert_eq!(
                        destination_route(&cfg, addr.parse().unwrap(), kind),
                        route,
                        "mode {mode}, dns {dns}, address {addr}, kind {kind}"
                    );
                };
                for kind in [SOCK_STREAM, SOCK_DGRAM] {
                    check("[::1]:80", kind, Direct);
                    check("[::]:0", kind, Direct);
                    check("[2001:db8::1]:12334", kind, Direct);
                    check("[2001:db8::1]:443", kind, expected);
                    check(
                        "[2001:db8::1]:53",
                        kind,
                        if !dns && expected == Proxy {
                            Direct
                        } else {
                            expected
                        },
                    );
                    check("[::ffff:192.0.2.1]:443", kind, Proxy);
                    check("192.0.2.1:53", kind, if dns { Proxy } else { Direct });
                }
                check("[ff02::1]:5353", SOCK_DGRAM, Direct);
                check("[ff02::1]:5353", SOCK_STREAM, expected);
            }
        }
    }

    #[test]
    fn protocol_routes_are_independent() {
        use Route::*;
        let modes = [("0", Direct), ("1", Proxy), ("2", Block(WSAEACCES))];
        for (tcp, stream) in modes {
            for (udp, datagram) in modes {
                let mut vars = Environment::default();
                vars[7] = Some(tcp.into());
                vars[8] = Some(udp.into());
                let cfg = parse_environment(vars).unwrap();
                for (kind, expected) in [(SOCK_STREAM, stream), (SOCK_DGRAM, datagram)] {
                    let target = "192.0.2.3:443".parse().unwrap();
                    assert_eq!(destination_route(&cfg, target, kind), expected);
                    let v6 = "[2001:db8::1]:443".parse().unwrap();
                    assert_eq!(destination_route(&cfg, v6, kind), Block(WSAEAFNOSUPPORT));
                }
            }
        }
    }

    #[test]
    fn protocol_blocks_override_direct_routes_but_preserve_builtin_exceptions() {
        use Route::*;
        let mut cfg = parse_environment(Default::default()).unwrap();
        cfg.tcp = Block(WSAEACCES);
        cfg.udp = Block(WSAEACCES);
        for ipv6 in [Block(WSAEAFNOSUPPORT), Direct, Proxy] {
            cfg.ipv6 = ipv6;
            let route = |addr: &str, kind| destination_route(&cfg, addr.parse().unwrap(), kind);
            for kind in [SOCK_STREAM, SOCK_DGRAM] {
                assert_eq!(route("192.0.2.3:53", kind), Block(WSAEACCES));
                assert_eq!(route("[::ffff:192.0.2.3]:53", kind), Block(WSAEACCES));
                assert_eq!(
                    route("[2001:db8::1]:53", kind),
                    if ipv6 == Block(WSAEAFNOSUPPORT) {
                        ipv6
                    } else {
                        Block(WSAEACCES)
                    }
                );
                assert_eq!(route("[::1]:443", kind), Direct);
                assert_eq!(route("0.0.0.0:0", kind), Direct);
            }
            assert_eq!(route("224.0.0.1:53", SOCK_DGRAM), Direct);
            assert_eq!(route("[ff02::1]:53", SOCK_DGRAM), Direct);
        }
    }

    #[test]
    fn environment_defaults_validation_and_timeout_units() {
        let cfg = parse_environment(Default::default()).unwrap();
        assert_eq!(cfg.ipv6, Route::Block(WSAEAFNOSUPPORT));
        assert_eq!(cfg.ipv4, Route::Proxy);
        assert_eq!(cfg.lan, Route::Proxy);
        assert_eq!((cfg.tcp, cfg.udp), (Route::Proxy, Route::Proxy));
        assert_eq!(cfg.client.proxy(), "127.0.0.1:12334".parse().unwrap());
        assert_eq!(cfg.client.timeout(), Duration::from_secs(30));
        assert!(
            cfg.client
                == Socks5Client::new(cfg.client.proxy(), cfg.client.timeout(), None).unwrap()
        );
        assert!(!cfg.proxy_dns);
        let values = || {
            [
                Some("127.0.0.1".into()),
                Some("19081".into()),
                Some("5".into()),
                Some("user".into()),
                Some("pass".into()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        };
        let cfg = parse_environment(values()).unwrap();
        assert_eq!(cfg.client.timeout(), Duration::from_secs(5));
        assert!(
            cfg.client
                == Socks5Client::new(
                    cfg.client.proxy(),
                    cfg.client.timeout(),
                    Some(Credentials {
                        username: b"user".to_vec(),
                        password: b"pass".to_vec(),
                    })
                )
                .unwrap()
        );
        assert!(!cfg.proxy_dns);
        for (value, expected) in [("1", true), ("0", false)] {
            let mut input = values();
            input[5] = Some(value.into());
            assert_eq!(parse_environment(input).unwrap().proxy_dns, expected);
        }
        for (input, expected) in [
            ("::1", "[::1]:19081"),
            ("fe80::1%12", "[fe80::1%12]:19081"),
            ("::ffff:127.0.0.1", "127.0.0.1:19081"),
        ] {
            let mut vars = values();
            vars[0] = Some(input.into());
            assert_eq!(
                parse_environment(vars).unwrap().client.proxy(),
                expected.parse().unwrap()
            );
        }
        for (index, bad) in [
            (0, "bad"),
            (0, "0.0.0.0"),
            (0, "::"),
            (0, "::ffff:0.0.0.0"),
            (1, "0"),
            (1, "65536"),
            (2, "0"),
            (2, "4294968"),
            (2, "bad"),
            (3, ""),
            (4, ""),
            (5, "2"),
            (5, "true"),
            (5, ""),
            (6, ""),
            (6, "3"),
            (6, "-1"),
            (6, " 1"),
            (6, "true"),
            (7, "3"),
            (7, ""),
            (7, "01"),
            (8, "true"),
            (8, "-1"),
            (8, " 0"),
            (9, ""),
            (9, "3"),
            (9, "-1"),
            (9, " 1"),
            (9, "true"),
            (11, ""),
            (11, "3"),
            (11, "-1"),
            (11, " 1"),
            (11, "true"),
        ] {
            let mut input = values();
            input[index] = Some(bad.into());
            assert!(matches!(parse_environment(input), Err(WSAEINVAL)));
        }
        let mut input = values();
        input[3] = Some("x".repeat(256));
        assert!(matches!(parse_environment(input), Err(WSAEINVAL)));
    }
}
