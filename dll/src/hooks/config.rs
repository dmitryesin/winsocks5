// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Process configuration. Parse and validate every request before installing hooks.

use super::Result;
use crate::address::{canonical_address, valid_proxy};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;
use windows_sys::Win32::Networking::WinSock::WSAEINVAL;
use winsocks5_core::{Credentials, Socks5Client};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Direct,
    Proxy,
    Block,
}

#[derive(PartialEq, Eq)]
pub(super) struct Config {
    pub(super) client: Socks5Client,
    pub(super) proxy_dns: bool,
    pub(super) ipv6: Route,
}

impl Config {
    pub(super) fn from_environment() -> Result<Self> {
        let mut values: [Option<String>; 7] = Default::default();
        for (slot, name) in values.iter_mut().zip([
            "SOCKS5_PROXY_ADDRESS",
            "SOCKS5_PROXY_PORT",
            "SOCKS5_PROXY_TIMEOUT",
            "SOCKS5_PROXY_LOGIN",
            "SOCKS5_PROXY_PASSWORD",
            "SOCKS5_PROXY_DNS",
            "SOCKS5_PROXY_IPV6",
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

fn parse_environment(values: [Option<String>; 7]) -> Result<Config> {
    let [address, port, timeout, username, password, dns, ipv6] = values;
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
    let ipv6 = match ipv6.as_deref() {
        Some("0") => Route::Direct,
        Some("1") => Route::Proxy,
        None | Some("2") => Route::Block,
        Some(_) => return Err(WSAEINVAL),
    };
    if !valid_proxy(proxy) {
        return Err(WSAEINVAL);
    }
    let timeout = Duration::from_millis(u64::from(millis));
    let client = Socks5Client::new(proxy, timeout, credentials).map_err(|_| WSAEINVAL)?;
    Ok(Config {
        client,
        proxy_dns,
        ipv6,
    })
}

#[cfg(test)]
mod environment_tests {
    use super::super::destination_route;
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{SOCK_DGRAM, SOCK_STREAM};

    #[test]
    fn ipv6_routing_and_dns_priority() {
        use Route::*;
        for (mode, expected) in [("0", Direct), ("1", Proxy), ("2", Block)] {
            let mut vars = [const { None }; 7];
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
    fn environment_defaults_validation_and_timeout_units() {
        let cfg = parse_environment(Default::default()).unwrap();
        assert_eq!(cfg.ipv6, Route::Block);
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
