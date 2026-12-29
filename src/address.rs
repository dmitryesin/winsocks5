// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! SOCKS5 wire addresses shared by TCP negotiation and UDP datagrams.

use crate::invalid;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};

/// A SOCKS5 destination or source address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

pub(super) fn validate_destination(address: &Address) -> io::Result<usize> {
    let port = match address {
        Address::Ip(a) => a.port(),
        Address::Domain(_, p) => *p,
    };
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination port is zero",
        ));
    }
    encoded_address_len(address)
}

pub(super) fn encoded_address_len(address: &Address) -> io::Result<usize> {
    match address {
        Address::Ip(SocketAddr::V4(_)) => Ok(1 + 4 + 2),
        Address::Ip(SocketAddr::V6(a)) => {
            if a.scope_id() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "IPv6 scope ID unsupported",
                ));
            }
            Ok(1 + 16 + 2)
        }
        Address::Domain(host, _) => {
            if host.is_empty() || host.len() > 255 || !host.is_ascii() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain must be 1..=255 ASCII bytes",
                ));
            }
            Ok(2 + host.len() + 2)
        }
    }
}

pub(super) fn encode_address(address: &Address, output: &mut Vec<u8>) {
    let port = match address {
        Address::Ip(SocketAddr::V4(a)) => {
            output.push(1);
            output.extend_from_slice(&a.ip().octets());
            a.port()
        }
        Address::Ip(SocketAddr::V6(a)) => {
            output.push(4);
            output.extend_from_slice(&a.ip().octets());
            a.port()
        }
        Address::Domain(host, port) => {
            output.extend_from_slice(&[3, host.len() as u8]);
            output.extend_from_slice(host.as_bytes());
            *port
        }
    };
    output.extend_from_slice(&port.to_be_bytes());
}

pub(super) fn domain_length(length: u8) -> io::Result<usize> {
    if length == 0 {
        return Err(invalid("empty domain"));
    }
    Ok(length as usize)
}

pub(super) fn check_domain(bytes: &[u8]) -> io::Result<()> {
    if !bytes.is_ascii() {
        return Err(invalid("non-ASCII domain"));
    }
    Ok(())
}

pub(super) fn read_address<R: Read>(reader: &mut R) -> io::Result<Address> {
    let mut kind = [0; 1];
    reader.read_exact(&mut kind)?;
    let address = match kind[0] {
        1 => {
            let mut b = [0; 4];
            reader.read_exact(&mut b)?;
            IpAddr::from(b)
        }
        4 => {
            let mut b = [0; 16];
            reader.read_exact(&mut b)?;
            IpAddr::from(b)
        }
        3 => {
            let mut n = [0];
            reader.read_exact(&mut n)?;
            let mut b = vec![0; domain_length(n[0])?];
            reader.read_exact(&mut b)?;
            check_domain(&b)?;
            let host = String::from_utf8(b).map_err(|_| invalid("invalid domain"))?;
            let mut port = [0; 2];
            reader.read_exact(&mut port)?;
            return Ok(Address::Domain(host, u16::from_be_bytes(port)));
        }
        _ => return Err(invalid("unknown SOCKS5 address type")),
    };
    let mut port = [0; 2];
    reader.read_exact(&mut port)?;
    Ok(Address::Ip(SocketAddr::new(
        address,
        u16::from_be_bytes(port),
    )))
}
