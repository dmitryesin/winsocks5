// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! UDP associations and unfragmented SOCKS5 datagrams.

use crate::address::{encode_address, read_address, validate_destination};
use crate::{Address, Socks5Client, invalid};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const MAX_UDP_PACKET_SIZE: usize = 65_507;

impl Socks5Client {
    pub fn associate_udp(&self) -> io::Result<UdpAssociation> {
        let (control, relay) = self.udp_relay()?;
        let local = if relay.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local)?;
        socket.connect(relay)?;
        Ok(UdpAssociation {
            _control: control,
            socket,
        })
    }

    pub fn udp_relay(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let mut control = self.open()?;
        let relay = self.udp_associate_handshake().finish(&mut control)?;
        let mut relay = match relay {
            Address::Ip(a) => a,
            Address::Domain(host, port) => (host.as_str(), port)
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| invalid("relay name has no addresses"))?,
        };
        if relay.port() == 0 {
            return Err(invalid("relay port is zero"));
        }
        if relay.ip().is_unspecified() {
            let port = relay.port();
            relay = self.proxy;
            relay.set_port(port);
        }
        Ok((control, relay))
    }

    pub(super) fn udp_bind_address(&self) -> Address {
        Address::Ip(if self.proxy.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        })
    }
}

/// A UDP relay socket and the control connection that keeps it alive.
pub struct UdpAssociation {
    _control: TcpStream,
    socket: UdpSocket,
}

/// Encode a SOCKS5 UDP datagram for a destination.
pub fn encode_udp(payload: &[u8], destination: &Address) -> io::Result<Vec<u8>> {
    let mut packet = encode_udp_header(destination, payload.len())?;
    packet.extend_from_slice(payload);
    Ok(packet)
}

/// Validate the destination and return the encoded SOCKS5 UDP datagram size.
pub fn udp_packet_len(destination: &Address, payload_len: usize) -> io::Result<usize> {
    let header_len = 3 + validate_destination(destination)?;
    header_len
        .checked_add(payload_len)
        .filter(|&len| len <= MAX_UDP_PACKET_SIZE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"))
}

/// Encode a SOCKS5 UDP header and reserve room to append `payload_len` bytes.
pub fn encode_udp_header(destination: &Address, payload_len: usize) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(udp_packet_len(destination, payload_len)?);
    packet.extend_from_slice(&[0, 0, 0]);
    encode_address(destination, &mut packet);
    Ok(packet)
}

/// Decode an unfragmented SOCKS5 UDP datagram and its source address.
pub fn decode_udp(packet: &[u8]) -> io::Result<(&[u8], Address)> {
    if packet.len() < 4 || packet[..3] != [0, 0, 0] {
        return Err(invalid("invalid or fragmented SOCKS5 UDP datagram"));
    }
    let mut cursor = io::Cursor::new(&packet[3..]);
    let source = read_address(&mut cursor)?;
    let offset = 3 + cursor.position() as usize;
    Ok((&packet[offset..], source))
}

impl UdpAssociation {
    pub fn send_to(&self, payload: &[u8], destination: &Address) -> io::Result<usize> {
        let packet = encode_udp(payload, destination)?;
        let sent = self.socket.send(&packet)?;
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram",
            ));
        }
        Ok(payload.len())
    }

    pub fn receive(&self) -> io::Result<(Vec<u8>, Address)> {
        let mut packet = vec![0; 65535];
        let count = self.socket.recv(&mut packet)?;
        let (body, source) = decode_udp(&packet[..count])?;
        Ok((body.to_vec(), source))
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }
}
