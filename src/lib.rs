// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

mod tcp;
pub use tcp::{ConnectHandshake, ConnectProgress, UdpAssociateHandshake};

const SOCKS_VERSION: u8 = 5;
const AUTH_NONE: u8 = 0;
const AUTH_PASSWORD: u8 = 2;
const AUTH_VERSION: u8 = 1;
const COMMAND_CONNECT: u8 = 1;
const COMMAND_UDP_ASSOCIATE: u8 = 3;
const MAX_UDP_PACKET_SIZE: usize = 65_507;

/// A SOCKS5 destination or source address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// Username and password bytes for SOCKS5 authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: Vec<u8>,
    pub password: Vec<u8>,
}

/// A SOCKS5 client with a fixed proxy, timeout, and optional credentials.
pub struct Socks5Client {
    proxy: SocketAddr,
    timeout: Duration,
    credentials: Option<Credentials>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn greeting(credentials: Option<&Credentials>) -> [u8; 3] {
    [
        SOCKS_VERSION,
        1,
        if credentials.is_some() {
            AUTH_PASSWORD
        } else {
            AUTH_NONE
        },
    ]
}

fn check_method(reply: &[u8], credentials: Option<&Credentials>) -> io::Result<()> {
    if reply != [SOCKS_VERSION, greeting(credentials)[2]] {
        return Err(invalid("SOCKS5 authentication method rejected"));
    }
    Ok(())
}

fn encode_credentials(credentials: &Credentials, output: &mut Vec<u8>) {
    output.extend_from_slice(&[AUTH_VERSION, credentials.username.len() as u8]);
    output.extend_from_slice(&credentials.username);
    output.push(credentials.password.len() as u8);
    output.extend_from_slice(&credentials.password);
}

fn check_authentication(reply: &[u8]) -> io::Result<()> {
    if reply != [AUTH_VERSION, 0] {
        return Err(invalid("SOCKS5 authentication failed"));
    }
    Ok(())
}

impl Socks5Client {
    pub fn new(
        proxy: SocketAddr,
        timeout: Duration,
        credentials: Option<Credentials>,
    ) -> io::Result<Self> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "timeout must be positive",
            ));
        }
        if let Some(ref c) = credentials
            && (c.username.is_empty()
                || c.username.len() > 255
                || c.password.is_empty()
                || c.password.len() > 255)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "credentials must be 1..=255 bytes",
            ));
        }
        Ok(Self {
            proxy,
            timeout,
            credentials,
        })
    }

    fn open(&self) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect_timeout(&self.proxy, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        self.authenticate(&mut stream)?;
        Ok(stream)
    }

    fn authenticate(&self, stream: &mut (impl Read + Write)) -> io::Result<()> {
        stream.write_all(&greeting(self.credentials.as_ref()))?;
        let mut reply = [0; 2];
        stream.read_exact(&mut reply)?;
        check_method(&reply, self.credentials.as_ref())?;
        if let Some(c) = &self.credentials {
            let mut auth = Vec::with_capacity(3 + c.username.len() + c.password.len());
            encode_credentials(c, &mut auth);
            stream.write_all(&auth)?;
            stream.read_exact(&mut reply)?;
            check_authentication(&reply)?;
        }
        Ok(())
    }

    /// Prepares a resumable CONNECT handshake for a transport connected to the proxy.
    pub fn connect_handshake(&self, destination: Address) -> io::Result<ConnectHandshake<'_>> {
        ConnectHandshake::new(destination, self.credentials.as_ref())
    }

    /// Prepares a resumable UDP ASSOCIATE handshake for a transport connected to the proxy.
    pub fn udp_associate_handshake(&self) -> UdpAssociateHandshake<'_> {
        UdpAssociateHandshake::new(self.udp_bind_address(), self.credentials.as_ref())
    }

    pub fn negotiate_connected(
        &self,
        stream: &mut TcpStream,
        destination: &Address,
    ) -> io::Result<()> {
        self.negotiate_transport(stream.peer_addr()?, stream, destination)
    }

    pub fn negotiate_transport(
        &self,
        peer: SocketAddr,
        stream: &mut (impl Read + Write),
        destination: &Address,
    ) -> io::Result<()> {
        validate_destination(destination)?;
        if peer != self.proxy {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stream is not connected to configured proxy",
            ));
        }
        self.authenticate(stream)?;
        request(stream, COMMAND_CONNECT, destination)?;
        Ok(())
    }

    pub fn connect(&self, destination: &Address) -> io::Result<TcpStream> {
        validate_destination(destination)?;
        let mut stream = self.open()?;
        request(&mut stream, COMMAND_CONNECT, destination)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }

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
        let relay = request(
            &mut control,
            COMMAND_UDP_ASSOCIATE,
            &self.udp_bind_address(),
        )?;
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

    fn udp_bind_address(&self) -> Address {
        Address::Ip(if self.proxy.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        })
    }
}

fn validate_destination(address: &Address) -> io::Result<usize> {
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

fn encoded_address_len(address: &Address) -> io::Result<usize> {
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

fn encode_address(address: &Address, output: &mut Vec<u8>) {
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

fn domain_length(length: u8) -> io::Result<usize> {
    if length == 0 {
        return Err(invalid("empty domain"));
    }
    Ok(length as usize)
}

fn check_domain(bytes: &[u8]) -> io::Result<()> {
    if !bytes.is_ascii() {
        return Err(invalid("non-ASCII domain"));
    }
    Ok(())
}

fn read_address<R: Read>(reader: &mut R) -> io::Result<Address> {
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

fn encode_request(command: u8, destination: &Address, output: &mut Vec<u8>) {
    output.extend_from_slice(&[SOCKS_VERSION, command, 0]);
    encode_address(destination, output);
}

fn request(
    stream: &mut (impl Read + Write),
    command: u8,
    destination: &Address,
) -> io::Result<Address> {
    let mut data = Vec::with_capacity(3 + encoded_address_len(destination)?);
    encode_request(command, destination, &mut data);
    stream.write_all(&data)?;
    let mut header = [0; 3];
    stream.read_exact(&mut header)?;
    check_reply(header)?;
    read_address(stream)
}

fn check_reply(header: [u8; 3]) -> io::Result<()> {
    if header[0] != SOCKS_VERSION || header[2] != 0 {
        return Err(invalid("invalid SOCKS5 response"));
    }
    if header[1] != 0 {
        let kind = match header[1] {
            2 => io::ErrorKind::PermissionDenied,
            3 => io::ErrorKind::NetworkUnreachable,
            4 => io::ErrorKind::HostUnreachable,
            5 => io::ErrorKind::ConnectionRefused,
            6 => io::ErrorKind::TimedOut,
            _ => io::ErrorKind::Other,
        };
        return Err(io::Error::new(
            kind,
            format!("SOCKS5 request failed: {}", header[1]),
        ));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn udp_codec_checks_boundaries() {
        let v6 = Address::Ip("[2001:db8::1]:53".parse().unwrap());
        let mut encoded = encode_udp(&[], &v6).unwrap();
        assert_eq!(decode_udp(&encoded).unwrap(), (&[][..], v6.clone()));
        for n in 0..encoded.len() {
            assert!(decode_udp(&encoded[..n]).is_err());
        }
        encoded[2] = 1;
        assert!(decode_udp(&encoded).is_err());
        assert!(encode_udp(&vec![0; 65507 - 22], &v6).is_ok());
        assert!(encode_udp(&vec![0; 65507 - 21], &v6).is_err());
        assert!(encode_udp_header(&v6, usize::MAX).is_err());

        let destination = Address::Domain("relay.test".into(), 443);
        let mut header = encode_udp_header(&destination, 4).unwrap();
        assert_eq!(header, b"\x00\x00\x00\x03\x0arelay.test\x01\xbb");
        assert!(header.capacity() >= header.len() + 4);
        header.extend_from_slice(b"data");
        assert_eq!(decode_udp(&header).unwrap(), (&b"data"[..], destination));
    }

    #[cfg(windows)]
    #[test]
    fn negotiate_existing_socket_without_replacing_it() -> io::Result<()> {
        use std::os::windows::io::AsRawSocket;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let (mut client, _) = listener.accept()?;
            let mut hello = [0; 3];
            client.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 0])?;
            let mut req = [0; 10];
            client.read_exact(&mut req)?;
            assert_eq!(req, [5, 1, 0, 1, 1, 2, 3, 4, 1, 187]);
            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1, 42])
        });
        let client = Socks5Client::new(proxy, Duration::from_secs(3), None)?;
        let mut stream = TcpStream::connect(proxy)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let original = stream.as_raw_socket();
        client.negotiate_connected(&mut stream, &Address::Ip("1.2.3.4:443".parse().unwrap()))?;
        assert_eq!(original, stream.as_raw_socket());
        let mut payload = [0];
        stream.read_exact(&mut payload)?;
        assert_eq!(payload, [42]);
        server.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn fragmented_connect_response_and_payload() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let (mut client, _) = listener.accept()?;
            let mut hello = [0; 3];
            client.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5])?;
            client.write_all(&[0])?;
            let mut req = [0; 10];
            client.read_exact(&mut req)?;
            assert_eq!(req, [5, 1, 0, 1, 1, 2, 3, 4, 1, 187]);
            for b in [5, 0, 0, 1, 127, 0, 0, 1, 0, 1] {
                client.write_all(&[b])?;
            }
            client.write_all(&[42])
        });
        let core = Socks5Client::new(proxy, Duration::from_secs(3), None)?;
        let mut stream = core.connect(&Address::Ip("1.2.3.4:443".parse().unwrap()))?;
        let mut payload = [0; 1];
        stream.read_exact(&mut payload)?;
        assert_eq!(payload, [42]);
        server.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn failed_authentication_does_not_send_connect() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let (mut client, _) = listener.accept()?;
            client.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut hello = [0; 3];
            client.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 2]);
            client.write_all(&[5, 2])?;
            let mut auth = [0; 5];
            client.read_exact(&mut auth)?;
            assert_eq!(auth, [1, 1, b'u', 1, b'p']);
            client.write_all(&[1, 1])?;
            let mut extra = [0; 1];
            assert_eq!(client.read(&mut extra)?, 0);
            Ok(())
        });
        let creds = Credentials {
            username: b"u".to_vec(),
            password: b"p".to_vec(),
        };
        let client = Socks5Client::new(proxy, Duration::from_secs(3), Some(creds))?;
        assert!(
            client
                .connect(&Address::Ip("1.2.3.4:443".parse().unwrap()))
                .is_err()
        );
        server.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn udp_round_trip() -> io::Result<()> {
        let relay = UdpSocket::bind("127.0.0.1:0")?;
        relay.set_read_timeout(Some(Duration::from_secs(3)))?;
        let port = relay.local_addr()?.port();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let proxy = listener.local_addr()?;
        let server = thread::spawn(move || -> io::Result<()> {
            let (mut control, _) = listener.accept()?;
            control.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut hello = [0; 3];
            control.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            control.write_all(&[5, 0])?;
            let mut req = [0; 10];
            control.read_exact(&mut req)?;
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let [hi, lo] = port.to_be_bytes();
            control.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])?;
            let mut data = [0; 128];
            let (n, from) = relay.recv_from(&mut data)?;
            assert_eq!(&data[..n], &[0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 42]);
            relay.send_to(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 99], from)?;
            let mut end = [0];
            assert_eq!(control.read(&mut end)?, 0);
            Ok(())
        });
        let association =
            Socks5Client::new(proxy, Duration::from_secs(3), None)?.associate_udp()?;
        association.set_read_timeout(Some(Duration::from_secs(3)))?;
        let dest = Address::Ip("1.2.3.4:53".parse().unwrap());
        assert_eq!(association.send_to(&[42], &dest)?, 1);
        let (body, sender) = association.receive()?;
        assert_eq!(body, [99]);
        assert_eq!(sender, dest);
        drop(association);
        server.join().unwrap()?;
        Ok(())
    }
}
