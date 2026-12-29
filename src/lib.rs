// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! SOCKS5 client with blocking and resumable negotiation and UDP relay support.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

mod address;
mod tcp;
mod udp;

pub use address::Address;
pub use tcp::{ConnectHandshake, ConnectProgress, UdpAssociateHandshake};
pub use udp::{UdpAssociation, decode_udp, encode_udp, encode_udp_header, udp_packet_len};

/// Username and password bytes for SOCKS5 authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: Vec<u8>,
    pub password: Vec<u8>,
}

/// A SOCKS5 client with a fixed proxy, timeout, and optional credentials.
#[derive(PartialEq, Eq)]
pub struct Socks5Client {
    proxy: SocketAddr,
    timeout: Duration,
    credentials: Option<Credentials>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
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

    /// The configured SOCKS5 server.
    pub fn proxy(&self) -> SocketAddr {
        self.proxy
    }

    /// The timeout for connecting to the proxy and each blocking handshake I/O operation.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn open(&self) -> io::Result<TcpStream> {
        let stream = TcpStream::connect_timeout(&self.proxy, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        Ok(stream)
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
        let mut handshake = tcp::Handshake::connect(destination, self.credentials.as_ref())?;
        if peer != self.proxy {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stream is not connected to configured proxy",
            ));
        }
        handshake.run(stream)
    }

    pub fn connect(&self, destination: &Address) -> io::Result<TcpStream> {
        let mut handshake = tcp::Handshake::connect(destination, self.credentials.as_ref())?;
        let mut stream = self.open()?;
        handshake.run(&mut stream)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};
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
