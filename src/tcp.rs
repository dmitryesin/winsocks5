// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! TCP control channel for both CONNECT and UDP ASSOCIATE.

use crate::address::{
    check_domain, domain_length, encode_address, encoded_address_len, read_address,
    validate_destination,
};
use crate::{Address, Credentials, invalid};
use std::borrow::Borrow;
use std::io::{self, Read, Write};

const SOCKS_VERSION: u8 = 5;
const AUTH_NONE: u8 = 0;
const AUTH_PASSWORD: u8 = 2;
const AUTH_VERSION: u8 = 1;
const COMMAND_CONNECT: u8 = 1;
const COMMAND_UDP_ASSOCIATE: u8 = 3;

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

fn encode_request(command: u8, destination: &Address, output: &mut Vec<u8>) {
    output.extend_from_slice(&[SOCKS_VERSION, command, 0]);
    encode_address(destination, output);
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

/// Readiness needed to resume a SOCKS5 handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectProgress {
    Read,
    Write,
    Complete,
}

enum Phase {
    Greeting,
    Method,
    Credentials,
    Authentication,
    Request,
    Reply,
    AddressType,
    DomainLength,
    Address,
    Complete,
}

/// SOCKS5 CONNECT negotiation that can resume after a partial read or write.
pub struct ConnectHandshake<'a>(Handshake<'a>);

/// SOCKS5 UDP ASSOCIATE negotiation that can resume after a partial read or write.
pub struct UdpAssociateHandshake<'a>(Handshake<'a>);

pub(super) struct Handshake<'a, A = Address> {
    command: u8,
    phase: Phase,
    destination: A,
    credentials: Option<&'a Credentials>,
    frame: Vec<u8>,
    offset: usize,
    relay: Option<Address>,
}

impl<'a> ConnectHandshake<'a> {
    pub(super) fn new(
        destination: Address,
        credentials: Option<&'a Credentials>,
    ) -> io::Result<Self> {
        Handshake::connect(destination, credentials).map(Self)
    }

    /// Advances the handshake until it finishes or the transport returns `WouldBlock`.
    ///
    /// Retains partial frames and reads exactly through the SOCKS5 reply.
    /// The caller discards the handshake if an error is returned.
    pub fn advance(&mut self, stream: &mut (impl Read + Write)) -> io::Result<ConnectProgress> {
        self.0.advance(stream)
    }
}

impl<'a> UdpAssociateHandshake<'a> {
    pub(super) fn new(bind: Address, credentials: Option<&'a Credentials>) -> Self {
        // The client's UDP bind address is always a plain IPv4 or IPv6 wildcard.
        Self(Handshake::new(COMMAND_UDP_ASSOCIATE, bind, credentials).unwrap())
    }

    /// Advances the handshake until it finishes or the transport returns `WouldBlock`.
    pub fn advance(&mut self, stream: &mut (impl Read + Write)) -> io::Result<ConnectProgress> {
        self.0.advance(stream)
    }

    pub(super) fn finish(mut self, stream: &mut (impl Read + Write)) -> io::Result<Address> {
        self.0.run(stream)?;
        self.take_relay()
            .ok_or_else(|| invalid("missing relay address"))
    }

    /// Takes the relay address after a successful handshake.
    pub fn take_relay(&mut self) -> Option<Address> {
        self.0.relay.take()
    }
}

impl<'a, A: Borrow<Address>> Handshake<'a, A> {
    pub(super) fn connect(
        destination: A,
        credentials: Option<&'a Credentials>,
    ) -> io::Result<Self> {
        Self::new(COMMAND_CONNECT, destination, credentials)
    }

    fn new(command: u8, destination: A, credentials: Option<&'a Credentials>) -> io::Result<Self> {
        let length = if command == COMMAND_CONNECT {
            validate_destination(destination.borrow())?
        } else {
            encoded_address_len(destination.borrow())?
        };
        let mut frame = Vec::with_capacity(3 + length);
        frame.extend_from_slice(&greeting(credentials));
        Ok(Self {
            command,
            phase: Phase::Greeting,
            destination,
            credentials,
            frame,
            offset: 0,
            relay: None,
        })
    }

    fn read(&mut self, phase: Phase, length: usize) {
        self.phase = phase;
        self.frame.resize(length, 0);
    }

    fn read_tail(&mut self, phase: Phase, length: usize) {
        self.offset = self.frame.len();
        self.read(phase, self.offset + length);
    }

    fn request(&mut self) {
        self.phase = Phase::Request;
        self.frame.clear();
        encode_request(self.command, self.destination.borrow(), &mut self.frame);
    }

    fn writing(&self) -> bool {
        matches!(
            self.phase,
            Phase::Greeting | Phase::Credentials | Phase::Request
        )
    }

    fn advance(&mut self, stream: &mut (impl Read + Write)) -> io::Result<ConnectProgress> {
        match self.run(stream) {
            Ok(()) => Ok(ConnectProgress::Complete),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(if self.writing() {
                ConnectProgress::Write
            } else {
                ConnectProgress::Read
            }),
            Err(err) => Err(err),
        }
    }

    // Only the resumable API translates WouldBlock into a readiness request.
    // Blocking callers need the original transport error, including the OS code.
    pub(super) fn run(&mut self, stream: &mut (impl Read + Write)) -> io::Result<()> {
        loop {
            if matches!(self.phase, Phase::Complete) {
                return Ok(());
            }
            let writing = self.writing();
            while self.offset < self.frame.len() {
                let result = if writing {
                    stream.write(&self.frame[self.offset..])
                } else {
                    stream.read(&mut self.frame[self.offset..])
                };
                match result {
                    Ok(0) if writing => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => self.offset += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }

            self.offset = 0;
            match self.phase {
                Phase::Greeting => self.read(Phase::Method, 2),
                Phase::Method => {
                    check_method(&self.frame, self.credentials)?;
                    if let Some(credentials) = self.credentials {
                        self.frame.clear();
                        encode_credentials(credentials, &mut self.frame);
                        self.phase = Phase::Credentials;
                    } else {
                        self.request();
                    }
                }
                Phase::Credentials => self.read(Phase::Authentication, 2),
                Phase::Authentication => {
                    check_authentication(&self.frame)?;
                    self.request();
                }
                Phase::Request => self.read(Phase::Reply, 3),
                Phase::Reply => {
                    check_reply([self.frame[0], self.frame[1], self.frame[2]])?;
                    self.read(Phase::AddressType, 1);
                }
                Phase::AddressType => match self.frame[0] {
                    1 => self.read_tail(Phase::Address, 6),
                    4 => self.read_tail(Phase::Address, 18),
                    3 => self.read_tail(Phase::DomainLength, 1),
                    _ => return Err(invalid("unknown SOCKS5 address type")),
                },
                Phase::DomainLength => {
                    let length = domain_length(self.frame[1])?;
                    self.read_tail(Phase::Address, length + 2);
                }
                Phase::Address => {
                    if self.command == COMMAND_UDP_ASSOCIATE {
                        self.relay = Some(read_address(&mut &self.frame[..])?);
                    } else if self.frame[0] == 3 {
                        check_domain(&self.frame[2..self.frame.len() - 2])?;
                    }
                    self.phase = Phase::Complete;
                }
                Phase::Complete => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::SocketAddr;

    struct Fragmented<'a> {
        input: Cursor<&'a [u8]>,
        output: Vec<u8>,
        read_ready: bool,
        write_ready: bool,
    }

    impl Read for Fragmented<'_> {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            self.read_ready = !self.read_ready;
            if self.read_ready {
                self.input.read(&mut data[..1])
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }

    impl Write for Fragmented<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.write_ready = !self.write_ready;
            if self.write_ready {
                self.output.push(data[0]);
                Ok(1)
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn blocking_transport_rejects_wrong_peer_and_preserves_would_block() -> io::Result<()> {
        let proxy = SocketAddr::from(([127, 0, 0, 1], 1080));
        let client = crate::Socks5Client::new(proxy, std::time::Duration::from_secs(1), None)?;
        let target = Address::Domain("example.test".into(), 443);
        let mut stream = Fragmented {
            input: Cursor::new(&[]),
            output: Vec::new(),
            read_ready: false,
            write_ready: false,
        };
        let other = SocketAddr::from(([127, 0, 0, 1], 1081));
        assert_eq!(
            client
                .negotiate_transport(other, &mut stream, &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(stream.output.is_empty());
        assert_eq!(
            client
                .negotiate_transport(proxy, &mut stream, &target)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(stream.output, [5]);
        Ok(())
    }

    #[test]
    fn handshake_resumes_reads_and_writes_without_consuming_payload() -> io::Result<()> {
        let credentials = Credentials {
            username: b"user".to_vec(),
            password: b"pass".to_vec(),
        };
        let destination = Address::Ip(SocketAddr::from(([192, 0, 2, 3], 443)));
        let reply = b"\x05\x02\x01\x00\x05\x00\x00\x03\x03foo\x00\x01payload";
        let mut stream = Fragmented {
            input: Cursor::new(reply.as_slice()),
            output: Vec::new(),
            read_ready: true,
            write_ready: true,
        };
        let mut handshake = ConnectHandshake::new(destination, Some(&credentials))?;
        let mut reads = 0;
        let mut writes = 0;
        loop {
            match handshake.advance(&mut stream)? {
                ConnectProgress::Read => reads += 1,
                ConnectProgress::Write => writes += 1,
                ConnectProgress::Complete => break,
            }
        }
        assert!(reads > 1 && writes > 1);
        assert_eq!(
            stream.output,
            b"\x05\x01\x02\x01\x04user\x04pass\x05\x01\x00\x01\xc0\x00\x02\x03\x01\xbb"
        );
        let mut payload = Vec::new();
        stream.input.read_to_end(&mut payload)?;
        assert_eq!(payload, b"payload");
        Ok(())
    }

    #[test]
    fn udp_associate_parses_fragmented_relay_address() -> io::Result<()> {
        let reply = b"\x05\x00\x05\x00\x00\x03\x05relay\x12\x34";
        let mut stream = Fragmented {
            input: Cursor::new(reply.as_slice()),
            output: Vec::new(),
            read_ready: true,
            write_ready: true,
        };
        let mut handshake =
            UdpAssociateHandshake::new(Address::Ip(SocketAddr::from(([0, 0, 0, 0], 0))), None);
        while handshake.advance(&mut stream)? != ConnectProgress::Complete {}
        assert_eq!(
            stream.output,
            b"\x05\x01\x00\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00"
        );
        assert_eq!(
            handshake.take_relay(),
            Some(Address::Domain("relay".into(), 0x1234))
        );
        Ok(())
    }
}
