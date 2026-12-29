// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;

/// Readiness needed to resume a SOCKS5 CONNECT handshake.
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
    Domain,
    Complete,
}

/// SOCKS5 CONNECT negotiation that can resume after a partial read or write.
pub struct ConnectHandshake<'a> {
    phase: Phase,
    destination: Address,
    credentials: Option<&'a Credentials>,
    frame: Vec<u8>,
    offset: usize,
}

impl<'a> ConnectHandshake<'a> {
    pub(super) fn new(
        destination: Address,
        credentials: Option<&'a Credentials>,
    ) -> io::Result<Self> {
        let length = validate_destination(&destination)?;
        let mut frame = Vec::with_capacity(3 + length);
        frame.extend_from_slice(&greeting(credentials));
        Ok(Self {
            phase: Phase::Greeting,
            destination,
            credentials,
            frame,
            offset: 0,
        })
    }

    fn read(&mut self, phase: Phase, length: usize) {
        self.phase = phase;
        self.frame.resize(length, 0);
    }

    fn request(&mut self) {
        self.phase = Phase::Request;
        self.frame.clear();
        encode_request(COMMAND_CONNECT, &self.destination, &mut self.frame);
    }

    /// Advances the handshake until it finishes or the transport returns `WouldBlock`.
    ///
    /// Retains partial frames and reads exactly through the SOCKS5 reply.
    /// The caller discards the handshake if an error is returned.
    pub fn advance(&mut self, stream: &mut (impl Read + Write)) -> io::Result<ConnectProgress> {
        loop {
            if matches!(self.phase, Phase::Complete) {
                return Ok(ConnectProgress::Complete);
            }
            let writing = matches!(
                self.phase,
                Phase::Greeting | Phase::Credentials | Phase::Request
            );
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
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(if writing {
                            ConnectProgress::Write
                        } else {
                            ConnectProgress::Read
                        });
                    }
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
                    1 => self.read(Phase::Address, 6),
                    4 => self.read(Phase::Address, 18),
                    3 => self.read(Phase::DomainLength, 1),
                    _ => return Err(invalid("unknown SOCKS5 address type")),
                },
                Phase::DomainLength => {
                    let length = domain_length(self.frame[0])?;
                    self.read(Phase::Domain, length + 2);
                }
                Phase::Domain => {
                    check_domain(&self.frame[..self.frame.len() - 2])?;
                    self.phase = Phase::Complete;
                }
                Phase::Address => self.phase = Phase::Complete,
                Phase::Complete => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
}
