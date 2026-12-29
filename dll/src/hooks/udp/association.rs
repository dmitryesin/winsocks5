// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use winsocks5_core::{ConnectProgress, UdpAssociateHandshake};

#[derive(Default)]
pub(super) struct Opening {
    state: Mutex<OpenState>,
    changed: Condvar,
}

#[derive(Default)]
struct OpenState {
    driving: bool,
    waiters: usize,
    parked: Option<Box<Attempt>>,
}

impl Opening {
    pub(super) fn open(&self, session: &Session, op: Option<&Operation>) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.waiters += 1;
        let result = loop {
            if cancelled(session, op) {
                break Err(WSA_OPERATION_ABORTED);
            }
            if let Some(result) = session.relay.get() {
                break result.as_ref().map(|_| ()).map_err(|&err| err);
            }
            if state.driving {
                state = self.changed.wait_timeout(state, UDP_WAIT_SLICE).unwrap().0;
                continue;
            }

            state.driving = true;
            let mut attempt = state.parked.take();
            drop(state);
            let result = if let Some(attempt) = attempt.as_mut() {
                attempt.run(session, op)
            } else {
                Attempt::start().and_then(|started| {
                    attempt = Some(Box::new(started));
                    attempt.as_mut().unwrap().run(session, op)
                })
            };
            state = self.state.lock().unwrap();
            state.driving = false;
            if session.closed.load(Ordering::Acquire) {
                state.parked = attempt;
                break Err(WSA_OPERATION_ABORTED);
            }
            match result {
                Err(WSA_OPERATION_ABORTED) if cancelled(session, op) => {
                    state.parked = attempt;
                    break result.map(|_| ());
                }
                Ok(relay) => {
                    let control = attempt.take().unwrap().stream;
                    let _ = session.relay.set(Ok((control, relay)));
                    break Ok(());
                }
                Err(err) => {
                    let _ = session.relay.set(Err(err));
                    state.parked = attempt;
                    break Err(err);
                }
            }
        };
        state.waiters -= 1;
        let unused = self.take_unused(session, &mut state);
        self.changed.notify_all();
        drop(state);
        drop(unused);
        result
    }

    fn take_unused(&self, session: &Session, state: &mut OpenState) -> Option<Box<Attempt>> {
        if state.parked.is_some()
            && (session.closed.load(Ordering::Acquire)
                || session.relay.get().is_some()
                || (state.waiters == 0 && !session.sends.has_waiting()))
        {
            state.parked.take()
        } else {
            None
        }
    }

    pub(super) fn cancel(&self, session: &Session) {
        let unused = {
            let mut state = self.state.lock().unwrap();
            let unused = self.take_unused(session, &mut state);
            self.changed.notify_all();
            unused
        };
        drop(unused);
    }
}

pub(super) fn cancelled(session: &Session, op: Option<&Operation>) -> bool {
    session.closed.load(Ordering::Acquire)
        || op.is_some_and(|op| op.cancelled.load(Ordering::Acquire))
}

enum Stage {
    Connecting,
    Negotiating(UdpAssociateHandshake<'static>),
    Resolving(resolve::Lookup),
}

struct Attempt {
    stream: TcpStream,
    stage: Stage,
    deadline: Instant,
    events: Option<i16>,
}

impl Attempt {
    fn start() -> Result<Self> {
        let client = &config().client;
        let deadline = Instant::now() + client.timeout();
        let stream = Socket::new(
            socket2::Domain::for_address(client.proxy()),
            socket2::Type::STREAM,
            None,
        )
        .map_err(error)?;
        stream.set_nonblocking(true).map_err(error)?;
        let events = match stream.connect(&client.proxy().into()) {
            Ok(()) => None,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Some(POLLOUT),
            Err(err) => return Err(error(err)),
        };
        Ok(Self {
            stream: stream.into(),
            stage: Stage::Connecting,
            deadline,
            events,
        })
    }

    fn run(&mut self, session: &Session, op: Option<&Operation>) -> Result<SocketAddr> {
        loop {
            if cancelled(session, op) {
                return Err(WSA_OPERATION_ABORTED);
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(WSAETIMEDOUT);
            }
            let timeout = remaining.min(UDP_WAIT_SLICE).as_millis().max(1) as u32;
            if let Some(events) = self.events {
                let mut fd = WSAPOLLFD {
                    fd: self.stream.as_raw_socket() as _,
                    events,
                    revents: 0,
                };
                match unsafe { WSAPoll(&mut fd, 1, timeout as i32) } {
                    SOCKET_ERROR => return Err(last()),
                    0 => continue,
                    _ => self.events = None,
                }
                continue;
            }

            let relay = match &mut self.stage {
                Stage::Connecting => {
                    if let Some(err) = self.stream.take_error().map_err(error)? {
                        return Err(error(err));
                    }
                    self.stage = Stage::Negotiating(config().client.udp_associate_handshake());
                    continue;
                }
                Stage::Negotiating(handshake) => {
                    match handshake.advance(&mut &self.stream).map_err(error)? {
                        ConnectProgress::Read => {
                            self.events = Some(POLLIN);
                            continue;
                        }
                        ConnectProgress::Write => {
                            self.events = Some(POLLOUT);
                            continue;
                        }
                        ConnectProgress::Complete => match handshake.take_relay().unwrap() {
                            Address::Ip(addr) => addr,
                            Address::Domain(name, port) => {
                                if port == 0 {
                                    return Err(WSAECONNREFUSED);
                                }
                                self.stage = Stage::Resolving(resolve::Lookup::start(&name, port)?);
                                continue;
                            }
                        },
                    }
                }
                Stage::Resolving(lookup) => match lookup.wait(timeout)? {
                    Some(addr) => addr,
                    None => continue,
                },
            };
            if relay.port() == 0 {
                return Err(WSAECONNREFUSED);
            }
            if Instant::now() >= self.deadline {
                return Err(WSAETIMEDOUT);
            }
            let mut endpoint = relay;
            if relay.ip().is_unspecified() {
                endpoint = config().client.proxy();
                endpoint.set_port(relay.port());
            }
            return Ok(endpoint);
        }
    }
}
