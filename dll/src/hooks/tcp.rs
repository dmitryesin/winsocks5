// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use completion::Operation;
use std::io::Write;
use winsocks5_core::{ConnectHandshake, ConnectProgress};

mod dispatcher;

const INITIAL_SEND_BUDGET: usize = 512 * 1024;
const INITIAL_SEND_TAIL: usize = 4 * 1024;

type ConnectEx = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
pub(super) static CONNECT_EX: OnceLock<ConnectEx> = OnceLock::new();

pub(super) fn connect_ex(
    s: SOCKET,
    p: *const SOCKADDR,
    n: i32,
    data: *const c_void,
    size: u32,
    sent: *mut u32,
    ov: *mut OVERLAPPED,
) -> i32 {
    let addr = match proxy_target(unsafe { address(p, n) }, SOCK_STREAM) {
        Ok(Some(addr)) => addr,
        Ok(None) => return unsafe { CONNECT_EX.get().unwrap()(s, p, n, data, size, sent, ov) },
        Err(e) => {
            fail(e);
            return 0;
        }
    };
    if ov.is_null() || addr.port() == 0 || kind(s) != SOCK_STREAM {
        fail(WSAEINVAL);
        return 0;
    }
    let mut local = SOCKADDR_STORAGE::default();
    if unsafe {
        getsockname(
            s,
            (&mut local as *mut SOCKADDR_STORAGE).cast(),
            &mut (size_of::<SOCKADDR_STORAGE>() as i32),
        )
    } != 0
    {
        return 0;
    }
    let initial = if data.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size as usize) }.to_vec()
    };
    let result = start(s, addr, ov, initial);
    if let Err(e) = result {
        fail(e);
        return 0;
    }
    1
}

fn check_phase(st: &State) -> Result<()> {
    if st.closed {
        return Err(WSA_OPERATION_ABORTED);
    }
    match st.phase {
        Phase::Pending => Err(WSAEALREADY),
        Phase::Connected(_) => Err(WSAEISCONN),
        Phase::Failed(e) => Err(e),
        Phase::Idle => Ok(()),
    }
}

pub(super) fn start(
    s: SOCKET,
    addr: SocketAddr,
    ov: *mut OVERLAPPED,
    initial: Vec<u8>,
) -> Result<()> {
    let mut sockets = SOCKETS.lock().unwrap();
    let entry = entry_locked(&mut sockets, s)?;
    check_phase(&entry.lock().unwrap())?;
    let borrowed = unsafe { BorrowedSocket::borrow_raw(s as _) };
    match SockRef::from(&borrowed).peer_addr() {
        Ok(_) => return Err(WSAEISCONN),
        Err(e) if e.raw_os_error() == Some(WSAENOTCONN) => {}
        Err(e) => return Err(error(e)),
    }
    let family = SocketFamily::of(s)?;
    family.check_destination(addr)?;
    let proxy = family.transport_address(config().client.proxy())?;
    let socket = duplicate(s)?;
    let op = if ov.is_null() {
        None
    } else {
        Some(Operation::new(&entry, ov, None)?)
    };
    let asynchronous = {
        let mut st = entry.lock().unwrap();
        check_phase(&st)?;
        st.notification.pause(s)?;
        st.phase = Phase::Pending;
        st.nonblocking || op.is_some()
    };
    drop(sockets);
    let job = Connection {
        original: s,
        entry,
        stream: socket.into(),
        proxy,
        destination: addr,
        initial,
        operation: op,
        deadline: Instant::now() + config().client.timeout(),
        stage: Stage::Start,
    };
    if !asynchronous {
        return job.run_blocking();
    }
    let pending = if job.operation.is_some() {
        WSA_IO_PENDING
    } else {
        WSAEWOULDBLOCK
    };
    dispatcher::submit(job)?;
    Err(pending)
}

pub(super) fn wake_dispatcher() {
    dispatcher::wake();
}

enum Stage {
    Start,
    Connecting,
    Negotiating(ConnectHandshake<'static>),
    Initial(usize),
}

struct Connection {
    original: SOCKET,
    entry: Entry,
    stream: TcpStream,
    proxy: SocketAddr,
    destination: SocketAddr,
    initial: Vec<u8>,
    operation: Option<Operation>,
    deadline: Instant,
    stage: Stage,
}

impl Connection {
    fn check(&self) -> Result<()> {
        if self.entry.lock().unwrap().closed
            || self
                .operation
                .as_ref()
                .is_some_and(|op| op.cancelled.load(Ordering::Acquire))
        {
            return Err(WSA_OPERATION_ABORTED);
        }
        if Instant::now() >= self.deadline {
            return Err(WSAETIMEDOUT);
        }
        Ok(())
    }

    fn pollfd(&self, events: i16) -> WSAPOLLFD {
        WSAPOLLFD {
            fd: self.stream.as_raw_socket() as _,
            events,
            revents: 0,
        }
    }

    fn advance(&mut self) -> io::Result<Option<i16>> {
        loop {
            self.check().map_err(io::Error::from_raw_os_error)?;
            match &mut self.stage {
                Stage::Start => {
                    self.stream.set_nonblocking(true)?;
                    self.stage = Stage::Connecting;
                    match SockRef::from(&self.stream).connect(&self.proxy.into()) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            return Ok(Some(POLLOUT));
                        }
                        result => result?,
                    }
                }
                Stage::Connecting => {
                    if let Some(error) = self.stream.take_error()? {
                        return Err(error);
                    }
                    if self.stream.peer_addr()? != self.proxy {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    let target = Address::Ip(
                        config()
                            .dns_target(self.destination.port())
                            .unwrap_or_else(|| canonical_address(self.destination)),
                    );
                    self.stage = Stage::Negotiating(config().client.connect_handshake(target)?);
                }
                Stage::Negotiating(handshake) => match handshake.advance(&mut &self.stream)? {
                    ConnectProgress::Read => return Ok(Some(POLLIN)),
                    ConnectProgress::Write => return Ok(Some(POLLOUT)),
                    ConnectProgress::Complete => self.stage = Stage::Initial(0),
                },
                Stage::Initial(sent) => {
                    let end = initial_send_end(*sent, self.initial.len());
                    while *sent < end {
                        match (&self.stream).write(&self.initial[*sent..end]) {
                            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                            Ok(n) => *sent += n,
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                                ) =>
                            {
                                return Ok(Some(POLLOUT));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    return Ok((*sent != self.initial.len()).then_some(POLLOUT));
                }
            }
        }
    }

    fn run_blocking(mut self) -> Result<()> {
        let result = (|| {
            while let Some(events) = self.advance().map_err(error)? {
                let mut fd = self.pollfd(events);
                loop {
                    self.check()?;
                    let timeout = poll_timeout(self.deadline, Instant::now());
                    match unsafe { WSAPoll(&mut fd, 1, timeout) } {
                        SOCKET_ERROR => return Err(last()),
                        0 => continue,
                        _ => break,
                    }
                }
            }
            Ok(())
        })();
        self.complete(result)
    }

    fn complete(self, result: Result<()>) -> Result<()> {
        let result = finish(
            self.original,
            &self.entry,
            self.destination,
            Some(&self.stream),
            self.operation.as_ref(),
            result,
        );
        if let Some(operation) = self.operation {
            operation.finish(result.map(|()| self.initial.len()), 0);
        }
        result
    }

    fn reject(self, err: i32) -> Result<()> {
        finish(
            self.original,
            &self.entry,
            self.destination,
            None,
            None,
            Err(err),
        )
    }
}

fn initial_send_end(sent: usize, len: usize) -> usize {
    if len - sent <= INITIAL_SEND_BUDGET + INITIAL_SEND_TAIL {
        len
    } else {
        sent + INITIAL_SEND_BUDGET
    }
}

fn poll_timeout(deadline: Instant, now: Instant) -> i32 {
    deadline
        .saturating_duration_since(now)
        .as_millis()
        .clamp(1, 20) as i32
}

fn finish(
    s: SOCKET,
    entry: &Entry,
    addr: SocketAddr,
    stream: Option<&TcpStream>,
    operation: Option<&Operation>,
    result: Result<()>,
) -> Result<()> {
    let sockets = SOCKETS.lock().unwrap();
    if sockets
        .get(&s)
        .is_none_or(|current| !Arc::ptr_eq(current, entry))
    {
        drop(sockets);
        if let Some(stream) = stream {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        return Err(result.err().unwrap_or(WSA_OPERATION_ABORTED));
    }
    let mut st = entry.lock().unwrap();
    let result = if operation.is_some_and(|op| op.cancelled.load(Ordering::Acquire)) {
        Err(WSA_OPERATION_ABORTED)
    } else {
        result
    };
    let result = if let Some(stream) = stream {
        let restored = stream.set_nonblocking(st.nonblocking).map_err(error);
        let result = result.and(restored);
        #[cfg(test)]
        test_gate::reach_for(test_gate::TCP_RESTORE_MODE, s);
        if result.is_err() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        result
    } else {
        result
    };
    let err = result.err().unwrap_or(0);
    st.phase = if err == 0 {
        Phase::Connected(addr)
    } else {
        Phase::Failed(err)
    };
    st.error = err;
    st.notification.resume(s, &mut st, err);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, os::windows::io::IntoRawSocket, sync::mpsc};

    #[test]
    fn initial_send_finishes_small_tails_within_a_bounded_turn() {
        let sent = INITIAL_SEND_BUDGET;
        for remaining in [
            0,
            4,
            INITIAL_SEND_BUDGET - 1,
            INITIAL_SEND_BUDGET,
            INITIAL_SEND_BUDGET + 1,
            INITIAL_SEND_BUDGET + INITIAL_SEND_TAIL,
        ] {
            assert_eq!(initial_send_end(sent, sent + remaining), sent + remaining);
        }
        assert_eq!(
            initial_send_end(sent, sent + INITIAL_SEND_BUDGET + INITIAL_SEND_TAIL + 1),
            sent + INITIAL_SEND_BUDGET
        );
    }

    #[test]
    fn overlapped_fionbio_defers_blocking_mode_until_tcp_completion() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(remote).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client.set_nonblocking(true).unwrap();
        let stream = client.try_clone().unwrap();
        let s = client.as_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        {
            let mut st = entry.lock().unwrap();
            st.phase = Phase::Pending;
            st.nonblocking = true;
        }

        let event = unsafe { WSACreateEvent() };
        assert_ne!(event, 0);
        let mut ov = OVERLAPPED {
            hEvent: event as HANDLE,
            ..Default::default()
        };
        let blocking = 0u32;
        let mut bytes = u32::MAX;
        assert_eq!(
            ready::wsa_ioctl(
                s,
                FIONBIO as u32,
                (&raw const blocking).cast(),
                size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut bytes,
                &mut ov,
                None
            ),
            0
        );
        assert_eq!(bytes, 0);
        let mut flags = 0;
        assert_eq!(
            unsafe { WSAGetOverlappedResult(s, &ov, &mut bytes, 0, &mut flags) },
            1
        );
        assert_eq!(unsafe { WSACloseEvent(event) }, 1);
        let mut data = [0];
        assert_eq!(
            client.read(&mut data).unwrap_err().raw_os_error(),
            Some(WSAEWOULDBLOCK)
        );

        finish(s, &entry, remote, Some(&stream), None, Ok(())).unwrap();
        assert_eq!(
            client.read(&mut data).unwrap_err().raw_os_error(),
            Some(WSAETIMEDOUT)
        );
        assert_eq!(close(client.into_raw_socket() as SOCKET), 0);
    }

    #[test]
    fn fionbio_during_tcp_completion_updates_the_native_socket() {
        for nonblocking in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let remote = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(remote).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            client.set_nonblocking(true).unwrap();
            let stream = client.try_clone().unwrap();
            let s = client.as_raw_socket() as SOCKET;
            let entry = state(s).unwrap();
            {
                let mut st = entry.lock().unwrap();
                st.nonblocking = !nonblocking;
                st.phase = Phase::Pending;
            }

            let (reached_tx, reached_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            test_gate::install_for(
                test_gate::TCP_RESTORE_MODE,
                s,
                Box::new(move || {
                    reached_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }),
            );

            thread::scope(move |scope| {
                let worker =
                    scope.spawn(move || finish(s, &entry, remote, Some(&stream), None, Ok(())));
                reached_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                let (started_tx, started_rx) = mpsc::channel();
                let (mode_tx, mode_rx) = mpsc::channel();
                scope.spawn(move || {
                    let mut mode = u32::from(nonblocking);
                    started_tx.send(()).unwrap();
                    let rc = if nonblocking {
                        ready::ioctl(s, FIONBIO, &mut mode)
                    } else {
                        ready::wsa_ioctl(
                            s,
                            FIONBIO as u32,
                            (&raw const mode).cast(),
                            4,
                            null_mut(),
                            0,
                            &mut 0,
                            null_mut(),
                            None,
                        )
                    };
                    mode_tx.send(rc).unwrap();
                });
                started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                let before_finish = mode_rx.recv_timeout(Duration::from_millis(100));
                release_tx.send(()).unwrap();
                let mode_result =
                    before_finish.or_else(|_| mode_rx.recv_timeout(Duration::from_secs(2)));
                worker.join().unwrap().unwrap();
                assert_eq!(mode_result.unwrap(), 0);

                let mut data = [0];
                let empty_read = client.read(&mut data).unwrap_err().raw_os_error();
                peer.write_all(b"x").unwrap();
                let ready = unsafe {
                    let mut fd = WSAPOLLFD {
                        fd: s,
                        events: POLLIN,
                        revents: 0,
                    };
                    WSAPoll(&mut fd, 1, 2000)
                };
                assert_eq!(ready, 1);
                let bytes = client.read(&mut data).unwrap();
                assert_eq!(close(client.into_raw_socket() as SOCKET), 0);
                assert_eq!(
                    empty_read,
                    Some(if nonblocking {
                        WSAEWOULDBLOCK
                    } else {
                        WSAETIMEDOUT
                    })
                );
                assert_eq!((bytes, data), (1, *b"x"));
                assert_eq!(before_finish, Err(mpsc::RecvTimeoutError::Timeout));
            });
        }
    }
}
