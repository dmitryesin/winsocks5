// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use completion::Operation;
use std::io::{Read, Write};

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
    let Some(addr) = (unsafe { address(p, n) }).filter(|a| !direct(*a)) else {
        return unsafe { CONNECT_EX.get().unwrap()(s, p, n, data, size, sent, ov) };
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
    let proxy = family.transport_address(config().proxy)?;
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
    if !asynchronous {
        return run(s, &entry, socket, proxy, addr, &initial, None);
    }
    let pending = if op.is_some() {
        WSA_IO_PENDING
    } else {
        WSAEWOULDBLOCK
    };
    let owner = entry.clone();
    if thread::Builder::new()
        .spawn(move || {
            internal(|| {
                let result = run(s, &owner, socket, proxy, addr, &initial, op.as_ref());
                if let Some(op) = op {
                    op.finish(result.map(|_| initial.len()), 0)
                }
            })
        })
        .is_err()
    {
        finish(s, &entry, addr, Err(WSAENOBUFS));
        return Err(WSAENOBUFS);
    }
    Err(pending)
}
struct Handshake<'a> {
    stream: &'a TcpStream,
    entry: &'a Entry,
    op: Option<&'a Operation>,
    deadline: Instant,
}
impl Handshake<'_> {
    fn check(&self) -> io::Result<()> {
        if self.entry.lock().unwrap().closed
            || self
                .op
                .is_some_and(|op| op.cancelled.load(Ordering::Acquire))
        {
            return Err(io::Error::from_raw_os_error(WSA_OPERATION_ABORTED));
        }
        if Instant::now() >= self.deadline {
            return Err(io::Error::from_raw_os_error(WSAETIMEDOUT));
        }
        Ok(())
    }
    fn wait(&self, events: i16) -> io::Result<()> {
        let mut fd = WSAPOLLFD {
            fd: self.stream.as_raw_socket() as _,
            events,
            revents: 0,
        };
        loop {
            self.check()?;
            let ms = self
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 20);
            match unsafe { WSAPoll(&mut fd, 1, ms as i32) } {
                SOCKET_ERROR => return Err(io::Error::from_raw_os_error(last())),
                0 => continue,
                _ => return self.check(),
            }
        }
    }
    fn connect(&mut self, proxy: SocketAddr) -> io::Result<()> {
        self.check()?;
        self.stream.set_nonblocking(true)?;
        match SockRef::from(self.stream).connect(&proxy.into()) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.wait(POLLOUT)?;
                if let Some(err) = self.stream.take_error()? {
                    return Err(err);
                }
                Ok(())
            }
            other => other,
        }
    }
    fn transfer(&self, events: i16, mut f: impl FnMut() -> io::Result<usize>) -> io::Result<usize> {
        loop {
            self.check()?;
            match f() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait(events)?,
                other => return other,
            }
        }
    }
}
impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.transfer(POLLIN, || (&*self.stream).read(buf))
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transfer(POLLOUT, || (&*self.stream).write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn run(
    s: SOCKET,
    entry: &Entry,
    socket: Socket,
    proxy: SocketAddr,
    addr: SocketAddr,
    initial: &[u8],
    op: Option<&Operation>,
) -> Result<()> {
    let timeout = config().timeout;
    let stream = TcpStream::from(socket);
    let mut transport = Handshake {
        stream: &stream,
        entry,
        op,
        deadline: Instant::now() + timeout,
    };
    let mut negotiate = || -> io::Result<()> {
        transport.connect(proxy)?;
        let client = Socks5Client::new(proxy, timeout, config().credentials.clone())?;
        client.negotiate_transport(
            stream.peer_addr()?,
            &mut transport,
            &Address::Ip(canonical_address(addr)),
        )?;
        transport.write_all(initial)
    };
    let result = negotiate()
        .and(stream.set_nonblocking(entry.lock().unwrap().nonblocking))
        .map_err(error);
    if result.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    finish(s, entry, addr, result);
    result
}

fn finish(s: SOCKET, entry: &Entry, addr: SocketAddr, result: Result<()>) {
    let sockets = SOCKETS.lock().unwrap();
    if sockets
        .get(&s)
        .is_none_or(|current| !Arc::ptr_eq(current, entry))
    {
        return;
    }
    let mut st = entry.lock().unwrap();
    let err = result.err().unwrap_or(0);
    st.phase = if err == 0 {
        Phase::Connected(addr)
    } else {
        Phase::Failed(err)
    };
    st.error = err;
    st.notification.resume(s, &mut st, err);
}
