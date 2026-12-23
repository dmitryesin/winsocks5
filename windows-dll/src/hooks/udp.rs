#![allow(clippy::too_many_arguments)]
use super::*;
use completion::Operation;
use std::collections::VecDeque;
use winsocks5_core::{decode_udp, encode_udp};

struct Job {
    cancelled: Arc<AtomicBool>,
    run: Box<dyn FnOnce() + Send>,
}
#[derive(Default)]
struct Queue {
    jobs: Mutex<VecDeque<Job>>,
    available: Condvar,
    running: AtomicBool,
}
impl Queue {
    fn submit(
        self: &Arc<Self>,
        cancelled: Arc<AtomicBool>,
        run: Box<dyn FnOnce() + Send>,
    ) -> Result<()> {
        let mut queue = self.jobs.lock().unwrap();
        if !self.running.load(Ordering::Relaxed) {
            let owner = self.clone();
            thread::Builder::new()
                .spawn(move || internal(|| owner.consume()))
                .map_err(|_| WSAENOBUFS)?;
            self.running.store(true, Ordering::Relaxed);
        }
        queue.push_back(Job { cancelled, run });
        self.available.notify_one();
        Ok(())
    }
    fn consume(&self) {
        loop {
            let queue = self.jobs.lock().unwrap();
            let (mut queue, _) = self
                .available
                .wait_timeout_while(queue, Duration::from_secs(1), |q| q.is_empty())
                .unwrap();
            let Some(job) = queue.pop_front() else {
                self.running.store(false, Ordering::Relaxed);
                return;
            };
            drop(queue);
            (job.run)();
        }
    }
    fn cancel_queued(&self) {
        let mut jobs = self.jobs.lock().unwrap();
        let mut cancelled = Vec::new();
        let mut i = 0;
        while i < jobs.len() {
            if jobs[i].cancelled.load(Ordering::Acquire) {
                cancelled.push(jobs.remove(i).unwrap());
            } else {
                i += 1;
            }
        }
        drop(jobs);
        for job in cancelled {
            (job.run)()
        }
    }
}

#[derive(Default)]
pub(super) struct Session {
    relay: OnceLock<Result<(TcpStream, SocketAddr)>>,
    starting: AtomicBool,
    pub(super) closed: AtomicBool,
    sends: Arc<Queue>,
    reads: Arc<Queue>,
}
impl Session {
    pub(super) fn cancel_queued(&self) {
        self.reads.cancel_queued();
        self.sends.cancel_queued();
    }
    pub(super) fn starting(&self) -> bool {
        self.starting.load(Ordering::Acquire) && self.relay.get().is_none()
    }
    fn open(&self) -> Result<SocketAddr> {
        let (control, relay) = self
            .relay
            .get_or_init(|| config().client.udp_relay().map_err(error))
            .as_ref()
            .map_err(|e| *e)?;
        let mut fd = WSAPOLLFD {
            fd: control.as_raw_socket() as _,
            events: POLLIN,
            revents: 0,
        };
        match unsafe { WSAPoll(&mut fd, 1, 0) } {
            0 => Ok(*relay),
            SOCKET_ERROR => Err(last()),
            _ => Err(WSAECONNRESET),
        }
    }
    fn relay(&self) -> Option<SocketAddr> {
        self.relay.get()?.as_ref().ok().map(|(_, addr)| *addr)
    }
}
fn session(s: SOCKET) -> (Arc<Session>, bool) {
    let owner = state(s);
    let st = owner.lock().unwrap();
    (st.udp.clone(), st.nonblocking)
}
fn gate(s: SOCKET) -> Result<Option<SocketAddr>> {
    match phase(s) {
        Phase::Pending => Err(WSAEWOULDBLOCK),
        Phase::Failed(e) => Err(e),
        Phase::Connected(a) => Ok(Some(a)),
        Phase::Idle => Ok(None),
    }
}
pub(super) fn connect_peer(s: SOCKET, addr: SocketAddr) -> Result<()> {
    let mut local = SOCKADDR_STORAGE::default();
    let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
    if unsafe { getsockname(s, (&mut local as *mut SOCKADDR_STORAGE).cast(), &mut len) } != 0 {
        if last() != WSAEINVAL {
            return Err(last());
        }
        let any = SockAddr::from(if addr.is_ipv4() {
            SocketAddr::from(([0u8; 4], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        });
        if unsafe { bind(s, any.as_ptr().cast(), any.len()) } != 0 {
            return Err(last());
        }
    }
    state(s).lock().unwrap().phase = Phase::Connected(addr);
    Ok(())
}

fn relay_address(relay: SocketAddr, peer: SocketAddr) -> Result<SocketAddr> {
    match (relay.ip(), peer) {
        (std::net::IpAddr::V4(ip), SocketAddr::V6(_)) => {
            Ok(SocketAddr::new(ip.to_ipv6_mapped().into(), relay.port()))
        }
        (std::net::IpAddr::V6(_), SocketAddr::V4(_)) => Err(WSAEAFNOSUPPORT),
        _ => Ok(relay),
    }
}

fn transmit(
    s: SOCKET,
    session: &Arc<Session>,
    nonblocking: bool,
    packet: &[u8],
    peer: SocketAddr,
    flags: u32,
    op: Option<&Operation>,
) -> Result<()> {
    if nonblocking && session.relay.get().is_none() {
        if !session.starting.swap(true, Ordering::AcqRel) {
            let copy = session.clone();
            if thread::Builder::new()
                .spawn(move || {
                    internal(|| {
                        let _ = copy.open();
                        ready::writable(s, &copy);
                    })
                })
                .is_err()
            {
                session.starting.store(false, Ordering::Release);
                return Err(WSAENOBUFS);
            }
        }
        return Err(WSAEWOULDBLOCK);
    }
    let relay = SockAddr::from(relay_address(session.open()?, peer)?);
    if session.closed.load(Ordering::Acquire)
        || op.is_some_and(|op| op.cancelled.load(Ordering::Acquire))
    {
        return Err(WSA_OPERATION_ABORTED);
    }
    let sent = unsafe {
        sendto(
            s,
            packet.as_ptr(),
            packet.len() as i32,
            flags as i32,
            relay.as_ptr().cast(),
            relay.len() as i32,
        )
    };
    if sent < 0 {
        Err(last())
    } else if sent as usize != packet.len() {
        Err(WSAEMSGSIZE)
    } else {
        Ok(())
    }
}

fn buffers(p: *const WSABUF, n: u32) -> Result<Vec<(usize, usize)>> {
    if p.is_null() || n == 0 {
        return Err(WSAEFAULT);
    }
    let mut out = Vec::new();
    for b in unsafe { std::slice::from_raw_parts(p, n as usize) } {
        if b.len != 0 {
            if b.buf.is_null() {
                return Err(WSAEFAULT);
            }
            out.push((b.buf as usize, b.len as usize))
        }
    }
    Ok(out)
}

fn submit_send(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    flags: u32,
    peer: SocketAddr,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> Result<usize> {
    let mut body = Vec::new();
    for (ptr, len) in buffers(p, n)? {
        if body.len() + len > 65507 {
            return Err(WSAEMSGSIZE);
        }
        body.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, len) });
    }
    let packet = encode_udp(&body, &Address::Ip(peer)).map_err(|_| WSAEMSGSIZE)?;
    let count = body.len();
    let (session, nonblocking) = session(s);
    if ov.is_null() {
        transmit(s, &session, nonblocking, &packet, peer, flags, None)?;
        return Ok(count);
    }
    let socket = duplicate(s)?;
    let op = Operation::new(&state(s), ov, cb)?;
    let queue = session.sends.clone();
    queue.submit(
        op.cancelled.clone(),
        Box::new(move || {
            let result = if op.cancelled.load(Ordering::Acquire) {
                Err(WSA_OPERATION_ABORTED)
            } else {
                transmit(
                    socket.as_raw_socket() as _,
                    &session,
                    false,
                    &packet,
                    peer,
                    flags,
                    Some(&op),
                )
            };
            op.finish(result.map(|_| count), 0)
        }),
    )?;
    Err(WSA_IO_PENDING)
}

fn translated(s: SOCKET, to: *const SOCKADDR, len: i32) -> Result<Option<SocketAddr>> {
    let connected = gate(s)?;
    if kind(s) != SOCK_DGRAM {
        return Ok(None);
    }
    if to.is_null() {
        return Ok(connected);
    }
    Ok(address(to, len).filter(|a| !direct(*a)))
}

pub(super) fn send_to(s: SOCKET, p: *const u8, n: i32, f: i32, to: *const SOCKADDR, l: i32) -> i32 {
    let peer = match translated(s, to, l) {
        Ok(Some(a)) => a,
        Ok(None) => return unsafe { sendto(s, p, n, f, to, l) },
        Err(e) => return fail(e),
    };
    if n < 0 {
        return fail(WSAEINVAL);
    }
    let buf = WSABUF {
        buf: p.cast_mut(),
        len: n as u32,
    };
    submit_send(s, &buf, 1, f as u32, peer, null_mut(), None).map_or_else(fail, |n| n as i32)
}
pub(super) fn send_data(s: SOCKET, p: *const u8, n: i32, f: i32) -> i32 {
    if matches!(phase(s), Phase::Idle)
        || matches!(phase(s), Phase::Connected(_)) && kind(s) != SOCK_DGRAM
    {
        return unsafe { send(s, p, n, f) };
    }
    send_to(s, p, n, f, ptr::null(), 0)
}

fn answer(result: Result<usize>, out: *mut u32) -> i32 {
    match result {
        Err(e) => fail(e),
        Ok(count) => {
            if !out.is_null() {
                unsafe { *out = count as u32 }
            };
            0
        }
    }
}
pub(super) fn wsa_send_to(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    sent: *mut u32,
    f: u32,
    to: *const SOCKADDR,
    l: i32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> i32 {
    match translated(s, to, l) {
        Ok(Some(peer)) => answer(submit_send(s, p, n, f, peer, ov, cb), sent),
        Ok(None) => unsafe { WSASendTo(s, p, n, sent, f, to, l, ov, cb) },
        Err(e) => fail(e),
    }
}
pub(super) fn wsa_send(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    sent: *mut u32,
    f: u32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> i32 {
    match translated(s, ptr::null(), 0) {
        Ok(Some(peer)) => answer(submit_send(s, p, n, f, peer, ov, cb), sent),
        Ok(None) => unsafe { WSASend(s, p, n, sent, f, ov, cb) },
        Err(e) => fail(e),
    }
}

struct Receive {
    session: Arc<Session>,
    peer: Option<SocketAddr>,
    buffers: Vec<(usize, usize)>,
    from: usize,
    len: usize,
    flags: u32,
}
impl Receive {
    fn read(&mut self, s: SOCKET, op: Option<&Operation>) -> Result<usize> {
        let mut packet = vec![0; 65535];
        loop {
            let mut source = SOCKADDR_STORAGE::default();
            let raw = (&mut source as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>();
            let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
            let mut flags = self.flags;
            let count = if let Some(op) = op {
                if op.cancelled.load(Ordering::Acquire) {
                    return Err(WSA_OPERATION_ABORTED);
                }
                read_pending(s, &mut packet, raw, &mut len, &mut flags, op)?
            } else {
                let n = unsafe {
                    recvfrom(
                        s,
                        packet.as_mut_ptr(),
                        packet.len() as i32,
                        flags as i32,
                        raw,
                        &mut len,
                    )
                };
                if n < 0 {
                    return Err(last());
                }
                flags = 0;
                n as usize
            };
            let source = address(raw, len).ok_or(WSAEAFNOSUPPORT)?;
            let wire = &packet[..count];
            let (body, source) = if self
                .session
                .relay()
                .is_some_and(|relay| relay_address(relay, source) == Ok(source))
            {
                let (data, Address::Ip(peer)) = decode_udp(wire).map_err(|_| WSAEINVAL)? else {
                    return Err(WSAEAFNOSUPPORT);
                };
                (data, peer)
            } else if self.peer.is_none() && (self.session.relay().is_none() || direct(source)) {
                (wire, source)
            } else {
                if self.flags & MSG_PEEK as u32 != 0 {
                    return Err(WSAEWOULDBLOCK);
                }
                continue;
            };
            if self.peer.is_some_and(|a| a != source) {
                if self.flags & MSG_PEEK as u32 != 0 {
                    return Err(WSAEWOULDBLOCK);
                }
                continue;
            }
            if self.from != 0 {
                put_address(source, self.from as _, self.len as _)?
            }
            self.flags = flags;
            let mut copied = 0;
            for &(out, n) in &self.buffers {
                let n = n.min(body.len() - copied);
                unsafe { ptr::copy_nonoverlapping(body.as_ptr().add(copied), out as *mut u8, n) }
                copied += n;
            }
            if copied < body.len() {
                return Err(WSAEMSGSIZE);
            }
            return Ok(copied);
        }
    }
}

fn read_pending(
    s: SOCKET,
    packet: &mut [u8],
    from: *mut SOCKADDR,
    len: &mut i32,
    flags: &mut u32,
    op: &Operation,
) -> Result<usize> {
    let event = unsafe { WSACreateEvent() };
    if event == 0 {
        return Err(last());
    }
    let mut ov = OVERLAPPED {
        hEvent: (event | 1) as HANDLE,
        ..Default::default()
    };
    let buf = WSABUF {
        buf: packet.as_mut_ptr(),
        len: packet.len() as u32,
    };
    let mut bytes = 0;
    let rc = unsafe { WSARecvFrom(s, &buf, 1, &mut bytes, flags, from, len, &mut ov, None) };
    let result = if rc == 0 {
        Ok(bytes as usize)
    } else if last() != WSA_IO_PENDING {
        Err(last())
    } else {
        while unsafe { WaitForSingleObject(event as _, 20) } == WAIT_TIMEOUT {
            if op.cancelled.load(Ordering::Acquire) {
                unsafe { CancelIoEx(s as HANDLE, &ov) };
                break;
            }
        }
        if unsafe { WSAGetOverlappedResult(s, &ov, &mut bytes, 1, flags) } != 0 {
            Ok(bytes as usize)
        } else {
            Err(last())
        }
    };
    unsafe { WSACloseEvent(event) };
    result
}

fn submit_receive(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    flags: *mut u32,
    from: *mut SOCKADDR,
    len: *mut i32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> Result<usize> {
    if flags.is_null() || (!from.is_null() && len.is_null()) {
        return Err(WSAEFAULT);
    }
    let mut request = Receive {
        session: session(s).0,
        peer: gate(s)?,
        buffers: buffers(p, n)?,
        from: from as usize,
        len: len as usize,
        flags: unsafe { *flags },
    };
    if ov.is_null() {
        let result = request.read(s, None);
        unsafe { *flags = request.flags };
        return result;
    }
    let socket = duplicate(s)?;
    let op = Operation::new(&state(s), ov, cb)?;
    let queue = request.session.reads.clone();
    queue.submit(
        op.cancelled.clone(),
        Box::new(move || {
            let result = request.read(socket.as_raw_socket() as _, Some(&op));
            op.finish(result, request.flags);
        }),
    )?;
    Err(WSA_IO_PENDING)
}
pub(super) fn recv_from(
    s: SOCKET,
    p: *mut u8,
    n: i32,
    f: i32,
    from: *mut SOCKADDR,
    l: *mut i32,
) -> i32 {
    if let Err(e) = gate(s) {
        return fail(e);
    }
    if kind(s) != SOCK_DGRAM {
        return unsafe { recvfrom(s, p, n, f, from, l) };
    }
    if n < 0 {
        return fail(WSAEINVAL);
    }
    let buf = WSABUF {
        buf: p,
        len: n as u32,
    };
    submit_receive(s, &buf, 1, &mut (f as u32), from, l, null_mut(), None)
        .map_or_else(fail, |n| n as i32)
}
pub(super) fn receive(s: SOCKET, p: *mut u8, n: i32, f: i32) -> i32 {
    if let Err(e) = gate(s) {
        return fail(e);
    }
    if kind(s) != SOCK_DGRAM {
        return unsafe { recv(s, p, n, f) };
    }
    recv_from(s, p, n, f, null_mut(), null_mut())
}
pub(super) fn wsa_recv_from(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    read: *mut u32,
    f: *mut u32,
    from: *mut SOCKADDR,
    l: *mut i32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> i32 {
    if let Err(e) = gate(s) {
        return fail(e);
    }
    if kind(s) != SOCK_DGRAM {
        return unsafe { WSARecvFrom(s, p, n, read, f, from, l, ov, cb) };
    }
    answer(submit_receive(s, p, n, f, from, l, ov, cb), read)
}
pub(super) fn wsa_recv(
    s: SOCKET,
    p: *const WSABUF,
    n: u32,
    read: *mut u32,
    f: *mut u32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> i32 {
    if let Err(e) = gate(s) {
        return fail(e);
    }
    if kind(s) != SOCK_DGRAM {
        return unsafe { WSARecv(s, p, n, read, f, ov, cb) };
    }
    answer(
        submit_receive(s, p, n, f, null_mut(), null_mut(), ov, cb),
        read,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn cancelled_queued_job_completes_while_active_job_is_blocked() {
        let queue = Arc::new(Queue::default());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        queue
            .submit(
                Arc::new(AtomicBool::new(false)),
                Box::new(move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }),
            )
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        queue
            .submit(
                cancelled.clone(),
                Box::new(move || {
                    done_tx.send(()).unwrap();
                }),
            )
            .unwrap();
        cancelled.store(true, Ordering::Release);
        queue.cancel_queued();
        let completed = done_rx.recv_timeout(Duration::from_secs(2));
        release_tx.send(()).unwrap();
        completed.expect("queued cancellation waited for active operation");
    }
}
