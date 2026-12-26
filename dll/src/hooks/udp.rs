// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

#![allow(clippy::too_many_arguments)]
use super::*;
use completion::Operation;
use std::collections::VecDeque;
use winsocks5_core::{decode_udp, encode_udp};

#[cfg(test)]
const QUEUE_IDLE: Duration = Duration::from_millis(20);
#[cfg(not(test))]
const QUEUE_IDLE: Duration = Duration::from_secs(1);

struct Job {
    cancelled: Arc<AtomicBool>,
    run: Box<dyn FnOnce() + Send>,
}
#[derive(Default)]
struct Queue {
    jobs: Mutex<VecDeque<Job>>,
    available: Condvar,
    running: AtomicBool,
    #[cfg(test)]
    exit_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl Queue {
    fn submit(
        self: &Arc<Self>,
        cancelled: Arc<AtomicBool>,
        run: Box<dyn FnOnce() + Send>,
    ) -> Result<()> {
        let mut queue = self.jobs.lock().unwrap();
        if !self.running.load(Ordering::Acquire) {
            let owner = self.clone();
            thread::Builder::new()
                .spawn(move || internal(|| owner.consume()))
                .map_err(|_| WSAENOBUFS)?;
            self.running.store(true, Ordering::Release);
        }
        queue.push_back(Job { cancelled, run });
        self.available.notify_one();
        Ok(())
    }
    fn consume(&self) {
        loop {
            let queue = self.jobs.lock().unwrap();
            let mut queue = self
                .available
                .wait_timeout_while(queue, QUEUE_IDLE, |q| q.is_empty())
                .unwrap()
                .0;
            if queue.is_empty() {
                #[cfg(test)]
                {
                    let hook = self.exit_hook.lock().unwrap().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                // Keep the queue locked until running is cleared so submit either
                // queues behind this worker or starts a fresh one.
                self.running.store(false, Ordering::Release);
                return;
            }
            let job = queue.pop_front().unwrap();
            drop(queue);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (job.run)()));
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
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (job.run)()));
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
        if self.closed.load(Ordering::Acquire) {
            return Err(WSA_OPERATION_ABORTED);
        }
        let (control, relay) = self
            .relay
            .get_or_init(|| config().client.udp_relay().map_err(error))
            .as_ref()
            .map_err(|e| *e)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(WSA_OPERATION_ABORTED);
        }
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
fn session(s: SOCKET) -> Result<(Arc<Session>, bool)> {
    let owner = state(s)?;
    let st = owner.lock().unwrap();
    Ok((st.udp.clone(), st.nonblocking))
}
fn gate(s: SOCKET) -> Result<Option<SocketAddr>> {
    match phase(s) {
        Phase::Pending => Err(WSAEWOULDBLOCK),
        Phase::Failed(e) => Err(e),
        Phase::Connected(a) => Ok(Some(a)),
        Phase::Idle => Ok(None),
    }
}
pub(super) fn is_multicast(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_multicast()
}

pub(super) fn connect_peer(s: SOCKET, addr: SocketAddr) -> Result<()> {
    SocketFamily::of(s)?.check_destination(addr)?;
    let mut endpoint = SOCKADDR_STORAGE::default();
    let raw = (&mut endpoint as *mut SOCKADDR_STORAGE).cast();
    let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
    let any = SockAddr::from(if addr.is_ipv4() {
        SocketAddr::from(([0u8; 4], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    });
    if unsafe { getsockname(s, raw, &mut len) } != 0 {
        if last() != WSAEINVAL {
            return Err(last());
        }
        if unsafe { bind(s, any.as_ptr().cast(), any.len()) } != 0 {
            return Err(last());
        }
    } else if unsafe { getpeername(s, raw, &mut len) } == 0 {
        // Clear the native peer so Winsock accepts datagrams from the relay.
        if unsafe { connect(s, any.as_ptr().cast(), any.len()) } != 0 {
            return Err(last());
        }
    }
    state(s)?.lock().unwrap().phase = Phase::Connected(addr);
    Ok(())
}

fn transmit(
    s: SOCKET,
    session: &Arc<Session>,
    nonblocking: bool,
    packet: &[u8],
    family: SocketFamily,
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
    let relay = SockAddr::from(family.transport_address(session.open()?)?);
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

fn schedule<T>(
    s: SOCKET,
    ov: *mut OVERLAPPED,
    cb: Callback,
    prepare: impl FnOnce(&State) -> Result<(Arc<Queue>, T)>,
    make_job: impl FnOnce(Socket, Operation, T) -> Box<dyn FnOnce() + Send>,
) -> Result<()>
where
    T: Send + 'static,
{
    let mut sockets = SOCKETS.lock().unwrap();
    let entry = entry_locked(&mut sockets, s)?;
    let (queue, data) = {
        let st = entry.lock().unwrap();
        prepare(&st)?
    };
    let socket = duplicate(s)?;
    let op = Operation::new(&entry, ov, cb)?;
    let cancelled = op.cancelled.clone();
    let job = make_job(socket, op, data);
    #[cfg(test)]
    test_gate::reach(test_gate::UDP_SUBMIT);
    // Keep the shared socket table locked until the job is visible to
    // cancellation, so close/CancelIoEx cannot observe pending without a job.
    queue.submit(cancelled, job)?;
    Ok(())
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
    let family = SocketFamily::of(s)?;
    family.check_destination(peer)?;
    let mut body = Vec::new();
    for (ptr, len) in buffers(p, n)? {
        if body.len() + len > 65507 {
            return Err(WSAEMSGSIZE);
        }
        body.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, len) });
    }
    let packet =
        encode_udp(&body, &Address::Ip(canonical_address(peer))).map_err(|_| WSAEMSGSIZE)?;
    let count = body.len();
    if ov.is_null() {
        let (session, nonblocking) = session(s)?;
        transmit(s, &session, nonblocking, &packet, family, flags, None)?;
        return Ok(count);
    }
    schedule(
        s,
        ov,
        cb,
        |st| {
            if st.closed {
                return Err(WSA_OPERATION_ABORTED);
            }
            let session = st.udp.clone();
            let queue = session.sends.clone();
            Ok((queue, session))
        },
        move |socket, op, session| {
            Box::new(move || {
                let result = if op.cancelled.load(Ordering::Acquire) {
                    Err(WSA_OPERATION_ABORTED)
                } else {
                    transmit(
                        socket.as_raw_socket() as _,
                        &session,
                        false,
                        &packet,
                        family,
                        flags,
                        Some(&op),
                    )
                };
                op.finish(result.map(|_| count), 0)
            })
        },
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
    Ok(unsafe { address(to, len) }.filter(|a| !direct(*a) && !is_multicast(*a)))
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
            let source = unsafe { address(raw, len) }.ok_or(WSAEAFNOSUPPORT)?;
            let wire = &packet[..count];
            let (body, source) = if self
                .session
                .relay()
                .is_some_and(|relay| canonical_address(relay) == canonical_address(source))
            {
                let (data, Address::Ip(peer)) = decode_udp(wire).map_err(|_| WSAEINVAL)? else {
                    return Err(WSAEAFNOSUPPORT);
                };
                (data, SocketFamily::of(s)?.transport_address(peer)?)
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
    if ov.is_null() {
        let (session, _) = session(s)?;
        let peer = gate(s)?;
        let mut request = Receive {
            session,
            peer,
            buffers: buffers(p, n)?,
            from: from as usize,
            len: len as usize,
            flags: unsafe { *flags },
        };
        let result = request.read(s, None);
        unsafe { *flags = request.flags };
        return result;
    }
    let from = from as usize;
    let len = len as usize;
    schedule(
        s,
        ov,
        cb,
        |st| {
            if st.closed {
                return Err(WSA_OPERATION_ABORTED);
            }
            let peer = match st.phase {
                Phase::Pending => return Err(WSAEWOULDBLOCK),
                Phase::Failed(e) => return Err(e),
                Phase::Connected(a) => Some(a),
                Phase::Idle => None,
            };
            let session = st.udp.clone();
            let queue = session.reads.clone();
            let ranges = buffers(p, n)?;
            Ok((queue, (session, peer, ranges, unsafe { *flags })))
        },
        move |socket, op, (session, peer, ranges, flags)| {
            let mut request = Receive {
                session,
                peer,
                buffers: ranges,
                from,
                len,
                flags,
            };
            Box::new(move || {
                let result = request.read(socket.as_raw_socket() as _, Some(&op));
                op.finish(result, request.flags);
            })
        },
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
    use socket2::{Domain, Type};
    use std::os::windows::io::IntoRawSocket;
    use std::sync::mpsc;

    #[test]
    fn multicast_bypass_covers_ipv4_and_ipv6_ranges() {
        for (addr, expected) in [
            ("223.255.255.255:1234", false),
            ("224.0.0.0:1234", true),
            ("239.255.255.255:1234", true),
            ("240.0.0.0:1234", false),
            ("[::ffff:239.0.0.1]:1234", true),
            ("[feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:1234", false),
            ("[ff00::]:1234", true),
            ("[ff02::1%1]:1234", true),
            ("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:1234", true),
        ] {
            assert_eq!(is_multicast(addr.parse().unwrap()), expected, "{addr}");
        }
    }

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

    #[test]
    fn submit_racing_with_worker_exit_is_not_lost() {
        let queue = Arc::new(Queue::default());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *queue.exit_hook.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        let (first_tx, first_rx) = mpsc::channel();
        queue
            .submit(
                Arc::new(AtomicBool::new(false)),
                Box::new(move || first_tx.send(()).unwrap()),
            )
            .unwrap();
        first_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            queue.jobs.try_lock().is_err(),
            "worker exited without holding queue lock"
        );

        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (submitted_tx, submitted_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let owner = queue.clone();
        let submitter = thread::spawn(move || {
            attempt_tx.send(()).unwrap();
            owner
                .submit(
                    Arc::new(AtomicBool::new(false)),
                    Box::new(move || done_tx.send(()).unwrap()),
                )
                .unwrap();
            submitted_tx.send(()).unwrap();
        });
        attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let blocked = matches!(
            submitted_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release_tx.send(()).unwrap();
        submitted_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        submitter.join().unwrap();
        assert!(blocked, "submit bypassed the exiting worker's lock");
    }

    fn termination_observes_registered_job(cancel_only: bool) {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.into_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        let queue = entry.lock().unwrap().udp.sends.clone();
        let (active_tx, active_rx) = mpsc::channel();
        let (release_active_tx, release_active_rx) = mpsc::channel();
        queue
            .submit(
                Arc::new(AtomicBool::new(false)),
                Box::new(move || {
                    active_tx.send(()).unwrap();
                    release_active_rx.recv().unwrap();
                }),
            )
            .unwrap();
        active_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (hook_tx, hook_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::install(
            test_gate::UDP_SUBMIT,
            Box::new(move || {
                hook_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );
        let ov = Box::into_raw(Box::new(OVERLAPPED::default()));
        let ov_addr = ov as usize;
        let (done_tx, done_rx) = mpsc::channel();
        let submit = thread::spawn(move || {
            let ov = ov_addr as *mut OVERLAPPED;
            schedule(
                s,
                ov,
                None,
                |st| {
                    if st.closed {
                        return Err(WSA_OPERATION_ABORTED);
                    }
                    let session = st.udp.clone();
                    let queue = session.sends.clone();
                    Ok((queue, session))
                },
                move |_socket, op, _session| {
                    Box::new(move || {
                        op.finish(Ok(1), 0);
                        let _ = done_tx.send(());
                    })
                },
            )
        });
        hook_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (stopped_tx, stopped_rx) = mpsc::channel();
        let stopper = thread::spawn(move || {
            let rc = if cancel_only {
                completion::cancel(s as HANDLE, ov_addr as *const OVERLAPPED)
            } else {
                close(s)
            };
            let _ = stopped_tx.send(rc);
        });
        let lock_held = SOCKETS.try_lock().is_err();
        let early_stop = match stopped_rx.recv_timeout(Duration::from_millis(100)) {
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Ok(rc) => Some(rc),
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(i32::MIN),
        };
        release_tx.send(()).unwrap();
        let submit_result = submit.join().unwrap();
        let done_promptly = done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        let stop_result = match early_stop {
            Some(rc) => Some(rc),
            None => stopped_rx.recv_timeout(Duration::from_secs(2)).ok(),
        };
        let _ = release_active_tx.send(());
        if !done_promptly {
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        }
        stopper.join().unwrap();
        if cancel_only {
            assert_eq!(close(s), 0);
        }
        drop(unsafe { Box::from_raw(ov) });

        assert!(lock_held, "submission released SOCKETS before queueing");
        assert!(
            early_stop.is_none(),
            "termination ran before job was queued"
        );
        assert!(
            submit_result.is_ok(),
            "submission failed: {submit_result:?}"
        );
        assert!(done_promptly, "cancelled job stayed behind the active job");
        assert_eq!(stop_result, Some(if cancel_only { 1 } else { 0 }));
    }

    fn cancel_lookup_serializes_new_submission() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.into_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        let mut first_ov = Box::new(OVERLAPPED::default());
        let first = Operation::new(&entry, &mut *first_ov, None).unwrap();
        let first_addr = (&mut *first_ov as *mut OVERLAPPED) as usize;
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::CANCEL_SOCKET.store(s, Ordering::Release);
        test_gate::install(
            test_gate::CANCEL_LOOKUP,
            Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );
        let canceller =
            thread::spawn(move || completion::cancel(s as HANDLE, first_addr as *const OVERLAPPED));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let mut second_ov = Box::new(OVERLAPPED::default());
        let second_addr = (&mut *second_ov as *mut OVERLAPPED) as usize;
        let (started_tx, started_rx) = mpsc::channel();
        let (submitted_tx, submitted_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let submitter = thread::spawn(move || {
            started_tx.send(()).unwrap();
            let result = schedule(
                s,
                second_addr as *mut OVERLAPPED,
                None,
                |st| Ok((st.udp.sends.clone(), ())),
                move |_socket, op, ()| {
                    Box::new(move || {
                        op.finish(Ok(0), 0);
                        done_tx.send(()).unwrap();
                    })
                },
            );
            submitted_tx.send(result).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let locked = SOCKETS.try_lock().is_err();
        let early = submitted_rx.recv_timeout(Duration::from_millis(100));
        release_tx.send(()).unwrap();
        let cancel_result = canceller.join().unwrap();
        test_gate::CANCEL_SOCKET.store(0, Ordering::Release);
        let submitted = match early {
            Ok(result) => result,
            Err(_) => submitted_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        };
        submitter.join().unwrap();
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(locked, "cancel released SOCKETS after lookup");
        assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
        assert_eq!(cancel_result, 1);
        assert!(first.cancelled.load(Ordering::Acquire));
        assert!(submitted.is_ok());
        drop(first);
        assert_eq!(close(s), 0);
    }

    #[test]
    fn close_and_cancel_observe_registered_job() {
        termination_observes_registered_job(false);
        termination_observes_registered_job(true);
        cancel_lookup_serializes_new_submission();
    }
}
