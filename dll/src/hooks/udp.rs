// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use completion::Operation;
use queue::{Queue, Reservation};
use std::collections::VecDeque;
use winsocks5_core::{decode_udp, encode_udp_header, udp_packet_len};

mod association;
mod dns;
mod queue;
mod resolve;

#[derive(Default)]
pub(super) struct Session {
    relay: OnceLock<Result<(TcpStream, SocketAddr)>>,
    control_lost: AtomicBool,
    native_peer: AtomicBool,
    opening: association::Opening,
    address_family: OnceLock<i32>,
    starting: AtomicBool,
    pub(super) closed: AtomicBool,
    sends: Arc<Queue>,
    reads: Arc<Queue>,
    receive: Mutex<DatagramQueue>,
    dns: OnceLock<Box<Mutex<dns::Queries>>>,
}
impl Session {
    pub(super) fn cancel_queued(&self) {
        self.reads.cancel_queued();
        self.sends.cancel_queued();
        self.opening.cancel(self);
    }
    pub(super) fn starting(&self) -> bool {
        self.starting.load(Ordering::Acquire)
            && self.relay.get().is_none()
            && !self.native_peer.load(Ordering::Acquire)
    }
    fn open(&self, op: Option<&Operation>) -> Result<SocketAddr> {
        if association::cancelled(self, op) {
            return Err(WSA_OPERATION_ABORTED);
        }
        if self.relay.get().is_none() {
            self.opening.open(self, op)?;
        }
        let (control, relay) = self.relay.get().unwrap().as_ref().map_err(|e| *e)?;
        if association::cancelled(self, op) {
            return Err(WSA_OPERATION_ABORTED);
        }
        self.probe_control(control)?;
        Ok(*relay)
    }

    fn probe_control(&self, control: &TcpStream) -> Result<()> {
        if self.control_lost.load(Ordering::Acquire) {
            return Err(WSAECONNRESET);
        }
        let result = check_control(control);
        if result == Err(WSAECONNRESET) {
            self.control_lost.store(true, Ordering::Release);
        }
        result
    }

    pub(super) fn receive_control(&self) -> Result<Option<&TcpStream>> {
        if self.native_peer.load(Ordering::Acquire) {
            return Ok(None);
        }
        if self.control_lost.load(Ordering::Acquire) {
            return Err(WSAECONNRESET);
        }
        Ok(self
            .relay
            .get()
            .and_then(|r| r.as_ref().ok())
            .map(|(stream, _)| stream))
    }

    pub(super) fn check_receive_control(&self) -> Result<()> {
        if let Some(control) = self.receive_control()? {
            self.probe_control(control)?;
        }
        Ok(())
    }

    fn socket_family(&self, s: SOCKET) -> Result<SocketFamily> {
        let family = if let Some(&family) = self.address_family.get() {
            family
        } else {
            let family = SocketFamily::address_family(s)?;
            let _ = self.address_family.set(family);
            family
        };
        // The address family is immutable. IPv6-only mode remains a socket option.
        SocketFamily::from_address_family(s, family)
    }

    fn relay(&self) -> Option<SocketAddr> {
        // A connected native socket receives only its direct peer's datagrams.
        if self.native_peer.load(Ordering::Acquire) {
            return None;
        }
        self.relay.get()?.as_ref().ok().map(|(_, addr)| *addr)
    }

    pub(super) fn set_receive_peer(&self, peer: Option<SocketAddr>, native: bool) {
        let mut receive = self.receive.lock().unwrap();
        self.native_peer.store(native, Ordering::Release);
        *receive = DatagramQueue {
            peer,
            ..Default::default()
        };
    }

    pub(super) fn has_datagrams(&self) -> bool {
        !self.receive.lock().unwrap().packets.is_empty()
    }

    pub(super) fn uses_receive_queue(&self, kind: i32, phase: Phase) -> bool {
        kind == SOCK_DGRAM && (matches!(phase, Phase::Connected(_)) || self.relay().is_some())
    }
}

fn check_control(control: &TcpStream) -> Result<()> {
    let saved = last();
    let mut byte = 0;
    if unsafe { recv(control.as_raw_socket() as _, &mut byte, 1, MSG_PEEK) } != SOCKET_ERROR {
        // The control connection must stay open and idle after UDP ASSOCIATE.
        return Err(WSAECONNRESET);
    }
    match last() {
        WSAEWOULDBLOCK => {
            unsafe { WSASetLastError(saved) };
            Ok(())
        }
        WSAECONNABORTED | WSAECONNRESET | WSAENETRESET | WSAENOTCONN | WSAESHUTDOWN => {
            Err(WSAECONNRESET)
        }
        err => Err(err),
    }
}

const MAX_UDP_DATAGRAM: usize = 65535;
const MAX_QUEUED_PACKETS: usize = 512;
const MAX_QUEUED_BYTES: usize = 1024 * 1024;
const MAX_CACHED_RECEIVE_BUFFERS: usize = 8;
pub(super) const UDP_WAIT_SLICE: Duration = Duration::from_millis(20);

static RECEIVE_BUFFERS: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());

fn with_receive_buffer<T>(read: impl FnOnce(&mut [u8]) -> T) -> T {
    let cached = RECEIVE_BUFFERS.lock().unwrap().pop();
    let mut buffer = cached.unwrap_or_else(|| vec![0; MAX_UDP_DATAGRAM].into_boxed_slice());
    let result = read(&mut buffer);
    let mut cache = RECEIVE_BUFFERS.lock().unwrap();
    if cache.len() < MAX_CACHED_RECEIVE_BUFFERS {
        cache.push(buffer);
    }
    result
}

struct Datagram {
    source: SocketAddr,
    body: Vec<u8>,
}

#[derive(Default)]
struct DatagramQueue {
    peer: Option<SocketAddr>,
    packets: VecDeque<Result<Datagram>>,
    bytes: usize,
}
impl DatagramQueue {
    fn pop(&mut self) {
        if let Some(Ok(datagram)) = self.packets.pop_front() {
            self.bytes -= datagram.body.len();
        }
    }

    fn read_available(
        &mut self,
        s: SOCKET,
        session: &Session,
        wanted: usize,
        receive: Option<&mut Receive>,
    ) -> Result<Option<usize>> {
        if self.packets.len() >= wanted
            || self.bytes > MAX_QUEUED_BYTES - MAX_UDP_DATAGRAM
            || !native_readable(s, 0)?
        {
            return Ok(None);
        }
        with_receive_buffer(|packet| {
            for _ in 0..MAX_QUEUED_PACKETS {
                match native_datagram(s, packet, 0).and_then(|(count, source)| {
                    incoming(s, session, self.peer, source, &mut packet[..count])
                }) {
                    Ok(Some((body, source))) => {
                        // A consuming receive with an empty queue can copy the packet in place.
                        if let Some(receive) = receive {
                            return receive.copy(body, source, 0).map(Some);
                        }
                        self.bytes += body.len();
                        self.packets.push_back(Ok(Datagram {
                            source,
                            body: body.to_vec(),
                        }));
                    }
                    Ok(None) => {}
                    Err(WSAEWOULDBLOCK) => break,
                    Err(err) => {
                        self.packets.push_back(Err(err));
                        break;
                    }
                }
                if self.packets.len() >= wanted
                    || self.bytes > MAX_QUEUED_BYTES - MAX_UDP_DATAGRAM
                    || !native_readable(s, 0)?
                {
                    break;
                }
            }
            Ok(None)
        })
    }
}

fn incoming<'a>(
    s: SOCKET,
    session: &Session,
    peer: Option<SocketAddr>,
    source: SocketAddr,
    packet: &'a mut [u8],
) -> Result<Option<(&'a [u8], SocketAddr)>> {
    let relay = session.relay();
    let datagram =
        if relay.is_some_and(|relay| canonical_address(relay) == canonical_address(source)) {
            let (body, Address::Ip(sender)) = decode_udp(packet).map_err(|_| WSAEINVAL)? else {
                return Err(WSAEAFNOSUPPORT);
            };
            let offset = packet.len() - body.len();
            let body = &mut packet[offset..];
            if let Some(resolver) = config().dns_target(sender.port()) {
                if canonical_address(sender) != resolver {
                    return Ok(None);
                }
                let Some(original) = session
                    .dns
                    .get()
                    .and_then(|queries| queries.lock().unwrap().restore(body))
                else {
                    return Ok(None);
                };
                (&*body, original)
            } else {
                (&*body, session.socket_family(s)?.transport_address(sender)?)
            }
        } else if peer.is_none()
            && (relay.is_none() || destination_route(config(), source, SOCK_DGRAM) == Route::Direct)
        {
            (&*packet, source)
        } else {
            return Ok(None);
        };
    Ok(peer
        .is_none_or(|peer| peer == datagram.1)
        .then_some(datagram))
}

fn native_readable(s: SOCKET, timeout_ms: i32) -> Result<bool> {
    let mut fd = WSAPOLLFD {
        fd: s,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { WSAPoll(&mut fd, 1, timeout_ms) };
    if rc < 0 {
        Err(last())
    } else if fd.revents & POLLNVAL != 0 {
        Err(WSAENOTSOCK)
    } else {
        Ok(fd.revents & (POLLIN | POLLERR | POLLHUP) != 0)
    }
}

fn native_datagram(s: SOCKET, packet: &mut [u8], flags: i32) -> Result<(usize, SocketAddr)> {
    let mut source = SOCKADDR_STORAGE::default();
    let raw = (&raw mut source).cast::<SOCKADDR>();
    let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
    let count = unsafe {
        recvfrom(
            s,
            packet.as_mut_ptr(),
            packet.len() as i32,
            flags,
            raw,
            &mut len,
        )
    };
    if count < 0 {
        return Err(last());
    }
    let source = unsafe { address(raw, len) }.ok_or(WSAEAFNOSUPPORT)?;
    Ok((count as usize, source))
}

pub(super) fn availability(s: SOCKET) -> Option<(Entry, Arc<Session>)> {
    let entry = lookup(s)?;
    let session = receive_session(&entry)?;
    Some((entry, session))
}

pub(super) fn receive_session(entry: &Entry) -> Option<Arc<Session>> {
    let st = entry.lock().unwrap();
    (!st.closed && st.udp.uses_receive_queue(st.kind, st.phase)).then(|| st.udp.clone())
}

pub(super) fn available_bytes(s: SOCKET, session: &Session) -> Result<u32> {
    let mut receive = session.receive.lock().unwrap();
    receive.read_available(s, session, MAX_QUEUED_PACKETS, None)?;
    Ok(receive.bytes as u32)
}

pub(super) fn queued_readable(s: SOCKET, session: &Session) -> Result<bool> {
    let mut receive = session.receive.lock().unwrap();
    receive.read_available(s, session, 1, None)?;
    Ok(!receive.packets.is_empty())
}
struct DatagramState {
    entry: Entry,
    session: Arc<Session>,
    nonblocking: bool,
}

struct SocketIo {
    peer: Option<SocketAddr>,
    kind: i32,
    datagram: Option<DatagramState>,
}
impl SocketIo {
    fn get(s: SOCKET) -> Result<Self> {
        let Some(entry) = lookup(s) else {
            return Ok(Self {
                peer: None,
                kind: 0,
                datagram: None,
            });
        };
        let st = entry.lock().unwrap();
        let peer = io_peer(&st)?;
        let kind = st.kind;
        let datagram = (kind == SOCK_DGRAM).then(|| (st.udp.clone(), st.nonblocking));
        drop(st);
        Ok(Self {
            peer,
            kind,
            datagram: datagram.map(|(session, nonblocking)| DatagramState {
                entry,
                session,
                nonblocking,
            }),
        })
    }

    fn is_datagram(&self, s: SOCKET) -> bool {
        self.kind == SOCK_DGRAM || (self.kind == 0 && kind(s) == SOCK_DGRAM)
    }

    fn into_datagram(self, s: SOCKET) -> Result<DatagramState> {
        if let Some(datagram) = self.datagram {
            return Ok(datagram);
        }
        let entry = state(s)?;
        let st = entry.lock().unwrap();
        io_peer(&st)?;
        if st.kind != SOCK_DGRAM {
            return Err(WSAENOTSOCK);
        }
        let (session, nonblocking) = (st.udp.clone(), st.nonblocking);
        drop(st);
        Ok(DatagramState {
            entry,
            session,
            nonblocking,
        })
    }
}

fn io_peer(st: &State) -> Result<Option<SocketAddr>> {
    if st.closed {
        return Err(WSA_OPERATION_ABORTED);
    }
    match st.phase {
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
    let target = config()
        .dns_target(addr.port())
        .unwrap_or_else(|| canonical_address(addr));
    udp_packet_len(&Address::Ip(target), 0).map_err(|_| WSAEINVAL)?;
    let entry = state(s)?;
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
    let mut st = entry.lock().unwrap();
    if st.closed {
        return Err(WSA_OPERATION_ABORTED);
    }
    if !matches!(st.phase, Phase::Connected(peer) if peer == addr) {
        st.udp.set_receive_peer(Some(addr), false);
    }
    st.phase = Phase::Connected(addr);
    Ok(())
}

struct Outgoing {
    bytes: Vec<u8>,
    dns: Option<(SocketAddr, usize)>,
}

fn transmit(
    s: SOCKET,
    session: &Arc<Session>,
    nonblocking: bool,
    packet: &mut Outgoing,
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
                        let _ = copy.open(None);
                        ready::udp_event(s, &copy, FD_WRITE);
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
    let relay = SockAddr::from(family.transport_address(session.open(op)?)?);
    if association::cancelled(session, op) {
        return Err(WSA_OPERATION_ABORTED);
    }
    let binding = if let Some((original, offset)) = packet.dns {
        let queries = session.dns.get_or_init(Default::default);
        let lease = queries
            .lock()
            .unwrap()
            .reserve(original, &mut packet.bytes[offset..])?;
        Some((queries, lease))
    } else {
        None
    };
    let packet = &packet.bytes;
    let sent = unsafe {
        sendto(
            s,
            packet.as_ptr(),
            packet.len() as i32,
            flags as i32,
            relay.as_ptr().cast(),
            relay.len(),
        )
    };
    if sent as usize != packet.len() {
        let error = if sent < 0 { last() } else { WSAEMSGSIZE };
        if let Some((queries, lease)) = binding {
            queries.lock().unwrap().cancel(lease);
        }
        return Err(error);
    }
    Ok(())
}

#[derive(Default)]
struct BufferRanges {
    first: Option<(usize, usize)>,
    rest: Vec<(usize, usize)>,
}
impl BufferRanges {
    fn iter(&self) -> impl Iterator<Item = &(usize, usize)> {
        self.first.iter().chain(&self.rest)
    }
}

fn buffers(p: *const WSABUF, n: u32) -> Result<BufferRanges> {
    if p.is_null() || n == 0 {
        return Err(WSAEFAULT);
    }
    let mut out = BufferRanges::default();
    for b in unsafe { std::slice::from_raw_parts(p, n as usize) } {
        if b.len != 0 {
            if b.buf.is_null() {
                return Err(WSAEFAULT);
            }
            let range = (b.buf as usize, b.len as usize);
            if out.first.is_none() {
                out.first = Some(range);
            } else {
                out.rest.push(range);
            }
        }
    }
    Ok(out)
}

struct SocketCall {
    s: SOCKET,
    ov: *mut OVERLAPPED,
    cb: Callback,
}

impl SocketCall {
    fn synchronous(s: SOCKET) -> Self {
        Self {
            s,
            ov: null_mut(),
            cb: None,
        }
    }
}

enum Direction {
    Send,
    Receive,
}

fn schedule<D>(
    call: SocketCall,
    expected: Option<&Entry>,
    bytes: usize,
    direction: Direction,
    prepare: impl FnOnce(Arc<Session>) -> Result<D>,
    make_job: impl FnOnce(Socket, Operation, D, Reservation) -> Box<dyn FnOnce() + Send>,
) -> Result<()> {
    let SocketCall { s, ov, cb } = call;
    let mut sockets = SOCKETS.lock().unwrap();
    if let Some(expected) = expected
        && sockets
            .get(&s)
            .is_none_or(|entry| !Arc::ptr_eq(entry, expected))
    {
        return Err(WSA_OPERATION_ABORTED);
    }
    let entry = entry_locked(&mut sockets, s)?;
    let (queue, session) = {
        let st = entry.lock().unwrap();
        io_peer(&st)?;
        if st.kind != SOCK_DGRAM {
            return Err(WSAENOTSOCK);
        }
        let queue = match direction {
            Direction::Send => &st.udp.sends,
            Direction::Receive => &st.udp.reads,
        };
        (queue.clone(), st.udp.clone())
    };
    let reservation = queue.reserve(bytes)?;
    let data = prepare(session)?;
    let socket = duplicate(s)?;
    let op = Operation::new(&entry, ov, cb)?;
    let cancelled = op.cancelled.clone();
    let job = make_job(socket, op, data, reservation);
    #[cfg(test)]
    test_gate::reach(test_gate::UDP_SUBMIT);
    // Keep the shared socket table locked until the job is visible to
    // cancellation, so close/CancelIoEx cannot observe pending without a job.
    queue.submit(cancelled, job)
}

fn submit_send(
    call: SocketCall,
    io: SocketIo,
    p: *const WSABUF,
    n: u32,
    flags: u32,
    peer: SocketAddr,
) -> Result<usize> {
    let s = call.s;
    let family = match &io.datagram {
        Some(datagram) => datagram.session.socket_family(s)?,
        None => SocketFamily::of(s)?,
    };
    family.check_destination(peer)?;
    if p.is_null() || n == 0 {
        return Err(WSAEFAULT);
    }
    let buffers = unsafe { std::slice::from_raw_parts(p, n as usize) };
    let mut count = 0usize;
    for buffer in buffers {
        if buffer.len != 0 && buffer.buf.is_null() {
            return Err(WSAEFAULT);
        }
        count = count.saturating_add(buffer.len as usize);
    }
    let resolver = config().dns_target(peer.port());
    if resolver.is_some() && count < 2 {
        return Err(WSAEINVAL);
    }
    let destination = Address::Ip(resolver.unwrap_or_else(|| canonical_address(peer)));
    // The core reports both invalid addresses and oversized packets as InvalidInput.
    // Retry with an empty body only on error to distinguish them for Winsock.
    let packet_error = |_| {
        if udp_packet_len(&destination, 0).is_err() {
            WSAEINVAL
        } else {
            WSAEMSGSIZE
        }
    };
    let prepare_packet = || -> Result<Outgoing> {
        let mut packet = encode_udp_header(&destination, count).map_err(packet_error)?;
        let dns = resolver.map(|_| (peer, packet.len()));
        for buffer in buffers {
            if buffer.len != 0 {
                packet.extend_from_slice(unsafe {
                    std::slice::from_raw_parts(buffer.buf, buffer.len as usize)
                });
            }
        }
        Ok(Outgoing { bytes: packet, dns })
    };
    if call.ov.is_null() {
        let mut packet = prepare_packet()?;
        let datagram = io.into_datagram(s)?;
        transmit(
            s,
            &datagram.session,
            datagram.nonblocking,
            &mut packet,
            family,
            flags,
            None,
        )?;
        return Ok(count);
    }
    schedule(
        call,
        io.datagram.as_ref().map(|datagram| &datagram.entry),
        udp_packet_len(&destination, count).map_err(packet_error)?,
        Direction::Send,
        |session| Ok((session, prepare_packet()?)),
        move |socket, op, (session, mut packet), reservation| {
            Box::new(move || {
                let result = if op.cancelled.load(Ordering::Acquire) {
                    Err(WSA_OPERATION_ABORTED)
                } else {
                    transmit(
                        socket.as_raw_socket() as _,
                        &session,
                        false,
                        &mut packet,
                        family,
                        flags,
                        Some(&op),
                    )
                };
                drop(packet);
                drop(socket);
                drop(reservation);
                op.finish(result.map(|_| count), 0)
            })
        },
    )?;
    Err(WSA_IO_PENDING)
}

fn translated(s: SOCKET, to: *const SOCKADDR, len: i32) -> Result<Option<(SocketIo, SocketAddr)>> {
    let io = SocketIo::get(s)?;
    if !io.is_datagram(s) {
        return Ok(None);
    }
    let peer = if to.is_null() {
        io.peer
    } else {
        proxy_target(unsafe { address(to, len) }, SOCK_DGRAM)?
    };
    Ok(peer.map(|peer| (io, peer)))
}

pub(super) fn send_to(s: SOCKET, p: *const u8, n: i32, f: i32, to: *const SOCKADDR, l: i32) -> i32 {
    let (io, peer) = match translated(s, to, l) {
        Ok(Some(translation)) => translation,
        Ok(None) => return unsafe { sendto(s, p, n, f, to, l) },
        Err(e) => return fail(e),
    };
    send_datagram(s, io, peer, p, n, f)
}

fn send_datagram(s: SOCKET, io: SocketIo, peer: SocketAddr, p: *const u8, n: i32, f: i32) -> i32 {
    if n < 0 {
        return fail(WSAEINVAL);
    }
    let buf = WSABUF {
        buf: p.cast_mut(),
        len: n as u32,
    };
    submit_send(SocketCall::synchronous(s), io, &buf, 1, f as u32, peer)
        .map_or_else(fail, |n| n as i32)
}
pub(super) fn send_data(s: SOCKET, p: *const u8, n: i32, f: i32) -> i32 {
    let io = match SocketIo::get(s) {
        Ok(io) => io,
        Err(e) => return fail(e),
    };
    match io.peer.filter(|_| io.is_datagram(s)) {
        Some(peer) => send_datagram(s, io, peer, p, n, f),
        None => unsafe { send(s, p, n, f) },
    }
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
#[expect(clippy::too_many_arguments, reason = "matches the Winsock ABI")]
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
        Ok(Some((io, peer))) => answer(
            submit_send(SocketCall { s, ov, cb }, io, p, n, f, peer),
            sent,
        ),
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
        Ok(Some((io, peer))) => answer(
            submit_send(SocketCall { s, ov, cb }, io, p, n, f, peer),
            sent,
        ),
        Ok(None) => unsafe { WSASend(s, p, n, sent, f, ov, cb) },
        Err(e) => fail(e),
    }
}

pub(super) fn wsa_send_msg(
    s: SOCKET,
    msg: *const WSAMSG,
    flags: u32,
    sent: *mut u32,
    ov: *mut OVERLAPPED,
    cb: Callback,
    native: LPFN_WSASENDMSG,
) -> i32 {
    if msg.is_null() {
        return fail(WSAEFAULT);
    }
    let m = unsafe { *msg };
    match translated(s, m.name, m.namelen) {
        Ok(Some((io, peer))) => {
            if ov.is_null() && sent.is_null() {
                return fail(WSAEFAULT);
            }
            if m.Control.len != 0 || flags != 0 {
                return fail(WSAEOPNOTSUPP);
            }
            answer(
                submit_send(
                    SocketCall { s, ov, cb },
                    io,
                    m.lpBuffers,
                    m.dwBufferCount,
                    flags,
                    peer,
                ),
                sent,
            )
        }
        Ok(None) => unsafe { native.unwrap()(s, msg, flags, sent, ov, cb) },
        Err(e) => fail(e),
    }
}

struct Receive {
    original: SOCKET,
    session: Arc<Session>,
    nonblocking: bool,
    buffers: BufferRanges,
    from: usize,
    len: usize,
    flags: u32,
}
impl Receive {
    fn read(&mut self, s: SOCKET, op: Option<&Operation>) -> Result<usize> {
        let session = self.session.clone();
        let peek = self.flags & MSG_PEEK as u32 != 0;
        if self.flags & !(MSG_PEEK as u32) != 0 {
            return Err(WSAEOPNOTSUPP);
        }
        let start = Instant::now();
        let mut timeout = None;
        let mut bound_checked = false;
        loop {
            let mut queue = session.receive.lock().unwrap();
            if session.closed.load(Ordering::Acquire)
                || op.is_some_and(|op| op.cancelled.load(Ordering::Acquire))
            {
                return Err(WSA_OPERATION_ABORTED);
            }
            let cached = !queue.packets.is_empty();
            if peek && !cached && queue.peer.is_none() && session.relay().is_none() {
                if native_readable(s, 0)? {
                    let result = with_receive_buffer(|packet| {
                        let (count, source) = native_datagram(s, packet, MSG_PEEK)?;
                        incoming(s, &session, None, source, &mut packet[..count])?
                            .map(|(body, source)| self.copy(body, source, 0))
                            .transpose()
                    })?;
                    if let Some(count) = result {
                        return Ok(count);
                    }
                }
            } else if let Some(count) =
                queue.read_available(s, &session, 1, (!peek).then_some(&mut *self))?
            {
                return Ok(count);
            }
            if let Some(datagram) = queue.packets.front() {
                let result = match datagram {
                    Ok(datagram) => self.copy(&datagram.body, datagram.source, 0),
                    Err(err) => Err(*err),
                };
                if !peek {
                    queue.pop();
                }
                let more = (cached || peek)
                    && (!queue.packets.is_empty() || native_readable(s, 0).unwrap_or(false));
                drop(queue);
                if more {
                    ready::udp_event(self.original, &session, FD_READ);
                }
                return result;
            }
            drop(queue);
            session.check_receive_control()?;
            if !bound_checked {
                let socket = unsafe { BorrowedSocket::borrow_raw(s as _) };
                SockRef::from(&socket).local_addr().map_err(error)?;
                if op.is_none() && !self.nonblocking {
                    timeout = receive_timeout(s)?;
                }
                bound_checked = true;
            }
            if self.nonblocking {
                return Err(WSAEWOULDBLOCK);
            }
            let wait = timeout.map_or(UDP_WAIT_SLICE, |timeout| {
                timeout.saturating_sub(start.elapsed()).min(UDP_WAIT_SLICE)
            });
            if wait.is_zero() {
                return Err(WSAETIMEDOUT);
            }
            #[cfg(test)]
            test_gate::reach_for(test_gate::UDP_RECEIVE_WAIT, s);
            native_readable(s, wait.as_millis().max(1) as i32)?;
        }
    }

    fn copy(&mut self, body: &[u8], source: SocketAddr, flags: u32) -> Result<usize> {
        if self.from != 0 {
            put_address(source, self.from as _, self.len as _)?
        }
        self.flags = flags;
        let mut copied = 0;
        for &(out, n) in self.buffers.iter() {
            let n = n.min(body.len() - copied);
            unsafe { ptr::copy_nonoverlapping(body.as_ptr().add(copied), out as *mut u8, n) }
            copied += n;
        }
        if copied < body.len() {
            return Err(WSAEMSGSIZE);
        }
        Ok(copied)
    }
}

fn receive_timeout(s: SOCKET) -> Result<Option<Duration>> {
    let mut timeout = 0u32;
    if unsafe {
        getsockopt(
            s,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&raw mut timeout).cast(),
            &mut 4,
        )
    } != 0
    {
        return Err(last());
    }
    Ok((timeout != 0).then(|| Duration::from_millis(u64::from(timeout))))
}

enum ReceiveFlags {
    Winsock(*mut u32),
    Message(*mut WSAMSG, *mut u32),
}

fn message_result(message: usize, request: &Receive, result: Result<usize>) -> (u32, usize) {
    let mut flags = request.flags;
    let mut partial = 0;
    if message != 0 && (result.is_ok() || result == Err(WSAEMSGSIZE)) {
        if result == Err(WSAEMSGSIZE) {
            flags |= MSG_TRUNC;
            partial = request.buffers.iter().map(|&(_, len)| len).sum();
        }
        let msg = message as *mut WSAMSG;
        unsafe {
            (*msg).dwFlags = flags;
            (*msg).Control.len = 0;
        }
    }
    (flags, partial)
}

fn submit_receive(
    call: SocketCall,
    io: SocketIo,
    p: *const WSABUF,
    n: u32,
    output: ReceiveFlags,
    from: *mut SOCKADDR,
    len: *mut i32,
) -> Result<usize> {
    let s = call.s;
    let (flags, message) = match output {
        ReceiveFlags::Winsock(flags) => (flags, 0),
        ReceiveFlags::Message(msg, _) => (unsafe { &raw mut (*msg).dwFlags }, msg as usize),
    };
    if flags.is_null() || (!from.is_null() && len.is_null()) {
        return Err(WSAEFAULT);
    }
    if call.ov.is_null() {
        let datagram = io.into_datagram(s)?;
        let mut request = Receive {
            original: s,
            session: datagram.session,
            nonblocking: datagram.nonblocking,
            buffers: buffers(p, n)?,
            from: from as usize,
            len: len as usize,
            flags: unsafe { *flags },
        };
        let result = request.read(s, None);
        match output {
            ReceiveFlags::Winsock(out) => unsafe { *out = request.flags },
            ReceiveFlags::Message(_, read) => {
                let (_, partial) = message_result(message, &request, result);
                if result == Err(WSAEMSGSIZE) {
                    unsafe { *read = partial as u32 };
                }
            }
        }
        return result;
    }
    if p.is_null() || n == 0 {
        return Err(WSAEFAULT);
    }
    let from = from as usize;
    let len = len as usize;
    schedule(
        call,
        io.datagram.as_ref().map(|datagram| &datagram.entry),
        if n == 1 {
            0
        } else {
            (n as usize).saturating_mul(2 * size_of::<(usize, usize)>())
        },
        Direction::Receive,
        |session| Ok((session, buffers(p, n)?, unsafe { *flags })),
        move |socket, op, (session, ranges, flags), reservation| {
            let mut request = Receive {
                original: s,
                session,
                nonblocking: false,
                buffers: ranges,
                from,
                len,
                flags,
            };
            Box::new(move || {
                let result = request.read(socket.as_raw_socket() as _, Some(&op));
                let (flags, partial) = message_result(message, &request, result);
                drop(request);
                drop(socket);
                drop(reservation);
                op.finish_with_partial(result, flags, partial);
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
    match SocketIo::get(s) {
        Ok(io) if io.is_datagram(s) => recv_datagram(s, io, p, n, f, from, l),
        Ok(_) => unsafe { recvfrom(s, p, n, f, from, l) },
        Err(e) => fail(e),
    }
}

fn recv_datagram(
    s: SOCKET,
    io: SocketIo,
    p: *mut u8,
    n: i32,
    f: i32,
    from: *mut SOCKADDR,
    l: *mut i32,
) -> i32 {
    if n < 0 {
        return fail(WSAEINVAL);
    }
    let buf = WSABUF {
        buf: p,
        len: n as u32,
    };
    submit_receive(
        SocketCall::synchronous(s),
        io,
        &buf,
        1,
        ReceiveFlags::Winsock(&mut (f as u32)),
        from,
        l,
    )
    .map_or_else(fail, |n| n as i32)
}
pub(super) fn receive(s: SOCKET, p: *mut u8, n: i32, f: i32) -> i32 {
    match SocketIo::get(s) {
        Ok(io) if io.is_datagram(s) => recv_datagram(s, io, p, n, f, null_mut(), null_mut()),
        Ok(_) => unsafe { recv(s, p, n, f) },
        Err(e) => fail(e),
    }
}
#[expect(clippy::too_many_arguments, reason = "matches the Winsock ABI")]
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
    match SocketIo::get(s) {
        Ok(io) if io.is_datagram(s) => answer(
            submit_receive(
                SocketCall { s, ov, cb },
                io,
                p,
                n,
                ReceiveFlags::Winsock(f),
                from,
                l,
            ),
            read,
        ),
        Ok(_) => unsafe { WSARecvFrom(s, p, n, read, f, from, l, ov, cb) },
        Err(e) => fail(e),
    }
}
pub(super) fn wsa_recv_msg(
    s: SOCKET,
    msg: *mut WSAMSG,
    read: *mut u32,
    ov: *mut OVERLAPPED,
    cb: Callback,
    native: LPFN_WSARECVMSG,
) -> i32 {
    let io = match SocketIo::get(s) {
        Ok(io) if io.is_datagram(s) => io,
        Ok(_) => return unsafe { native.unwrap()(s, msg, read, ov, cb) },
        Err(e) => return fail(e),
    };
    if msg.is_null() || (ov.is_null() && read.is_null()) {
        return fail(WSAEFAULT);
    }
    let m = unsafe { *msg };
    answer(
        submit_receive(
            SocketCall { s, ov, cb },
            io,
            m.lpBuffers,
            m.dwBufferCount,
            ReceiveFlags::Message(msg, read),
            m.name,
            unsafe { &raw mut (*msg).namelen },
        ),
        read,
    )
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
    match SocketIo::get(s) {
        Ok(io) if io.is_datagram(s) => answer(
            submit_receive(
                SocketCall { s, ov, cb },
                io,
                p,
                n,
                ReceiveFlags::Winsock(f),
                null_mut(),
                null_mut(),
            ),
            read,
        ),
        Ok(_) => unsafe { WSARecv(s, p, n, read, f, ov, cb) },
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Type};
    use std::os::windows::io::IntoRawSocket;
    use std::sync::mpsc;

    #[test]
    fn cached_family_still_observes_ipv6_only_changes() {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        let s = socket.as_raw_socket() as SOCKET;
        let session = Session::default();
        socket.set_only_v6(false).unwrap();
        assert!(matches!(
            session.socket_family(s),
            Ok(SocketFamily::DualStack)
        ));
        socket.set_only_v6(true).unwrap();
        assert!(matches!(session.socket_family(s), Ok(SocketFamily::V6Only)));
    }

    #[test]
    fn control_probe_preserves_last_error_and_rejects_unexpected_data() {
        use std::{io::Write, net::TcpListener};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        control.set_nonblocking(true).unwrap();
        unsafe { WSASetLastError(WSAEINVAL) };
        assert_eq!(check_control(&control), Ok(()));
        assert_eq!(last(), WSAEINVAL);

        peer.write_all(b"unexpected").unwrap();
        assert_eq!(
            native_readable(control.as_raw_socket() as _, 2000),
            Ok(true)
        );
        assert_eq!(check_control(&control), Err(WSAECONNRESET));
        assert_eq!(check_control(&control), Err(WSAECONNRESET));
    }

    #[test]
    fn schedule_rejects_replaced_socket_state() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.as_raw_socket() as SOCKET;
        let expected = state(s).unwrap();
        let replacement = new_socket_entry(s).unwrap();
        SOCKETS.lock().unwrap().insert(s, replacement);
        let result = schedule(
            SocketCall {
                s,
                ov: &mut OVERLAPPED::default(),
                cb: None,
            },
            Some(&expected),
            0,
            Direction::Send,
            |_| panic!("replacement socket used for the operation"),
            |_, _, (), _| unreachable!(),
        );
        SOCKETS.lock().unwrap().remove(&s);
        assert_eq!(result, Err(WSA_OPERATION_ABORTED));
    }

    #[test]
    fn receive_buffer_cache_bounds_idle_buffers() {
        fn hold_buffers(count: usize) {
            if count == 0 {
                return;
            }
            with_receive_buffer(|buffer| {
                buffer[0] = count as u8;
                hold_buffers(count - 1);
                assert_eq!(buffer[0], count as u8);
            });
        }

        hold_buffers(MAX_CACHED_RECEIVE_BUFFERS + 1);
        assert!(RECEIVE_BUFFERS.lock().unwrap().len() <= MAX_CACHED_RECEIVE_BUFFERS);
    }

    #[test]
    fn pending_peek_does_not_hide_bytes_from_fionread() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = receiver.local_addr().unwrap();
        let s = receiver.as_raw_socket() as SOCKET;
        let session = Arc::new(Session::default());
        let worker_session = session.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::install_for(
            test_gate::UDP_RECEIVE_WAIT,
            s,
            Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );
        let worker = thread::spawn(move || {
            let mut data = [0; 8];
            let mut request = Receive {
                original: s,
                session: worker_session,
                nonblocking: false,
                buffers: BufferRanges {
                    first: Some((data.as_mut_ptr() as usize, data.len())),
                    ..Default::default()
                },
                from: 0,
                len: 0,
                flags: MSG_PEEK as u32,
            };
            (request.read(s, None), data)
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"peek", addr).unwrap();
        let available = available_bytes(s, &session);
        release_tx.send(()).unwrap();
        let (received, data) = worker.join().unwrap();
        assert_eq!(received, Ok(4));
        assert_eq!(&data[..4], b"peek");
        assert_eq!(available, Ok(4));
    }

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
                SocketCall { s, ov, cb: None },
                None,
                0,
                Direction::Send,
                Ok,
                move |_socket, op, _session, reservation| {
                    Box::new(move || {
                        drop(reservation);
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
                SocketCall {
                    s,
                    ov: second_addr as *mut OVERLAPPED,
                    cb: None,
                },
                None,
                0,
                Direction::Send,
                |_| Ok(()),
                move |_socket, op, (), reservation| {
                    Box::new(move || {
                        drop(reservation);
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
