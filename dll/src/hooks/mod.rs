// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use crate::address::{canonical_address, from_sockaddr as address};
use socket2::{SockAddr, SockRef, Socket};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::c_void,
    io,
    net::{IpAddr, SocketAddr, TcpStream},
    os::windows::io::{AsRawSocket, BorrowedSocket},
    ptr::{self, null_mut},
    sync::{
        Arc, Condvar, LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Networking::WinSock::*,
    System::{IO::*, Threading::*},
};
use winsocks5_core::Address;

mod apc;
mod bypass;
mod completion;
mod config;
mod install;
mod ready;
mod tcp;
mod udp;

use config::Route;
use install::config;
pub(crate) use install::initialize;

type Result<T> = std::result::Result<T, i32>;
type Callback = LPWSAOVERLAPPED_COMPLETION_ROUTINE;

#[derive(Default, Clone, Copy)]
enum Phase {
    #[default]
    Idle,
    Pending,
    Connected(SocketAddr),
    Failed(i32),
}

#[derive(Default)]
struct State {
    closed: bool,
    nonblocking: bool,
    kind: i32,
    phase: Phase,
    notification: ready::Notification,
    events: i32,
    error: i32,
    udp: Arc<udp::Session>,
    port: Option<(Arc<completion::CompletionPort>, usize)>,
    pending: HashMap<usize, Arc<AtomicBool>>,
    completed: Arc<Condvar>,
}
type Entry = Arc<Mutex<State>>;
static SOCKETS: LazyLock<Mutex<HashMap<SOCKET, Entry>>> = LazyLock::new(Default::default);

#[cfg(test)]
pub(super) mod test_gate {
    use super::*;
    type Hook = Box<dyn FnOnce() + Send>;
    static HOOKS: LazyLock<Mutex<HashMap<(u8, SOCKET), Hook>>> = LazyLock::new(Default::default);
    pub(super) const UDP_SUBMIT: u8 = 2;
    pub(super) const READY_IOCTL: u8 = 3;
    pub(super) const WSA_IOCTL: u8 = 4;
    pub(super) const IOCP_ASSOCIATE: u8 = 5;
    pub(super) const CANCEL_LOOKUP: u8 = 6;
    pub(super) const OVERLAPPED_NOTIFY: u8 = 7;
    pub(super) const TCP_RESTORE_MODE: u8 = 8;
    pub(super) const UDP_RECEIVE_WAIT: u8 = 9;
    pub(super) const POLL_REVALIDATE: u8 = 10;
    pub(super) const HOOK_ACTIVATION_WAIT: u8 = 11;
    pub(super) static CANCEL_SOCKET: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    pub(super) static NOTIFY_ADDRESS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    pub(super) fn install(site: u8, hook: Hook) {
        install_for(site, 0, hook);
    }

    pub(super) fn reach(site: u8) {
        reach_for(site, 0);
    }

    pub(super) fn install_for(site: u8, s: SOCKET, hook: Hook) {
        HOOKS.lock().unwrap().insert((site, s), hook);
    }

    pub(super) fn reach_for(site: u8, s: SOCKET) {
        let hook = HOOKS.lock().unwrap().remove(&(site, s));
        if let Some(hook) = hook {
            hook();
        }
    }
}

fn lookup(s: SOCKET) -> Option<Entry> {
    SOCKETS.lock().unwrap().get(&s).cloned()
}
fn new_socket_entry(s: SOCKET) -> Result<Entry> {
    if s == 0 || s == INVALID_SOCKET {
        return Err(WSAENOTSOCK);
    }
    let kind = query_socket_kind(s).ok_or(WSAENOTSOCK)?;
    Ok(Arc::new(Mutex::new(State {
        kind,
        ..State::default()
    })))
}
fn entry_locked(sockets: &mut HashMap<SOCKET, Entry>, s: SOCKET) -> Result<Entry> {
    if let Some(entry) = sockets.get(&s) {
        return Ok(entry.clone());
    }
    let entry = new_socket_entry(s)?;
    sockets.insert(s, entry.clone());
    Ok(entry)
}
fn state(s: SOCKET) -> Result<Entry> {
    entry_locked(&mut SOCKETS.lock().unwrap(), s)
}
fn phase(s: SOCKET) -> Phase {
    lookup(s)
        .map(|v| v.lock().unwrap().phase)
        .unwrap_or_default()
}

thread_local! { static INSIDE: Cell<bool> = const { Cell::new(false) }; }
pub(super) fn internal<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            INSIDE.set(self.0);
        }
    }
    let _reset = Reset(INSIDE.replace(true));
    f()
}
fn last() -> i32 {
    unsafe { WSAGetLastError() }
}
fn fail(error: i32) -> i32 {
    unsafe { WSASetLastError(error) };
    SOCKET_ERROR
}
fn error(e: io::Error) -> i32 {
    e.raw_os_error().unwrap_or(match e.kind() {
        io::ErrorKind::TimedOut => WSAETIMEDOUT,
        io::ErrorKind::PermissionDenied => WSAEACCES,
        io::ErrorKind::HostUnreachable => WSAEHOSTUNREACH,
        io::ErrorKind::NetworkUnreachable => WSAENETUNREACH,
        io::ErrorKind::InvalidInput => WSAEINVAL,
        io::ErrorKind::UnexpectedEof => WSAECONNRESET,
        _ => WSAECONNREFUSED,
    })
}

fn duplicate(s: SOCKET) -> Result<Socket> {
    let borrowed = unsafe { BorrowedSocket::borrow_raw(s as _) };
    SockRef::from(&borrowed).try_clone().map_err(error)
}

fn kind(s: SOCKET) -> i32 {
    query_socket_kind(s).unwrap_or_default()
}

fn query_socket_kind(s: SOCKET) -> Option<i32> {
    let mut value = 0i32;
    let rc = unsafe {
        getsockopt(
            s,
            SOL_SOCKET,
            SO_TYPE,
            (&mut value as *mut i32).cast(),
            &mut 4,
        )
    };
    (rc == 0).then_some(value)
}
fn put_address(addr: SocketAddr, out: *mut SOCKADDR, len: *mut i32) -> Result<()> {
    let addr = SockAddr::from(addr);
    unsafe {
        if out.is_null() || len.is_null() || *len < addr.len() {
            return Err(WSAEFAULT);
        }
        ptr::copy_nonoverlapping(addr.as_ptr().cast::<u8>(), out.cast(), addr.len() as usize);
        *len = addr.len();
    }
    Ok(())
}

fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

fn destination_route(cfg: &config::Config, addr: SocketAddr, kind: i32) -> Route {
    let addr = canonical_address(addr);
    if addr.ip().is_loopback()
        || addr.ip().is_unspecified()
        || addr == cfg.client.proxy()
        || (kind == SOCK_DGRAM && udp::is_multicast(addr))
    {
        return Route::Direct;
    }
    let family = cfg.family_route(addr.ip());
    if matches!(family, Route::Block(_)) {
        return family;
    }
    let protocol = match kind {
        SOCK_STREAM => cfg.tcp,
        SOCK_DGRAM => cfg.udp,
        _ => return Route::Direct,
    };
    if matches!(protocol, Route::Block(_)) {
        return protocol;
    }
    let local = cfg.lan != Route::Proxy && is_lan(addr.ip());
    if local && matches!(cfg.lan, Route::Block(_)) {
        return cfg.lan;
    }
    if protocol == Route::Direct
        || family == Route::Direct
        || (!cfg.proxy_dns && addr.port() == 53)
        || cfg.bypass.contains(addr.ip())
    {
        return Route::Direct;
    }
    // A configured resolver supersedes a LAN bypass for the original router.
    // Never send the replacement directly, even if it matches a bypass.
    if let Some(resolver) = cfg.dns_target(addr.port()) {
        match cfg.family_route(resolver.ip()) {
            Route::Block(error) => return Route::Block(error),
            Route::Direct => return Route::Block(WSAEACCES),
            Route::Proxy => {}
        }
        if (cfg.lan != Route::Proxy && is_lan(resolver.ip())) || cfg.bypass.contains(resolver.ip())
        {
            return Route::Block(WSAEACCES);
        }
    } else if local {
        return Route::Direct;
    }
    Route::Proxy
}

fn proxy_target(addr: Option<SocketAddr>, kind: i32) -> Result<Option<SocketAddr>> {
    let Some(addr) = addr else { return Ok(None) };
    match destination_route(config(), addr, kind) {
        Route::Direct => Ok(None),
        Route::Proxy => Ok(Some(addr)),
        Route::Block(error) => Err(error),
    }
}

#[derive(Clone, Copy)]
enum SocketFamily {
    V4,
    V6Only,
    DualStack,
}

impl SocketFamily {
    fn of(s: SOCKET) -> Result<Self> {
        Self::from_address_family(s, Self::address_family(s)?)
    }

    fn address_family(s: SOCKET) -> Result<i32> {
        let mut info = WSAPROTOCOL_INFOW::default();
        let mut len = size_of::<WSAPROTOCOL_INFOW>() as i32;
        if unsafe {
            getsockopt(
                s,
                SOL_SOCKET,
                SO_PROTOCOL_INFOW,
                (&mut info as *mut WSAPROTOCOL_INFOW).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(last());
        }
        Ok(info.iAddressFamily)
    }

    fn from_address_family(s: SOCKET, family: i32) -> Result<Self> {
        match family {
            family if family == i32::from(AF_INET) => Ok(Self::V4),
            family if family == i32::from(AF_INET6) => {
                let borrowed = unsafe { BorrowedSocket::borrow_raw(s as _) };
                if SockRef::from(&borrowed).only_v6().map_err(error)? {
                    Ok(Self::V6Only)
                } else {
                    Ok(Self::DualStack)
                }
            }
            _ => Err(WSAEAFNOSUPPORT),
        }
    }

    fn check_destination(self, addr: SocketAddr) -> Result<()> {
        match (self, addr) {
            (Self::V4, SocketAddr::V4(_)) | (Self::DualStack, SocketAddr::V6(_)) => Ok(()),
            (Self::V6Only, SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_none() => Ok(()),
            _ => Err(WSAEAFNOSUPPORT),
        }
    }

    fn transport_address(self, addr: SocketAddr) -> Result<SocketAddr> {
        let addr = canonical_address(addr);
        match (self, addr) {
            (Self::DualStack, SocketAddr::V4(v4)) => {
                Ok(SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())))
            }
            _ => self.check_destination(addr).map(|()| addr),
        }
    }
}

fn close(s: SOCKET) -> i32 {
    let (rc, saved, old) = {
        let mut sockets = SOCKETS.lock().unwrap();
        let rc = unsafe { closesocket(s) };
        let saved = last();
        let old = if rc == 0 || saved == WSAENOTSOCK {
            sockets.remove(&s)
        } else {
            None
        };
        (rc, saved, old)
    };
    if let Some(old) = old {
        let (session, wake_tcp) = {
            let mut st = old.lock().unwrap();
            st.closed = true;
            for op in st.pending.values() {
                op.store(true, Ordering::Release)
            }
            st.udp.closed.store(true, Ordering::Release);
            (
                st.udp.clone(),
                st.kind == SOCK_STREAM && matches!(st.phase, Phase::Pending),
            )
        };
        session.cancel_queued();
        if wake_tcp {
            tcp::wake_dispatcher();
        }
    }
    unsafe { WSASetLastError(saved) };
    rc
}

fn peer(s: SOCKET, out: *mut SOCKADDR, len: *mut i32) -> i32 {
    match phase(s) {
        Phase::Connected(addr) => put_address(addr, out, len).map_or_else(fail, |_| 0),
        Phase::Pending | Phase::Failed(_) => fail(WSAENOTCONN),
        Phase::Idle => unsafe { getpeername(s, out, len) },
    }
}

fn connection_target(
    s: SOCKET,
    ptr: *const SOCKADDR,
    len: i32,
) -> Result<Option<(SocketAddr, i32)>> {
    let kind = kind(s);
    if !matches!(kind, SOCK_STREAM | SOCK_DGRAM) {
        return Ok(None);
    }
    Ok(proxy_target(unsafe { address(ptr, len) }, kind)?.map(|addr| (addr, kind)))
}

fn direct_connect(s: SOCKET, connect_native: impl FnOnce() -> i32) -> i32 {
    let entry = lookup(s);
    let rc = connect_native();
    if rc == 0
        && let Some(entry) = entry
    {
        let mut st = entry.lock().unwrap();
        if st.closed {
            return rc;
        }
        if st.kind == SOCK_DGRAM {
            let saved = last();
            let mut addr = SOCKADDR_STORAGE::default();
            let mut len = size_of_val(&addr) as i32;
            let connected = unsafe { getpeername(s, (&raw mut addr).cast(), &mut len) } == 0;
            st.udp.set_receive_peer(None, connected);
            unsafe { WSASetLastError(saved) };
        }
        st.phase = Phase::Idle;
    }
    rc
}

fn route(s: SOCKET, ptr: *const SOCKADDR, len: i32) -> i32 {
    if matches!(phase(s), Phase::Pending) {
        return fail(WSAEALREADY);
    }
    let (addr, kind) = match connection_target(s, ptr, len) {
        Ok(Some(target)) => target,
        Ok(None) => return direct_connect(s, || unsafe { connect(s, ptr, len) }),
        Err(e) => return fail(e),
    };
    if addr.port() == 0 {
        return fail(WSAEINVAL);
    }
    match kind {
        SOCK_STREAM => tcp::start(s, addr, null_mut(), Vec::new()).map_or_else(fail, |_| 0),
        SOCK_DGRAM => udp::connect_peer(s, addr).map_or_else(fail, |_| 0),
        _ => unsafe { connect(s, ptr, len) },
    }
}

fn wsa_connect(
    s: SOCKET,
    p: *const SOCKADDR,
    n: i32,
    a: *const WSABUF,
    b: *mut WSABUF,
    c: *const QOS,
    d: *const QOS,
) -> i32 {
    if !a.is_null() || !b.is_null() || !c.is_null() || !d.is_null() {
        return match connection_target(s, p, n) {
            Ok(None) => direct_connect(s, || unsafe { WSAConnect(s, p, n, a, b, c, d) }),
            Ok(Some(_)) => fail(WSAEOPNOTSUPP),
            Err(e) => fail(e),
        };
    }
    route(s, p, n)
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::os::windows::io::IntoRawSocket;

    #[test]
    fn late_direct_connect_does_not_reset_a_reused_handle() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let raw = socket.as_raw_socket() as SOCKET;
        let old = state(raw).unwrap();
        let replacement = new_socket_entry(raw).unwrap();
        replacement.lock().unwrap().phase = Phase::Pending;
        assert_eq!(
            direct_connect(raw, || {
                SOCKETS.lock().unwrap().insert(raw, replacement.clone());
                old.lock().unwrap().closed = true;
                0
            }),
            0
        );
        SOCKETS.lock().unwrap().remove(&raw);
        assert!(matches!(replacement.lock().unwrap().phase, Phase::Pending));
    }

    #[test]
    fn invalid_socket_is_not_registered() {
        assert!(lookup(INVALID_SOCKET).is_none());
        assert!(matches!(state(INVALID_SOCKET), Err(WSAENOTSOCK)));
        assert!(lookup(INVALID_SOCKET).is_none());
    }

    #[test]
    fn close_removes_state_and_marks_entry_closed() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let raw = socket.into_raw_socket() as SOCKET;
        let entry = state(raw).unwrap();
        assert_eq!(close(raw), 0);
        assert!(lookup(raw).is_none());
        let st = entry.lock().unwrap();
        assert!(st.closed);
        assert!(st.udp.closed.load(Ordering::Acquire));
    }

    #[test]
    fn missing_socket_close_drops_stale_state() {
        let _initialized = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let raw = INVALID_SOCKET - 1;
        let entry = Entry::default();
        SOCKETS.lock().unwrap().insert(raw, entry.clone());
        assert_eq!(close(raw), SOCKET_ERROR);
        assert_eq!(unsafe { WSAGetLastError() }, WSAENOTSOCK);
        assert!(lookup(raw).is_none());
        assert!(entry.lock().unwrap().closed);
    }

    #[test]
    fn closed_state_rejects_overlapped_operation() {
        let entry = Entry::default();
        entry.lock().unwrap().closed = true;
        let mut ov = OVERLAPPED::default();
        assert!(matches!(
            completion::Operation::new(&entry, &mut ov, None),
            Err(WSA_OPERATION_ABORTED)
        ));
        assert!(entry.lock().unwrap().pending.is_empty());
    }
}
