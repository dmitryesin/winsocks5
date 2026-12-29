// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use minhook::MinHook;
use socket2::{SockAddr, SockRef, Socket};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::c_void,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV6, TcpStream},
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
    System::{IO::*, LibraryLoader::*, Threading::*},
};
use winsocks5_core::{Address, Credentials, Socks5Client};
mod apc;
mod completion;
mod ready;
mod tcp;
mod udp;

type Result<T> = std::result::Result<T, i32>;
type Callback = LPWSAOVERLAPPED_COMPLETION_ROUTINE;

struct Config {
    proxy: SocketAddr,
    timeout: Duration,
    client: Socks5Client,
    credentials: Option<Credentials>,
    proxy_dns: bool,
}
static CONFIG: OnceLock<Config> = OnceLock::new();
static INSTALL: OnceLock<i32> = OnceLock::new();
static HOOK_ACTIVATION: Mutex<()> = Mutex::new(());
fn config() -> &'static Config {
    CONFIG.get().unwrap()
}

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
pub(crate) unsafe fn address(ptr: *const SOCKADDR, len: i32) -> Option<SocketAddr> {
    if ptr.is_null() || len < 2 {
        return None;
    }
    let n = match unsafe { ptr.cast::<u16>().read_unaligned() } {
        AF_INET => size_of::<SOCKADDR_IN>(),
        AF_INET6 => size_of::<SOCKADDR_IN6>(),
        _ => return None,
    };
    if len < n as i32 {
        return None;
    }
    let mut storage = socket2::SockAddrStorage::zeroed();
    unsafe {
        ptr::copy_nonoverlapping(
            ptr.cast::<u8>(),
            (&mut storage as *mut socket2::SockAddrStorage).cast(),
            n,
        );
        SockAddr::new(storage, n as _).as_socket()
    }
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
fn direct(addr: SocketAddr) -> bool {
    let addr = canonical_address(addr);
    addr.ip().is_loopback()
        || addr.ip().is_unspecified()
        || addr == config().proxy
        || (!config().proxy_dns && addr.port() == 53)
}

pub(crate) fn canonical_address(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::from((ip, addr.port()))),
        SocketAddr::V4(_) => addr,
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

fn connection_target(s: SOCKET, ptr: *const SOCKADDR, len: i32) -> Option<(SocketAddr, i32)> {
    let addr = unsafe { address(ptr, len) }.filter(|a| !direct(*a))?;
    let kind = kind(s);
    if kind == SOCK_DGRAM && udp::is_multicast(addr) {
        return None;
    }
    Some((addr, kind))
}

fn finish_direct_connect(s: SOCKET, rc: i32) -> i32 {
    if rc == 0
        && let Some(st) = lookup(s)
    {
        let mut st = st.lock().unwrap();
        st.udp.set_receive_peer(None);
        st.phase = Phase::Idle;
    }
    rc
}

fn route(s: SOCKET, ptr: *const SOCKADDR, len: i32) -> i32 {
    if matches!(phase(s), Phase::Pending) {
        return fail(WSAEALREADY);
    }
    let Some((addr, kind)) = connection_target(s, ptr, len) else {
        return finish_direct_connect(s, unsafe { connect(s, ptr, len) });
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
        if connection_target(s, p, n).is_none() {
            return finish_direct_connect(s, unsafe { WSAConnect(s, p, n, a, b, c, d) });
        }
        return fail(WSAEOPNOTSUPP);
    }
    route(s, p, n)
}
macro_rules! hook {
    ($list:ident, $target:expr, $handler:path, ($($arg:ident: $ty:ty),*) -> $ret:ty) => {{
        type Api = unsafe extern "system" fn($($ty),*) -> $ret;
        static ORIGINAL: OnceLock<(Api, Api)> = OnceLock::new();
        static RETAINED: AtomicBool = AtomicBool::new(false);
        unsafe extern "system" fn detour($($arg: $ty),*) -> $ret {
            if CONFIG.get().is_none() {
                let saved = unsafe { GetLastError() };
                let &(entry, trampoline) = ORIGINAL.get().unwrap();
                #[cfg(test)]
                test_gate::reach_for(test_gate::HOOK_ACTIVATION_WAIT, entry as SOCKET);
                let activation = HOOK_ACTIVATION.lock().unwrap_or_else(|err| err.into_inner());
                if CONFIG.get().is_none() {
                    let original = if RETAINED.load(Ordering::Relaxed) { trampoline } else { entry };
                    drop(activation);
                    unsafe { SetLastError(saved) };
                    return unsafe { original($($arg),*) };
                }
                drop(activation);
                unsafe { SetLastError(saved) };
            }
            if INSIDE.get() {
                return unsafe { (ORIGINAL.get().unwrap().1)($($arg),*) };
            }
            internal(|| $handler($($arg),*))
        }
        let api: Api = $target;
        let target = api as *mut c_void;
        let trampoline = unsafe { MinHook::create_hook(target, detour as *mut c_void) }
            .map_err(|_| WSAEOPNOTSUPP)?;
        $list.targets.push((target, &RETAINED));
        ORIGINAL.set((api, unsafe { std::mem::transmute::<*mut c_void, Api>(trampoline) })).unwrap();
        RETAINED.store(true, Ordering::Relaxed);
    }};
}

#[derive(Default)]
struct HookList {
    targets: Vec<(*mut c_void, &'static AtomicBool)>,
}
impl HookList {
    fn commit(mut self) {
        self.targets.clear();
    }
}
impl Drop for HookList {
    fn drop(&mut self) {
        use minhook::MH_STATUS;
        use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW;

        for &(target, retained) in self.targets.iter().rev() {
            match unsafe { MinHook::remove_hook(target) } {
                Ok(()) | Err(MH_STATUS::MH_ERROR_NOT_CREATED) => {
                    retained.store(false, Ordering::Relaxed);
                }
                Err(_) => unsafe {
                    OutputDebugStringW(windows_sys::w!(
                        "winsocks5: could not remove a hook during initialization rollback\n"
                    ));
                },
            }
        }
    }
}

fn install(cfg: Config) -> Result<()> {
    install_with_activation(cfg, || {
        unsafe { MinHook::apply_queued() }.map_err(|_| WSAEOPNOTSUPP)
    })
}

fn install_with_activation(cfg: Config, apply: impl FnOnce() -> Result<()>) -> Result<()> {
    let probe = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).map_err(error)?;
    let mut ex: LPFN_CONNECTEX = None;
    let rc = unsafe {
        WSAIoctl(
            probe.as_raw_socket() as _,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&WSAID_CONNECTEX as *const windows_sys::core::GUID).cast(),
            16,
            (&mut ex as *mut LPFN_CONNECTEX).cast(),
            size_of::<LPFN_CONNECTEX>() as u32,
            &mut 0,
            null_mut(),
            None,
        )
    };
    if rc != 0 {
        return Err(last());
    }
    let ex = ex.ok_or(WSAEOPNOTSUPP)?;
    tcp::CONNECT_EX.set(ex).unwrap();
    drop(probe);
    let _activation = HOOK_ACTIVATION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let mut list = HookList::default();
    hook!(list, connect, route, (s: SOCKET, p: *const SOCKADDR, n: i32) -> i32);
    hook!(
        list,
        WSAConnect,
        wsa_connect,
        (
            s: SOCKET,
            p: *const SOCKADDR,
            n: i32,
            a: *const WSABUF,
            b: *mut WSABUF,
            c: *const QOS,
            d: *const QOS
        ) -> i32
    );
    hook!(
        list,
        ex,
        tcp::connect_ex,
        (
            s: SOCKET,
            p: *const SOCKADDR,
            n: i32,
            data: *const c_void,
            size: u32,
            sent: *mut u32,
            ov: *mut OVERLAPPED
        ) -> i32
    );
    hook!(list, closesocket, close, (s: SOCKET) -> i32);
    hook!(list, getpeername, peer, (s: SOCKET, p: *mut SOCKADDR, n: *mut i32) -> i32);
    hook!(list, ioctlsocket, ready::ioctl, (s: SOCKET, cmd: i32, arg: *mut u32) -> i32);
    hook!(
        list,
        WSAIoctl,
        ready::wsa_ioctl,
        (
            s: SOCKET,
            cmd: u32,
            input: *const c_void,
            size: u32,
            out: *mut c_void,
            len: u32,
            count: *mut u32,
            ov: *mut OVERLAPPED,
            cb: Callback
        ) -> i32
    );
    hook!(
        list,
        WSAGetOverlappedResult,
        completion::get_result,
        (
            s: SOCKET,
            ov: *const OVERLAPPED,
            count: *mut u32,
            wait: i32,
            flags: *mut u32
        ) -> i32
    );
    hook!(list, WSAEventSelect, ready::event, (s: SOCKET, h: WSAEVENT, mask: i32) -> i32);
    hook!(list, WSAAsyncSelect, ready::window, (s: SOCKET, h: HWND, msg: u32, mask: i32) -> i32);
    hook!(
        list,
        WSAEnumNetworkEvents,
        ready::enumerate,
        (
            s: SOCKET,
            h: WSAEVENT,
            out: *mut WSANETWORKEVENTS
        ) -> i32
    );
    hook!(
        list,
        select,
        ready::select_sets,
        (
            n: i32,
            r: *mut FD_SET,
            w: *mut FD_SET,
            x: *mut FD_SET,
            t: *const TIMEVAL
        ) -> i32
    );
    hook!(list, WSAPoll, ready::poll, (fds: *mut WSAPOLLFD, n: u32, t: i32) -> i32);
    hook!(
        list,
        getsockopt,
        ready::option,
        (
            s: SOCKET,
            level: i32,
            name: i32,
            out: *mut u8,
            len: *mut i32
        ) -> i32
    );
    hook!(
        list,
        sendto,
        udp::send_to,
        (
            s: SOCKET,
            p: *const u8,
            n: i32,
            f: i32,
            to: *const SOCKADDR,
            l: i32
        ) -> i32
    );
    hook!(list, send, udp::send_data, (s: SOCKET, p: *const u8, n: i32, f: i32) -> i32);
    hook!(
        list,
        recvfrom,
        udp::recv_from,
        (
            s: SOCKET,
            p: *mut u8,
            n: i32,
            f: i32,
            from: *mut SOCKADDR,
            l: *mut i32
        ) -> i32
    );
    hook!(list, recv, udp::receive, (s: SOCKET, p: *mut u8, n: i32, f: i32) -> i32);
    hook!(
        list,
        WSASendTo,
        udp::wsa_send_to,
        (
            s: SOCKET,
            p: *const WSABUF,
            n: u32,
            sent: *mut u32,
            f: u32,
            to: *const SOCKADDR,
            l: i32,
            ov: *mut OVERLAPPED,
            cb: Callback
        ) -> i32
    );
    hook!(
        list,
        WSASend,
        udp::wsa_send,
        (
            s: SOCKET,
            p: *const WSABUF,
            n: u32,
            sent: *mut u32,
            f: u32,
            ov: *mut OVERLAPPED,
            cb: Callback
        ) -> i32
    );
    hook!(
        list,
        WSARecvFrom,
        udp::wsa_recv_from,
        (
            s: SOCKET,
            p: *const WSABUF,
            n: u32,
            read: *mut u32,
            f: *mut u32,
            from: *mut SOCKADDR,
            l: *mut i32,
            ov: *mut OVERLAPPED,
            cb: Callback
        ) -> i32
    );
    hook!(
        list,
        WSARecv,
        udp::wsa_recv,
        (
            s: SOCKET,
            p: *const WSABUF,
            n: u32,
            read: *mut u32,
            f: *mut u32,
            ov: *mut OVERLAPPED,
            cb: Callback
        ) -> i32
    );
    hook!(
        list,
        CreateIoCompletionPort,
        completion::associate,
        (
            file: HANDLE,
            port: HANDLE,
            key: usize,
            threads: u32
        ) -> HANDLE
    );
    hook!(list, CancelIoEx, completion::cancel, (file: HANDLE, ov: *const OVERLAPPED) -> i32);
    for &(p, _) in &list.targets {
        unsafe { MinHook::queue_enable_hook(p) }.map_err(|_| WSAEOPNOTSUPP)?
    }
    let mut module = null_mut();
    if unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            winsocks5_init as *const u16,
            &mut module,
        )
    } == 0
    {
        return Err(WSAEFAULT);
    }
    apply()?;
    CONFIG.set(cfg).map_err(|_| WSAEALREADY)?;
    list.commit();
    Ok(())
}

#[cfg(test)]
mod installation_tests {
    use super::*;
    use minhook::MH_STATUS;
    use std::{net::TcpListener, process::Command, sync::mpsc};

    unsafe extern "system" fn unused_shutdown(_: SOCKET, _: i32) -> i32 {
        SOCKET_ERROR
    }

    #[test]
    #[ignore = "isolated process for MinHook activation failure"]
    fn partial_enable_child() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        let timeout = Duration::from_secs(1);
        let cfg = Config {
            proxy,
            timeout,
            client: Socks5Client::new(proxy, timeout, None).unwrap(),
            credentials: None,
            proxy_dns: true,
        };
        let enabled = connect as *mut c_void;
        let queued = WSAConnect as *mut c_void;
        let unrelated = shutdown as *mut c_void;
        unsafe { MinHook::create_hook(unrelated, unused_shutdown as *mut c_void) }.unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let mut caller = None;
        let result = install_with_activation(cfg, || {
            unsafe { MinHook::enable_hook(enabled) }.unwrap();
            assert_eq!(
                unsafe { MinHook::enable_hook(enabled) },
                Err(MH_STATUS::MH_ERROR_ENABLED)
            );
            test_gate::install_for(
                test_gate::HOOK_ACTIVATION_WAIT,
                enabled as SOCKET,
                Box::new(move || entered_tx.send(()).unwrap()),
            );
            caller = Some(thread::spawn(move || {
                let addr = SockAddr::from(proxy);
                let result = unsafe { connect(INVALID_SOCKET, addr.as_ptr().cast(), addr.len()) };
                done_tx.send((result, last())).unwrap();
            }));
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                done_rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            Err(WSAEOPNOTSUPP)
        });
        assert_eq!(result, Err(WSAEOPNOTSUPP));
        assert!(CONFIG.get().is_none());
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            (SOCKET_ERROR, WSAENOTSOCK)
        );
        caller.unwrap().join().unwrap();
        for target in [enabled, queued] {
            assert_eq!(
                unsafe { MinHook::remove_hook(target) },
                Err(MH_STATUS::MH_ERROR_NOT_CREATED),
                "failed activation kept a hook registered"
            );
        }
        unsafe { MinHook::remove_hook(unrelated) }.expect("rollback touched an unrelated hook");
    }

    #[test]
    fn partial_activation_rolls_back() {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "hooks::installation_tests::partial_enable_child",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
fn install_config(
    proxy: SocketAddr,
    timeout: Duration,
    credentials: Option<Credentials>,
    proxy_dns: bool,
) -> i32 {
    if proxy.ip().is_unspecified() || proxy.port() == 0 || timeout.is_zero() {
        return WSAEINVAL;
    }
    let client = match Socks5Client::new(proxy, timeout, credentials.clone()) {
        Ok(client) => client,
        Err(_) => return WSAEINVAL,
    };
    let status = std::panic::catch_unwind(|| {
        *INSTALL.get_or_init(|| {
            install(Config {
                proxy,
                timeout,
                client,
                credentials: credentials.clone(),
                proxy_dns,
            })
            .err()
            .unwrap_or(0)
        })
    })
    .unwrap_or(WSAENOBUFS);
    if status == 0
        && (config().proxy != proxy
            || config().timeout != timeout
            || config().credentials != credentials
            || config().proxy_dns != proxy_dns)
    {
        WSAEALREADY
    } else {
        status
    }
}

fn parse_environment(
    values: [Option<String>; 6],
) -> Result<(SocketAddr, Duration, Option<Credentials>, bool)> {
    let [address, port, timeout, username, password, dns] = values;
    let address = address.as_deref().unwrap_or("127.0.0.1");
    let port: u16 = port
        .as_deref()
        .unwrap_or("12334")
        .parse()
        .map_err(|_| WSAEINVAL)?;
    let proxy = match address.parse::<Ipv4Addr>() {
        Ok(ip) => SocketAddr::from((ip, port)),
        Err(_) => SocketAddr::V6(
            format!("[{address}]:{port}")
                .parse::<SocketAddrV6>()
                .map_err(|_| WSAEINVAL)?,
        ),
    };
    let proxy = canonical_address(proxy);
    let seconds: u32 = timeout
        .as_deref()
        .unwrap_or("30")
        .parse()
        .map_err(|_| WSAEINVAL)?;
    let millis = seconds
        .checked_mul(1000)
        .filter(|n| *n != 0)
        .ok_or(WSAEINVAL)?;
    let username = username.unwrap_or_default().into_bytes();
    let password = password.unwrap_or_default().into_bytes();
    let credentials = if username.is_empty() && password.is_empty() {
        None
    } else if username.is_empty()
        || password.is_empty()
        || username.len() > 255
        || password.len() > 255
    {
        return Err(WSAEINVAL);
    } else {
        Some(Credentials { username, password })
    };
    let proxy_dns = match dns.as_deref() {
        None | Some("1") => true,
        Some("0") => false,
        Some(_) => return Err(WSAEINVAL),
    };
    if proxy.ip().is_unspecified() || port == 0 {
        return Err(WSAEINVAL);
    }
    Ok((
        proxy,
        Duration::from_millis(millis as u64),
        credentials,
        proxy_dns,
    ))
}

#[unsafe(no_mangle)]
pub extern "system" fn winsocks5_init() -> i32 {
    std::panic::catch_unwind(|| {
        let mut values: [Option<String>; 6] = Default::default();
        for (slot, name) in values.iter_mut().zip([
            "SOCKS5_PROXY_ADDRESS",
            "SOCKS5_PROXY_PORT",
            "SOCKS5_PROXY_TIMEOUT",
            "SOCKS5_PROXY_LOGIN",
            "SOCKS5_PROXY_PASSWORD",
            "SOCKS5_PROXY_DNS",
        ]) {
            *slot = match std::env::var(name) {
                Ok(value) => Some(value),
                Err(std::env::VarError::NotPresent) => None,
                Err(std::env::VarError::NotUnicode(_)) => return WSAEINVAL,
            };
        }
        match parse_environment(values) {
            Ok((proxy, timeout, credentials, proxy_dns)) => {
                install_config(proxy, timeout, credentials, proxy_dns)
            }
            Err(e) => e,
        }
    })
    .unwrap_or(WSAENOBUFS)
}

#[cfg(test)]
mod environment_tests {
    use super::*;

    #[test]
    fn environment_defaults_validation_and_timeout_units() {
        let (proxy, timeout, auth, proxy_dns) =
            parse_environment([None, None, None, None, None, None]).unwrap();
        assert_eq!(proxy, "127.0.0.1:12334".parse().unwrap());
        assert_eq!(timeout, Duration::from_secs(30));
        assert!(auth.is_none());
        assert!(proxy_dns);
        let values = || {
            [
                Some("127.0.0.1".into()),
                Some("19081".into()),
                Some("5".into()),
                Some("user".into()),
                Some("pass".into()),
                None,
            ]
        };
        let (_, timeout, auth, proxy_dns) = parse_environment(values()).unwrap();
        assert_eq!(timeout, Duration::from_secs(5));
        assert_eq!(auth.unwrap().username, b"user");
        assert!(proxy_dns);
        for (value, expected) in [("1", true), ("0", false)] {
            let mut input = values();
            input[5] = Some(value.into());
            let (_, _, _, proxy_dns) = parse_environment(input).unwrap();
            assert_eq!(proxy_dns, expected);
        }
        for (input, expected) in [
            ("::1", "[::1]:19081"),
            ("fe80::1%12", "[fe80::1%12]:19081"),
            ("::ffff:127.0.0.1", "127.0.0.1:19081"),
        ] {
            let mut vars = values();
            vars[0] = Some(input.into());
            assert_eq!(
                parse_environment(vars).unwrap().0,
                expected.parse().unwrap()
            );
        }
        for (index, bad) in [
            (0, "bad"),
            (0, "0.0.0.0"),
            (0, "::"),
            (0, "::ffff:0.0.0.0"),
            (1, "0"),
            (1, "65536"),
            (2, "0"),
            (2, "4294968"),
            (2, "bad"),
            (3, ""),
            (4, ""),
            (5, "2"),
            (5, "true"),
            (5, ""),
        ] {
            let mut input = values();
            input[index] = Some(bad.into());
            assert!(matches!(parse_environment(input), Err(WSAEINVAL)));
        }
        let mut input = values();
        input[3] = Some("x".repeat(256));
        assert!(matches!(parse_environment(input), Err(WSAEINVAL)));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::os::windows::io::IntoRawSocket;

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
