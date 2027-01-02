// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Register Winsock detours, activate them together and roll back failed installs.

use super::config::Config;
use super::*;
use crate::winsocks5_init;
use minhook::MinHook;
use windows_sys::Win32::System::LibraryLoader::*;

static CONFIG: OnceLock<Config> = OnceLock::new();
static INSTALL: OnceLock<i32> = OnceLock::new();
static HOOK_ACTIVATION: Mutex<()> = Mutex::new(());

pub(super) fn config() -> &'static Config {
    CONFIG
        .get()
        .expect("hooks are active only after configuration")
}

pub(crate) fn initialize() -> i32 {
    let mut requested = match Config::from_environment() {
        Ok(cfg) => Some(cfg),
        Err(err) => return err,
    };
    // Only the installing thread moves its configuration into CONFIG.
    // Other callers compare their validated settings after installation finishes.
    let status = *INSTALL.get_or_init(|| install(requested.take().unwrap()).err().unwrap_or(0));
    if status == 0 && requested.is_some_and(|cfg| &cfg != config()) {
        WSAEALREADY
    } else {
        status
    }
}

macro_rules! hook {
    ($list:ident, $target:expr, $handler:path, ($($arg:ident: $ty:ty),*) -> $ret:ty $(, $native:ident)?) => {{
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
            // Extension functions must fall back to their own provider's trampoline.
            $(let $native = ORIGINAL.get().unwrap().1;)?
            internal(|| $handler($($arg),* $(, Some($native))?))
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

macro_rules! extension {
    ($probe:ident, $id:ident, $ty:ty) => {{
        let mut function: $ty = None;
        let mut bytes = 0;
        let rc = unsafe {
            WSAIoctl(
                $probe.as_raw_socket() as _,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                ptr::from_ref(&$id).cast(),
                size_of_val(&$id) as u32,
                (&raw mut function).cast(),
                size_of::<$ty>() as u32,
                &mut bytes,
                null_mut(),
                None,
            )
        };
        if rc != 0 {
            return Err(last());
        }
        if bytes as usize != size_of::<$ty>() {
            return Err(WSAEOPNOTSUPP);
        }
        function.ok_or(WSAEOPNOTSUPP)?
    }};
}

fn install_with_activation(cfg: Config, apply: impl FnOnce() -> Result<()>) -> Result<()> {
    let probe = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).map_err(error)?;
    let ex = extension!(probe, WSAID_CONNECTEX, LPFN_CONNECTEX);
    tcp::CONNECT_EX.set(ex).unwrap();
    drop(probe);
    let probe = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).map_err(error)?;
    let send_msg = extension!(probe, WSAID_WSASENDMSG, LPFN_WSASENDMSG);
    let recv_msg = extension!(probe, WSAID_WSARECVMSG, LPFN_WSARECVMSG);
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
    macro_rules! hook_send_msg {
        ($api:expr) => {
            hook!(list, $api, udp::wsa_send_msg, (
                s: SOCKET, msg: *const WSAMSG, flags: u32, sent: *mut u32,
                ov: *mut OVERLAPPED, cb: Callback
            ) -> i32, native)
        };
    }
    hook_send_msg!(WSASendMsg);
    if send_msg as *mut c_void != WSASendMsg as *mut c_void {
        hook_send_msg!(send_msg);
    }
    hook!(list, recv_msg, udp::wsa_recv_msg, (
        s: SOCKET, msg: *mut WSAMSG, read: *mut u32, ov: *mut OVERLAPPED, cb: Callback
    ) -> i32, native);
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
            client: winsocks5_core::Socks5Client::new(proxy, timeout, None).unwrap(),
            proxy_dns: true,
            dns_address: None,
            ipv6: config::Route::Block(WSAEAFNOSUPPORT),
            ipv4: config::Route::Proxy,
            tcp: config::Route::Proxy,
            udp: config::Route::Proxy,
            lan: config::Route::Proxy,
            bypass: Default::default(),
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
        let (_, module) = module_path!().split_once("::").unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg(format!("{module}::partial_enable_child"))
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
