mod common;
mod exports;
#[path = "common/msg.rs"]
mod msg;
use socket2::{Domain, SockAddr, SockRef, Socket, Type};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, FromRawSocket, OwnedHandle},
    ptr::{null, null_mut},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Networking::WinSock::*,
    System::{IO::*, Threading::*},
};
const TIME: Duration = Duration::from_secs(4);
const TARGET: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 3)),
    443,
);

fn install(proxy: SocketAddr, install: extern "system" fn() -> i32) {
    let mut invalid_proxy = proxy;
    invalid_proxy.set_port(0);
    common::configure(invalid_proxy, 3);
    assert_eq!(install(), WSAEINVAL);
    common::configure(proxy, 3);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", "1") };
    assert_eq!(install(), 0);
    assert_eq!(install(), 0);
    common::configure(proxy, 4);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", "1") };
    assert_eq!(install(), WSAEALREADY);
    common::configure(proxy, 3);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", "1") };
}

fn proxy(listener: &TcpListener, cmd: u8, reply: u8) -> thread::JoinHandle<()> {
    let l = listener.try_clone().unwrap();
    thread::spawn(move || {
        let (mut client, _) = l.accept().unwrap();
        client.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        client.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        client.read_exact(&mut req).unwrap();
        if cmd == 1 {
            assert_eq!(req, [5, 1, 0, 1, 192, 0, 2, 3, 1, 187]);
            client.write_all(&[5]).unwrap();
            thread::sleep(Duration::from_millis(100));
            client
                .write_all(&[reply, 0, 1, 127, 0, 0, 1, 0, 1])
                .unwrap();
            if reply == 0 {
                let mut data = [0; 4];
                client.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"ping");
                client.write_all(b"pong").unwrap();
            }
        } else {
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
            relay.set_read_timeout(Some(TIME)).unwrap();
            let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo]).unwrap();
            let mut buf = [0; 100];
            let (n, from) = relay.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"\x00\x00\x00\x01\xc0\x00\x02\x03\x01\xbbping");
            buf[11] = b'o';
            relay.send_to(&buf[..n], from).unwrap();
            assert_eq!(client.read(&mut [0]).unwrap(), 0);
        }
    })
}
fn tcp_socket() -> Socket {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.set_read_timeout(Some(TIME)).unwrap();
    socket
}
fn exchange(socket: Socket, initial: bool) {
    assert_eq!(socket.peer_addr().unwrap().as_socket(), Some(TARGET));
    assert_eq!(socket.read_timeout().unwrap(), Some(TIME));
    socket.set_nonblocking(false).unwrap();
    let mut stream = TcpStream::from(socket);
    if !initial {
        stream.write_all(b"ping").unwrap()
    }
    let mut data = [0; 4];
    stream.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"pong");
}
fn nonblocking(l: &TcpListener, reply: u8) {
    let server = proxy(l, 1, reply);
    let sock = tcp_socket();
    sock.set_nonblocking(true).unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    assert_eq!(
        sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    let mut fd = WSAPOLLFD {
        fd: s,
        events: POLLOUT,
        revents: 0,
    };
    unsafe {
        assert_eq!(WSAPoll(&mut fd, 1, 10), 0);
        assert_eq!(send(s, b"bad".as_ptr(), 3, 0), -1);
        assert_eq!(WSAGetLastError(), WSAEWOULDBLOCK);
        let mut w = FD_SET {
            fd_count: 1,
            ..Default::default()
        };
        w.fd_array[0] = s;
        let mut x = w;
        assert_eq!(
            select(
                0,
                null_mut(),
                &mut w,
                &mut x,
                &TIMEVAL {
                    tv_sec: 3,
                    tv_usec: 0
                }
            ),
            1
        );
        assert_eq!(
            (w.fd_count, x.fd_count),
            if reply == 0 { (1, 0) } else { (0, 1) }
        );
    }
    if reply == 0 {
        exchange(sock, false)
    } else {
        assert_eq!(
            sock.take_error().unwrap().unwrap().raw_os_error(),
            Some(WSAECONNREFUSED)
        );
        assert!(sock.take_error().unwrap().is_none());
    }
    server.join().unwrap();
}
fn event_select(l: &TcpListener) {
    let server = proxy(l, 1, 0);
    let sock = tcp_socket();
    let s = sock.as_raw_socket() as SOCKET;
    unsafe {
        let h = WSACreateEvent();
        assert_eq!(WSAEventSelect(s, h, FD_CONNECT as i32), 0);
        assert_eq!(
            sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
            Some(WSAEWOULDBLOCK)
        );
        assert_eq!(WaitForSingleObject(h as _, 10), WAIT_TIMEOUT);
        assert_eq!(WaitForSingleObject(h as _, 3000), WAIT_OBJECT_0);
        let mut events = WSANETWORKEVENTS::default();
        assert_eq!(WSAEnumNetworkEvents(s, h, &mut events), 0);
        assert_ne!(events.lNetworkEvents & FD_CONNECT as i32, 0);
        assert_eq!(events.iErrorCode[FD_CONNECT_BIT as usize], 0);
        assert_eq!(WSAEventSelect(s, 0, 0), 0);
        WSACloseEvent(h);
    }
    exchange(sock, false);
    server.join().unwrap();
}
fn connect_ex_fn(s: SOCKET) -> LPFN_CONNECTEX {
    let mut func = None;
    unsafe {
        assert_eq!(
            WSAIoctl(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&WSAID_CONNECTEX as *const windows_sys::core::GUID).cast(),
                16,
                (&mut func as *mut LPFN_CONNECTEX).cast(),
                size_of::<LPFN_CONNECTEX>() as _,
                &mut 0,
                null_mut(),
                None
            ),
            0
        );
    }
    func
}

fn repeated_tcp_connect_preserves_direct_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(direct).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(TIME)).unwrap();
    peer.set_read_timeout(Some(TIME)).unwrap();
    let s = client.as_raw_socket() as SOCKET;
    let addr = SockAddr::from(TARGET);

    for api in ["connect", "WSAConnect", "ConnectEx"] {
        unsafe {
            let rc = match api {
                "connect" => connect(s, addr.as_ptr().cast(), addr.len()),
                "WSAConnect" => WSAConnect(
                    s,
                    addr.as_ptr().cast(),
                    addr.len(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                ),
                _ => {
                    let mut ov = OVERLAPPED::default();
                    let rc = connect_ex_fn(s).unwrap()(
                        s,
                        addr.as_ptr().cast(),
                        addr.len(),
                        null(),
                        0,
                        null_mut(),
                        &mut ov,
                    );
                    assert_eq!(rc, 0);
                    assert_eq!(WSAGetLastError(), WSAEISCONN);
                    assert_eq!(ov.Internal, 0);
                    SOCKET_ERROR
                }
            };
            assert_eq!(rc, SOCKET_ERROR, "{api}");
            assert_eq!(WSAGetLastError(), WSAEISCONN, "{api}");
        }
        assert_eq!(client.peer_addr().unwrap(), direct, "{api}");
        peer.write_all(b"ping").unwrap();
        let mut payload = [0; 4];
        client.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"ping", "{api}");
        client.write_all(b"pong").unwrap();
        peer.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"pong", "{api}");
    }
}

fn connect_ex(l: &TcpListener, reply: u8, with_event: bool) {
    let server = proxy(l, 1, reply);
    let sock = tcp_socket();
    sock.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    let addr = SockAddr::from(TARGET);
    let func = connect_ex_fn(s);
    unsafe {
        let port = CreateIoCompletionPort(s as _, null_mut(), 77, 1);
        assert!(!port.is_null());
        let event = with_event.then(|| {
            let handle = WSACreateEvent() as HANDLE;
            assert!(!handle.is_null());
            OwnedHandle::from_raw_handle(handle)
        });
        let mut ov = OVERLAPPED {
            hEvent: event
                .as_ref()
                .map_or(null_mut(), OwnedHandle::as_raw_handle),
            ..Default::default()
        };
        assert_eq!(
            func.unwrap()(
                s,
                addr.as_ptr().cast(),
                addr.len(),
                b"ping".as_ptr().cast(),
                4,
                null_mut(),
                &mut ov
            ),
            0
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        let mut done = null_mut();
        let mut key = 0;
        let mut bytes = 0;
        assert_eq!(
            GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut done, 3500),
            i32::from(reply == 0),
            "{}",
            GetLastError()
        );
        assert_eq!(done, &raw mut ov);
        if let Some(event) = &event {
            assert_eq!(
                WaitForSingleObject(event.as_raw_handle(), 1000),
                WAIT_OBJECT_0
            );
        }
        if reply != 0 {
            assert_eq!(ov.Internal as i32, STATUS_CONNECTION_REFUSED);
            assert_eq!((bytes, key), (0, 77));
            CloseHandle(port);
            server.join().unwrap();
            return;
        }
        assert_eq!((bytes, key), (4, 77));
        assert_eq!(
            setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0),
            0,
            "{}",
            WSAGetLastError()
        );
        CloseHandle(port);
    }
    exchange(sock, true);
    server.join().unwrap();
}
fn udp(l: &TcpListener, connected: bool, nonblocking: bool) {
    let server = proxy(l, 3, 0);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    if connected {
        sock.connect(TARGET).unwrap();
        assert_eq!(sock.peer_addr().unwrap(), TARGET)
    }
    sock.set_nonblocking(nonblocking).unwrap();
    let start = std::time::Instant::now();
    loop {
        let result = if connected {
            sock.send(b"ping")
        } else {
            sock.send_to(b"ping", TARGET)
        };
        if nonblocking
            && result
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
        {
            assert!(start.elapsed() < TIME);
            let mut fd = WSAPOLLFD {
                fd: sock.as_raw_socket() as _,
                events: POLLOUT,
                revents: 0,
            };
            assert_eq!(unsafe { WSAPoll(&mut fd, 1, 3000) }, 1);
            assert_ne!(fd.revents & POLLOUT, 0);
            continue;
        }
        assert_eq!(result.unwrap(), 4);
        break;
    }
    sock.set_nonblocking(false).unwrap();
    let mut data = [0; 4];
    if connected {
        assert_eq!(sock.recv(&mut data).unwrap(), 4)
    } else {
        assert_eq!(sock.recv_from(&mut data).unwrap(), (4, TARGET))
    }
    assert_eq!(&data, b"pong");
    drop(sock);
    server.join().unwrap();
}
fn overlapped_udp(l: &TcpListener) {
    let server = proxy(l, 3, 0);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    unsafe {
        let mut rx = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        let mut tx = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        let mut data = [0u8; 4];
        let input = [
            WSABUF {
                buf: data.as_mut_ptr(),
                len: 1,
            },
            WSABUF {
                buf: data.as_mut_ptr().add(1),
                len: 3,
            },
        ];
        let mut source = SOCKADDR_IN::default();
        let mut len = 16;
        let mut flags = 0;
        assert_eq!(
            WSARecvFrom(
                s,
                input.as_ptr(),
                2,
                null_mut(),
                &mut flags,
                (&mut source as *mut SOCKADDR_IN).cast(),
                &mut len,
                &mut rx,
                None
            ),
            -1
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        let out = [
            WSABUF {
                buf: b"p".as_ptr().cast_mut(),
                len: 1,
            },
            WSABUF::default(),
            WSABUF {
                buf: b"ing".as_ptr().cast_mut(),
                len: 3,
            },
        ];
        let target = SockAddr::from(TARGET);
        assert_eq!(
            WSASendTo(
                s,
                out.as_ptr(),
                out.len() as u32,
                null_mut(),
                0,
                target.as_ptr().cast(),
                target.len(),
                &mut tx,
                None
            ),
            -1
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        for ov in [&tx, &rx] {
            assert_eq!(WaitForSingleObject(ov.hEvent, 4000), WAIT_OBJECT_0);
            let mut count = 0;
            assert_eq!(
                WSAGetOverlappedResult(s, ov, &mut count, 0, &mut flags),
                1,
                "{}",
                WSAGetLastError()
            );
            assert_eq!(count, 4);
            CloseHandle(ov.hEvent);
        }
        assert_eq!(&data, b"pong");
        assert_eq!(source.sin_addr.S_un.S_addr.to_ne_bytes(), [192, 0, 2, 3]);
        assert_eq!(u16::from_be(source.sin_port), 443);
    }
    drop(sock);
    server.join().unwrap();
}

fn cancelled_udp() {
    for close in [false, true] {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s = sock.as_raw_socket() as SOCKET;
        unsafe {
            let port = CreateIoCompletionPort(s as _, null_mut(), 99, 1);
            assert!(!port.is_null());
            let mut ov = OVERLAPPED::default();
            let mut data = [0u8; 16];
            let buf = WSABUF {
                buf: data.as_mut_ptr(),
                len: 16,
            };
            let mut flags = 0;
            assert_eq!(
                WSARecv(s, &buf, 1, null_mut(), &mut flags, &mut ov, None),
                -1
            );
            assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
            thread::sleep(Duration::from_millis(30));
            let mut done = null_mut();
            let mut key = 0;
            let mut bytes = 0;
            if close {
                drop(sock)
            } else {
                let mut second = OVERLAPPED::default();
                let mut other = [0u8; 16];
                let buf2 = WSABUF {
                    buf: other.as_mut_ptr(),
                    len: 16,
                };
                assert_eq!(
                    WSARecv(s, &buf2, 1, null_mut(), &mut flags, &mut second, None),
                    SOCKET_ERROR
                );
                assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
                assert_eq!(CancelIoEx(s as _, &second), 1);
                assert_eq!(
                    GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut done, 1000),
                    0
                );
                assert_eq!(GetLastError(), ERROR_OPERATION_ABORTED);
                assert_eq!(done, &raw mut second);
                assert_eq!(CancelIoEx(s as _, &ov), 1)
            }
            assert_eq!(
                GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut done, 3000),
                0
            );
            assert_eq!(GetLastError(), ERROR_OPERATION_ABORTED);
            assert_eq!(done, &raw mut ov);
            assert_eq!((bytes, key), (0, 99));
            CloseHandle(port);
        }
    }
}

fn udp_callback(l: &TcpListener) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static RESULT: AtomicU32 = AtomicU32::new(0);
    unsafe extern "system" fn callback(err: u32, n: u32, _: *mut OVERLAPPED, _: u32) {
        RESULT.store(if err == 0 { n } else { err }, Ordering::Release);
    }
    let server = proxy(l, 3, 0);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.connect(TARGET).unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    unsafe {
        let mut rx = OVERLAPPED::default();
        let mut tx = OVERLAPPED::default();
        let mut data = [0u8; 4];
        let input = WSABUF {
            buf: data.as_mut_ptr(),
            len: 4,
        };
        let out = WSABUF {
            buf: b"ping".as_ptr().cast_mut(),
            len: 4,
        };
        let mut flags = 0;
        assert_eq!(
            WSARecv(
                s,
                &input,
                1,
                null_mut(),
                &mut flags,
                &mut rx,
                Some(callback)
            ),
            -1
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(WSASend(s, &out, 1, null_mut(), 0, &mut tx, None), -1);
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        let mut count = 0;
        assert_eq!(WSAGetOverlappedResult(s, &tx, &mut count, 1, &mut flags), 1);
        assert_eq!(count, 4);
        assert_eq!(SleepEx(3500, 1), WAIT_IO_COMPLETION);
        assert_eq!(RESULT.load(Ordering::Acquire), 4);
        assert_eq!(&data, b"pong");
    }
    drop(sock);
    server.join().unwrap();
}

fn direct_loopback() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    assert_eq!(stream.peer_addr().unwrap(), addr);
    let (mut client, _) = server.accept().unwrap();
    stream.write_all(b"echo").unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"echo");
}

fn message_window(l: &TcpListener) {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    let server = proxy(l, 1, 0);
    let socket = tcp_socket();
    let s = socket.as_raw_socket() as SOCKET;
    let addr = SockAddr::from(TARGET);
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            windows_sys::w!("STATIC"),
            null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            null_mut(),
            null(),
        );
        assert!(!hwnd.is_null());
        let msg = WM_USER + 17;
        assert_eq!(WSAAsyncSelect(s, hwnd, msg, FD_CONNECT as i32), 0);
        assert_eq!(
            WSAConnect(
                s,
                addr.as_ptr().cast(),
                addr.len(),
                null(),
                null_mut(),
                null(),
                null()
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSAEWOULDBLOCK);
        let mut received = MSG::default();
        let start = std::time::Instant::now();
        while PeekMessageW(&mut received, hwnd, msg, msg, PM_REMOVE) == 0 {
            assert!(start.elapsed() < TIME);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(received.wParam, s);
        assert_eq!(received.lParam, FD_CONNECT as isize);
        assert_eq!(WSAAsyncSelect(s, hwnd, 0, 0), 0);
        DestroyWindow(hwnd);
    }
    exchange(socket, false);
    server.join().unwrap();
}

fn dual_stack(l: &TcpListener) {
    let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let v6_only = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    v6_only.set_only_v6(true).unwrap();
    assert_eq!(
        v6_only.connect(&target.into()).unwrap_err().raw_os_error(),
        Some(WSAEAFNOSUPPORT)
    );
    let listener = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        client.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        client.read_exact(&mut hello).unwrap();
        client.write_all(&[5, 0]).unwrap();
        let mut req = [0; 22];
        client.read_exact(&mut req).unwrap();
        assert_eq!(
            req,
            [
                5, 1, 0, 4, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187
            ]
        );
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
    });
    let socket = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    socket.set_only_v6(false).unwrap();
    socket.connect(&target.into()).unwrap();
    assert_eq!(socket.peer_addr().unwrap().as_socket(), Some(target));
    server.join().unwrap();
}

fn close_pending(l: &TcpListener) {
    let sock = tcp_socket();
    sock.set_nonblocking(true).unwrap();
    assert_eq!(
        sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    let (mut proxy, _) = l.accept().unwrap();
    proxy
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut hello = [0; 3];
    proxy.read_exact(&mut hello).unwrap();
    let raw = sock.as_raw_socket();
    drop(sock);
    for _ in 0..64 {
        let next = tcp_socket();
        assert!(next.peer_addr().is_err());
        if next.as_raw_socket() == raw {
            eprintln!("reused handle {raw}");
            break;
        }
    }
    match proxy.read(&mut hello) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("pending connection did not close promptly: {other:?}"),
    }
}

fn udp_echo_proxy(l: &TcpListener) -> thread::JoinHandle<()> {
    let l = l.try_clone().unwrap();
    thread::spawn(move || {
        let (mut control, _) = l.accept().unwrap();
        control.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        control.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        control.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        control.read_exact(&mut req).unwrap();
        assert_eq!(req[1], 3);
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])
            .unwrap();
        let mut buf = [0u8; 2048];
        loop {
            match relay.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if relay.send_to(&buf[..n], from).is_err() {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
    })
}

fn recv_small(sock: &UdpSocket, buf: &mut [u8]) -> (Result<usize, i32>, u32) {
    let mut src = SOCKADDR_STORAGE::default();
    let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
    let flags = 0u32;
    let n = unsafe {
        recvfrom(
            sock.as_raw_socket() as _,
            buf.as_mut_ptr(),
            buf.len() as i32,
            0,
            (&mut src as *mut SOCKADDR_STORAGE).cast(),
            &mut len,
        )
    };
    if n < 0 {
        (Err(unsafe { WSAGetLastError() }), flags)
    } else {
        (Ok(n as usize), flags)
    }
}

fn udp_peek_and_scatter(l: &TcpListener) {
    let server = udp_echo_proxy(l);
    let direct_receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct_receiver.set_read_timeout(Some(TIME)).unwrap();
    let direct_sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let payload = b"0123456789";
    direct_sender
        .send_to(payload, direct_receiver.local_addr().unwrap())
        .unwrap();
    let mut direct_buf = [0u8; 4];
    let direct = recv_small(&direct_receiver, &mut direct_buf);

    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    sock.connect(TARGET).unwrap();
    sock.send(payload).unwrap();
    let mut proxied_buf = [0u8; 4];
    let proxied = recv_small(&sock, &mut proxied_buf);
    assert_eq!(
        proxied, direct,
        "small UDP buffer semantics differ from the original Winsock"
    );
    let (proxied_result, proxied_flags) = proxied;
    if let Ok(n) = proxied_result {
        assert_eq!(n, 4);
        assert_eq!(proxied_flags & MSG_TRUNC, MSG_TRUNC);
        assert_eq!(&proxied_buf[..n], b"0123");
    }

    sock.send(b"abcdefghij").unwrap();
    let mut b1 = [0u8; 3];
    let mut b2 = [0u8; 7];
    let bufs = [
        WSABUF::default(),
        WSABUF {
            buf: b1.as_mut_ptr().cast(),
            len: 3,
        },
        WSABUF::default(),
        WSABUF {
            buf: b2.as_mut_ptr().cast(),
            len: 7,
        },
    ];
    let mut flags = 0;
    assert_eq!(
        unsafe {
            WSARecvFrom(
                sock.as_raw_socket() as _,
                bufs.as_ptr(),
                bufs.len() as u32,
                null_mut(),
                &mut flags,
                null_mut(),
                null_mut(),
                null_mut(),
                None,
            )
        },
        0
    );
    assert_eq!(&b1, b"abc");
    assert_eq!(&b2, b"defghij");

    let oversized = vec![0u8; 65_507 - 10 + 1];
    let out = WSABUF {
        buf: oversized.as_ptr().cast_mut(),
        len: oversized.len() as u32,
    };
    assert_eq!(
        unsafe {
            WSASend(
                sock.as_raw_socket() as _,
                &out,
                1,
                null_mut(),
                0,
                null_mut(),
                None,
            )
        },
        SOCKET_ERROR
    );
    assert_eq!(unsafe { WSAGetLastError() }, WSAEMSGSIZE);

    // MSG_PEEK must not consume the datagram.
    sock.send(b"peek").unwrap();
    let mut peeked = [0u8; 4];
    let mut len = size_of::<SOCKADDR_STORAGE>() as i32;
    let flags = MSG_PEEK;
    let n = unsafe {
        recvfrom(
            sock.as_raw_socket() as _,
            peeked.as_mut_ptr(),
            peeked.len() as i32,
            flags,
            null_mut(),
            &mut len,
        )
    };
    assert_eq!(n, 4);
    assert_eq!(&peeked, b"peek");
    let mut normal = [0u8; 4];
    let n = unsafe {
        recv(
            sock.as_raw_socket() as _,
            normal.as_mut_ptr(),
            normal.len() as i32,
            0,
        )
    };
    assert_eq!(n, 4);
    assert_eq!(&normal, b"peek");

    drop(sock);
    server.join().unwrap();
}

fn udp_available_bytes(sock: &UdpSocket) -> (u32, u32) {
    let s = sock.as_raw_socket() as SOCKET;
    let mut legacy = 0;
    let mut modern = 0u32;
    let mut written = 0;
    unsafe {
        assert_eq!(ioctlsocket(s, FIONREAD, &mut legacy), 0);
        assert_eq!(
            WSAIoctl(
                s,
                FIONREAD as u32,
                null(),
                0,
                (&raw mut modern).cast(),
                4,
                &mut written,
                null_mut(),
                None
            ),
            0
        );
    }
    assert_eq!(written, 4);
    (legacy, modern)
}

fn native_udp_available_bytes() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = receiver.local_addr().unwrap();
    sender.send_to(b"one", addr).unwrap();
    sender.send_to(b"seven!!", addr).unwrap();
    wait_udp_available(&receiver, 10);
}

fn wait_udp_available(sock: &UdpSocket, expected: u32) {
    let end = Instant::now() + TIME;
    loop {
        let available = udp_available_bytes(sock);
        if available == (expected, expected) {
            return;
        }
        assert!(
            Instant::now() < end,
            "FIONREAD returned {available:?}, expected {expected}"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

fn check_overlapped_fionread(s: SOCKET, expected: u32) {
    unsafe {
        let event = WSACreateEvent() as HANDLE;
        assert!(!event.is_null());
        let event = OwnedHandle::from_raw_handle(event);
        let mut ov = OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        };
        let mut available = 0u32;
        assert_eq!(
            WSAIoctl(
                s,
                FIONREAD as u32,
                null(),
                0,
                (&raw mut available).cast(),
                4,
                null_mut(),
                &mut ov,
                None
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(
            WaitForSingleObject(event.as_raw_handle(), 2000),
            WAIT_OBJECT_0
        );
        let mut written = 0;
        assert_eq!(WSAGetOverlappedResult(s, &ov, &mut written, 0, &mut 0), 1);
        assert_eq!((written, available), (4, expected));
    }
}

fn wait_udp_readable(sock: &UdpSocket, poll: bool, milliseconds: i32) -> i32 {
    let s = sock.as_raw_socket() as SOCKET;
    unsafe {
        if poll {
            let mut fd = WSAPOLLFD {
                fd: s,
                events: POLLIN,
                revents: 0,
            };
            let rc = WSAPoll(&mut fd, 1, milliseconds);
            if rc == 1 {
                assert_ne!(fd.revents & POLLIN, 0);
            }
            rc
        } else {
            let mut fds = FD_SET {
                fd_count: 1,
                ..Default::default()
            };
            fds.fd_array[0] = s;
            let timeout = TIMEVAL {
                tv_sec: milliseconds / 1000,
                tv_usec: (milliseconds % 1000) * 1000,
            };
            let rc = select(0, &mut fds, null_mut(), null_mut(), &timeout);
            if rc == 1 {
                assert_eq!(fds.fd_array[0], s);
            }
            rc
        }
    }
}

fn udp_send_errors() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut invalid = TARGET;
    invalid.set_port(0);
    for (payload, peer, expected) in [
        (b"ping".as_slice(), invalid, WSAEINVAL),
        (&[0; 65_507], TARGET, WSAEMSGSIZE),
    ] {
        assert_eq!(
            sock.send_to(payload, peer).unwrap_err().raw_os_error(),
            Some(expected)
        );
    }
}

fn udp_readiness_ignores_filtered_packets(l: &TcpListener) {
    let server = udp_echo_proxy(l);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    sock.connect(TARGET).unwrap();
    sock.send(b"ping").unwrap();
    assert_eq!(sock.recv(&mut [0; 8]).unwrap(), 4);
    let unrelated = UdpSocket::bind("127.0.0.1:0").unwrap();
    let destination = sock.local_addr().unwrap();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = TcpStream::connect(tcp_listener.local_addr().unwrap()).unwrap();
    let (mut tcp_peer, _) = tcp_listener.accept().unwrap();
    tcp_peer.write_all(b"ready").unwrap();
    let udp_fd = sock.as_raw_socket() as SOCKET;
    let tcp_fd = tcp.as_raw_socket() as SOCKET;
    unsafe {
        unrelated.send_to(b"ignored", destination).unwrap();
        let mut fds = FD_SET {
            fd_count: 2,
            ..Default::default()
        };
        fds.fd_array[..2].copy_from_slice(&[udp_fd, tcp_fd]);
        let timeout = TIMEVAL {
            tv_sec: 2,
            tv_usec: 0,
        };
        assert_eq!(select(0, &mut fds, null_mut(), null_mut(), &timeout), 1);
        assert_eq!((fds.fd_count, fds.fd_array[0]), (1, tcp_fd));

        unrelated.send_to(b"ignored", destination).unwrap();
        let mut fds = [udp_fd, tcp_fd].map(|fd| WSAPOLLFD {
            fd,
            events: POLLIN,
            revents: 0,
        });
        assert_eq!(WSAPoll(fds.as_mut_ptr(), fds.len() as u32, 2000), 1);
        assert_eq!(fds[0].revents, 0);
        assert_ne!(fds[1].revents & POLLIN, 0);
    }

    for poll in [false, true] {
        unrelated.send_to(b"ignored", destination).unwrap();
        let start = Instant::now();
        assert_eq!(wait_udp_readable(&sock, poll, 50), 0);
        assert!(start.elapsed() >= Duration::from_millis(40));

        thread::scope(|scope| {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (result_tx, result_rx) = mpsc::channel();
            let socket = &sock;
            scope.spawn(move || {
                entered_tx.send(()).unwrap();
                result_tx
                    .send(wait_udp_readable(socket, poll, 2000))
                    .unwrap();
            });
            entered_rx.recv_timeout(TIME).unwrap();
            unrelated.send_to(b"ignored again", destination).unwrap();
            assert_eq!(
                result_rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            sock.send(&[]).unwrap();
            assert_eq!(result_rx.recv_timeout(TIME).unwrap(), 1);
        });
        assert_eq!(udp_available_bytes(&sock), (0, 0));
        assert_eq!(sock.recv(&mut [0; 8]).unwrap(), 0);
        assert_eq!(wait_udp_readable(&sock, poll, 0), 0);
    }
    drop(sock);
    server.join().unwrap();
}

fn udp_fionread_and_peek(l: &TcpListener) {
    let server = udp_echo_proxy(l);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    sock.connect(TARGET).unwrap();
    sock.send(b"ping").unwrap();
    let mut fd = WSAPOLLFD {
        fd: sock.as_raw_socket() as _,
        events: POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { WSAPoll(&mut fd, 1, 2000) }, 1);
    assert_eq!(udp_available_bytes(&sock), (4, 4));
    check_overlapped_fionread(fd.fd, 4);
    let mut data = [0; 32];
    assert_eq!(sock.recv(&mut data).unwrap(), 4);

    let unrelated = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = (Ipv4Addr::LOCALHOST, sock.local_addr().unwrap().port());
    unrelated.send_to(b"ignored", client).unwrap();
    sock.send(b"peek").unwrap();
    assert_eq!(sock.peek(&mut data).unwrap(), 4);
    assert_eq!(&data[..4], b"peek");
    assert_eq!(sock.recv(&mut data).unwrap(), 4);
    assert_eq!(&data[..4], b"peek");

    unrelated.send_to(b"ignored", client).unwrap();
    sock.send(b"first").unwrap();
    sock.send(b"second").unwrap();
    wait_udp_available(&sock, 11);
    assert_eq!(unsafe { WSAPoll(&mut fd, 1, 0) }, 1);
    assert_eq!(sock.peek(&mut data).unwrap(), 5);
    assert_eq!(&data[..5], b"first");
    assert_eq!(udp_available_bytes(&sock), (11, 11));
    assert_eq!(sock.recv(&mut data).unwrap(), 5);
    assert_eq!(&data[..5], b"first");
    assert_eq!(udp_available_bytes(&sock), (6, 6));
    assert_eq!(sock.recv(&mut data).unwrap(), 6);
    assert_eq!(&data[..6], b"second");
    assert_eq!(udp_available_bytes(&sock), (0, 0));
    drop(sock);
    server.join().unwrap();

    let server = udp_echo_proxy(l);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    unrelated
        .send_to(b"direct", sock.local_addr().unwrap())
        .unwrap();
    sock.send_to(b"relay", TARGET).unwrap();
    wait_udp_available(&sock, 11);
    let s = sock.as_raw_socket() as SOCKET;
    let event = unsafe { WSACreateEvent() };
    assert_ne!(event, 0);
    assert_eq!(unsafe { WSAEventSelect(s, event, FD_READ as i32) }, 0);
    assert_eq!(
        sock.peek_from(&mut data).unwrap(),
        (6, unrelated.local_addr().unwrap())
    );
    assert_eq!(&data[..6], b"direct");
    unsafe {
        assert_eq!(WaitForSingleObject(event as _, 2000), WAIT_OBJECT_0);
        let mut events = WSANETWORKEVENTS::default();
        assert_eq!(WSAEnumNetworkEvents(s, event, &mut events), 0);
        assert_ne!(events.lNetworkEvents & FD_READ as i32, 0);
    }
    assert_eq!(
        sock.recv_from(&mut data).unwrap(),
        (6, unrelated.local_addr().unwrap())
    );
    unsafe {
        assert_eq!(WaitForSingleObject(event as _, 2000), WAIT_OBJECT_0);
        let mut events = WSANETWORKEVENTS::default();
        assert_eq!(WSAEnumNetworkEvents(s, event, &mut events), 0);
        assert_ne!(events.lNetworkEvents & FD_READ as i32, 0);
        assert_eq!(WSAEventSelect(s, 0, 0), 0);
        assert_ne!(WSACloseEvent(event), 0);
    }
    assert_eq!(udp_available_bytes(&sock), (5, 5));
    assert_eq!(sock.recv_from(&mut data).unwrap(), (5, TARGET));
    assert_eq!(&data[..5], b"relay");
    drop(sock);
    server.join().unwrap();
}

fn udp_loopback_direct() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_read_timeout(Some(TIME)).unwrap();
    let addr = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.connect(addr).unwrap();
    sender.send(b"ping").unwrap();
    let mut data = [0u8; 4];
    assert_eq!(receiver.recv(&mut data).unwrap(), 4);
    assert_eq!(&data, b"ping");

    let large = vec![0x5a; 60_000];
    sender.send(&large).unwrap();
    let mut received = vec![0; large.len()];
    assert_eq!(receiver.recv(&mut received).unwrap(), large.len());
    assert_eq!(received, large);

    sender.send(&[]).unwrap();
    sender.send(b"short").unwrap();
    let mut short = [0xa5; 8];
    assert_eq!(receiver.recv(&mut short).unwrap(), 0);
    assert_eq!(short, [0xa5; 8]);
    assert_eq!(receiver.peek(&mut short).unwrap(), 5);
    assert_eq!(&short, b"short\xa5\xa5\xa5");
    short.fill(0xa5);
    assert_eq!(receiver.recv(&mut short).unwrap(), 5);
    assert_eq!(&short, b"short\xa5\xa5\xa5");

    let receiver2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(b"pong", receiver2.local_addr().unwrap())
        .unwrap();
    let mut data2 = [0u8; 4];
    assert_eq!(receiver2.recv(&mut data2).unwrap(), 4);
    assert_eq!(&data2, b"pong");
}

fn udp_multicast_direct(l: &TcpListener) {
    let group = Ipv4Addr::new(239, 255, 42, 17);
    let interface = Ipv4Addr::LOCALHOST;
    let receiver = UdpSocket::bind("0.0.0.0:0").unwrap();
    receiver.join_multicast_v4(&group, &interface).unwrap();
    receiver.set_read_timeout(Some(TIME)).unwrap();
    let destination = SocketAddr::from((group, receiver.local_addr().unwrap().port()));
    let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
    let sender_port = sender.local_addr().unwrap().port();
    SockRef::from(&sender)
        .set_multicast_if_v4(&interface)
        .unwrap();
    sender.set_multicast_loop_v4(true).unwrap();
    sender.set_multicast_ttl_v4(0).unwrap();
    sender.set_read_timeout(Some(TIME)).unwrap();
    let expect_packet = |expected: &[u8]| {
        let mut data = [0; 32];
        let (n, source) = receiver.recv_from(&mut data).unwrap();
        assert_eq!(&data[..n], expected);
        assert_eq!(source.port(), sender_port);
    };

    assert_eq!(sender.send_to(b"sendto", destination).unwrap(), 6);
    expect_packet(b"sendto");

    let server = udp_echo_proxy(l);
    let expect_proxied = || {
        let mut data = [0; 8];
        sender.send(b"unicast").unwrap();
        let n = sender.recv(&mut data).unwrap();
        assert_eq!(&data[..n], b"unicast");
    };
    sender.connect(TARGET).unwrap();
    expect_proxied();

    let address = SockAddr::from(destination);
    let data = b"WSASendTo";
    let buffer = WSABUF {
        buf: data.as_ptr().cast_mut().cast(),
        len: data.len() as u32,
    };
    let mut sent = 0;
    assert_eq!(
        unsafe {
            WSASendTo(
                sender.as_raw_socket() as _,
                &buffer,
                1,
                &mut sent,
                0,
                address.as_ptr().cast(),
                address.len(),
                null_mut(),
                None,
            )
        },
        0,
        "WSASendTo error {}",
        unsafe { WSAGetLastError() }
    );
    assert_eq!(sent, buffer.len);
    expect_packet(data);

    sender.connect(destination).unwrap();
    assert_eq!(sender.peer_addr().unwrap(), destination);
    assert_eq!(sender.send(b"connected").unwrap(), 9);
    expect_packet(b"connected");
    sender.connect(TARGET).unwrap();
    assert_eq!(sender.local_addr().unwrap().port(), sender_port);
    expect_proxied();
    drop(sender);
    server.join().unwrap();
}

fn tcp_proxy_drop(l: &TcpListener) {
    let l = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut client, _) = l.accept().unwrap();
        client.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        client.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        client.read_exact(&mut req).unwrap();
        assert_eq!(req[1], 1);
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
        thread::sleep(Duration::from_millis(200));
        drop(client);
    });
    let sock = tcp_socket();
    sock.connect(&TARGET.into()).unwrap();
    let mut stream = TcpStream::from(sock);
    let mut data = [0u8; 1];
    let result = stream.read(&mut data);
    match result {
        Ok(0) => {}
        Err(ref e)
            if matches!(
                e.raw_os_error(),
                Some(WSAECONNRESET) | Some(WSAECONNABORTED)
            ) => {}
        other => panic!("read after proxy drop returned {other:?}"),
    }
    server.join().unwrap();
}

fn close_during_negotiation(l: &TcpListener) {
    let (started_tx, started_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let l = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut client, _) = l.accept().unwrap();
        client.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        client.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        client.read_exact(&mut req).unwrap();
        assert_eq!(req[1], 1);
        let _ = started_tx.send(());
        let mut buf = [0u8; 1];
        let _ = client.read(&mut buf);
        let _ = closed_tx.send(());
    });
    let sock = tcp_socket();
    sock.set_nonblocking(true).unwrap();
    assert_eq!(
        sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    started_rx
        .recv_timeout(TIME)
        .expect("negotiation did not start");
    drop(sock);
    closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("pending negotiation was not aborted on close");
    server.join().unwrap();
}

fn reuse_after_pending_close(l: &TcpListener) {
    let (old_ready_tx, old_ready_rx) = mpsc::channel();
    let (old_closed_tx, old_closed_rx) = mpsc::channel();
    let l = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut first, _) = l.accept().unwrap();
        first.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        first.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        first.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        first.read_exact(&mut req).unwrap();
        assert_eq!(req[1], 1);
        let _ = old_ready_tx.send(());
        let mut buf = [0u8; 1];
        let _ = first.read(&mut buf);
        let _ = old_closed_tx.send(());

        let (mut second, _) = l.accept().unwrap();
        second.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        second.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        second.write_all(&[5, 0]).unwrap();
        let mut req = [0; 10];
        second.read_exact(&mut req).unwrap();
        assert_eq!(req[1], 1);
        second.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
        let mut data = [0; 4];
        second.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"ping");
        second.write_all(b"pong").unwrap();
    });
    let sock = tcp_socket();
    sock.set_nonblocking(true).unwrap();
    assert_eq!(
        sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    old_ready_rx
        .recv_timeout(TIME)
        .expect("old negotiation did not start");
    let old_raw = sock.as_raw_socket() as SOCKET;
    drop(sock);
    old_closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("old negotiation was not aborted on close");

    // Keep each candidate alive so Windows can choose a different handle next time.
    let mut candidates = Vec::new();
    let mut reused = None;
    for _ in 0..512 {
        let candidate = tcp_socket();
        if candidate.as_raw_socket() as SOCKET == old_raw {
            reused = Some(candidate);
            break;
        }
        candidates.push(candidate);
    }
    let new_sock = match reused {
        Some(sock) => {
            eprintln!("pending-close reuse: observed old socket handle {old_raw}");
            sock
        }
        None => {
            eprintln!(
                "pending-close reuse: old socket handle {old_raw} not reused after 512 attempts; exact-reuse scenario not covered"
            );
            candidates.pop().unwrap()
        }
    };
    let raw = new_sock.as_raw_socket() as SOCKET;
    new_sock.set_nonblocking(true).unwrap();
    assert_eq!(
        new_sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    let mut fd = WSAPOLLFD {
        fd: raw,
        events: POLLOUT,
        revents: 0,
    };
    unsafe { assert_eq!(WSAPoll(&mut fd, 1, 3000), 1) };
    assert_ne!(fd.revents & POLLOUT, 0, "new connection not writable");
    assert!(
        new_sock.take_error().unwrap().is_none(),
        "new connection error: {:?}",
        new_sock.take_error().unwrap()
    );
    new_sock.set_nonblocking(false).unwrap();
    let mut stream = TcpStream::from(new_sock);
    stream.write_all(b"ping").unwrap();
    let mut data = [0; 4];
    stream.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"pong");
    server.join().unwrap();
}

fn udp_cancel_opening_sender_keeps_same_association(l: &TcpListener) {
    let l = l.try_clone().unwrap();
    let (requested_tx, requested_rx) = mpsc::channel();
    let (reply_tx, reply_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut control, _) = l.accept().unwrap();
        control.set_read_timeout(Some(TIME)).unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        control.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).unwrap();
        assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay.set_read_timeout(Some(TIME)).unwrap();
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        requested_tx.send(()).unwrap();
        reply_rx.recv_timeout(TIME).unwrap();
        let mut reply = b"\x05\x00\x00\x03\x09127.0.0.1".to_vec();
        reply.extend_from_slice(&[hi, lo]);
        control.write_all(&reply[..5]).unwrap();
        thread::sleep(Duration::from_millis(10));
        control.write_all(&reply[5..]).unwrap();
        let mut datagram = [0; 14];
        assert_eq!(relay.recv_from(&mut datagram).unwrap().0, 14);
        assert_eq!(&datagram[10..], b"keep");
    });

    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect(TARGET).unwrap();
    let s = socket.as_raw_socket() as SOCKET;
    let raw = unsafe { CreateIoCompletionPort(s as HANDLE, null_mut(), 77, 1) };
    assert!(!raw.is_null());
    let _port = unsafe { OwnedHandle::from_raw_handle(raw) };

    // Keep the storage valid while either request is pending, including on failure.
    let pending = Box::into_raw(Box::new([OVERLAPPED::default(), OVERLAPPED::default()]));
    let first = pending.cast::<OVERLAPPED>();
    let second = unsafe { first.add(1) };
    let submit = |data: &'static [u8; 4], ov: *mut OVERLAPPED| unsafe {
        let buf = WSABUF {
            buf: data.as_ptr().cast_mut(),
            len: 4,
        };
        assert_eq!(WSASend(s, &buf, 1, null_mut(), 0, ov, None), SOCKET_ERROR);
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
    };
    submit(b"drop", first);
    requested_rx.recv_timeout(TIME).unwrap();
    submit(b"keep", second);
    assert_eq!(unsafe { CancelIoEx(s as HANDLE, first) }, 1);
    let mut bytes = 0;
    let mut key = 0;
    let mut completed = null_mut();
    assert_eq!(
        unsafe { GetQueuedCompletionStatus(raw, &mut bytes, &mut key, &mut completed, 1000) },
        0
    );
    assert_eq!(unsafe { GetLastError() }, ERROR_OPERATION_ABORTED);
    assert_eq!((completed, bytes, key), (first, 0, 77));
    reply_tx.send(()).unwrap();
    assert_eq!(
        unsafe { GetQueuedCompletionStatus(raw, &mut bytes, &mut key, &mut completed, 3000) },
        1
    );
    assert_eq!((completed, bytes, key), (second, 4, 77));
    unsafe { drop(Box::from_raw(pending)) };
    server.join().unwrap();
}

fn udp_multiple_pending(l: &TcpListener) {
    let server = udp_echo_proxy(l);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.connect(TARGET).unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    unsafe {
        let port = CreateIoCompletionPort(s as _, null_mut(), 5, 1);
        assert!(!port.is_null());
        let mut ov1 = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        let mut ov2 = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        let mut buf1 = [0u8; 4];
        let mut buf2 = [0u8; 4];
        let input1 = WSABUF {
            buf: buf1.as_mut_ptr().cast(),
            len: 4,
        };
        let input2 = WSABUF {
            buf: buf2.as_mut_ptr().cast(),
            len: 4,
        };
        let mut flags1 = 0;
        let mut flags2 = 0;
        let mut ignored = 0;
        assert_eq!(
            WSARecvFrom(
                s,
                &input1,
                1,
                &mut ignored,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                None
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSAEFAULT);
        assert_eq!(
            WSARecvFrom(
                s,
                &input1,
                1,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut ov1,
                None
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSAEFAULT);
        assert_eq!(
            WSAGetOverlappedResult(s, &ov1, &mut ignored, 0, null_mut()),
            0
        );
        assert_eq!(WSAGetLastError(), WSAEFAULT);
        assert_eq!(sock.send(b"ping").unwrap(), 4);
        assert_eq!(
            WSARecvFrom(
                s,
                &input1,
                1,
                null_mut(),
                &mut flags1,
                null_mut(),
                null_mut(),
                &mut ov1,
                None
            ),
            -1
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(
            WSARecvFrom(
                s,
                &input2,
                1,
                null_mut(),
                &mut flags2,
                null_mut(),
                null_mut(),
                &mut ov2,
                None
            ),
            -1
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(WaitForSingleObject(ov1.hEvent, 3000), WAIT_OBJECT_0);
        let mut count = 0;
        assert_eq!(
            WSAGetOverlappedResult(s, &ov1, &mut count, 0, &mut flags1),
            1,
            "ov1 failed: count={count}, error={}",
            WSAGetLastError()
        );
        assert_eq!(count, 4);
        assert_eq!(&buf1, b"ping");
        assert_eq!(CancelIoEx(s as _, &ov2), 1);
        assert_eq!(WaitForSingleObject(ov2.hEvent, 2000), WAIT_OBJECT_0);
        assert_eq!(
            WSAGetOverlappedResult(s, &ov2, &mut count, 0, &mut flags2),
            0
        );
        assert_eq!(WSAGetLastError(), WSA_OPERATION_ABORTED);
        CloseHandle(ov1.hEvent);
        CloseHandle(ov2.hEvent);
        CloseHandle(port);
    }
    drop(sock);
    server.join().unwrap();
}

fn udp_silent_relay(l: &TcpListener) {
    let (release_tx, release_rx) = mpsc::channel();
    let l = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut control, _) = l.accept().unwrap();
        control.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        control.read_exact(&mut hello).unwrap();
        control.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).unwrap();
        assert_eq!(request[1], 3);
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])
            .unwrap();
        release_rx.recv_timeout(TIME).unwrap();
    });
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    assert_eq!(sock.send_to(b"ping", TARGET).unwrap(), 4);
    let err = sock.recv_from(&mut [0; 4]).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "unexpected receive error: {err}"
    );
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

fn udp_closed_relay(l: &TcpListener) {
    // Reserve a loopback port and release it before sending, so Windows can
    // report ICMP port-unreachable. The OS may assign the port elsewhere.
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().unwrap();
    drop(relay);

    let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct
        .set_read_timeout(Some(Duration::from_millis(750)))
        .unwrap();
    direct.connect(relay_addr).unwrap();
    direct.send(b"ping").unwrap();
    let direct_err = direct.recv(&mut [0; 8]).unwrap_err();
    eprintln!(
        "closed UDP port: direct receive error {:?}",
        direct_err.raw_os_error()
    );

    let (release_tx, release_rx) = mpsc::channel();
    let l = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut control, _) = l.accept().unwrap();
        control.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        control.read_exact(&mut hello).unwrap();
        control.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).unwrap();
        assert_eq!(request[1], 3);
        let [hi, lo] = relay_addr.port().to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
            .unwrap();
        release_rx.recv_timeout(TIME).unwrap();
    });
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(750)))
        .unwrap();
    assert_eq!(sock.send_to(b"ping", TARGET).unwrap(), 4);
    let err = sock.recv_from(&mut [0; 8]).unwrap_err();
    eprintln!(
        "closed UDP relay: hooked receive error {:?}",
        err.raw_os_error()
    );
    assert!(
        matches!(
            err.raw_os_error(),
            Some(WSAECONNRESET | WSAETIMEDOUT | WSAEWOULDBLOCK)
        ),
        "unexpected receive error: {err}"
    );
    release_tx.send(()).unwrap();
    server.join().unwrap();
}

fn udp_with_control(l: &TcpListener) -> (UdpSocket, TcpStream, UdpSocket) {
    let server_listener = l.try_clone().unwrap();
    let server = thread::spawn(move || {
        let (mut control, _) = server_listener.accept().unwrap();
        control.set_read_timeout(Some(TIME)).unwrap();
        let mut hello = [0; 3];
        control.read_exact(&mut hello).unwrap();
        control.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).unwrap();
        assert_eq!(request[1], 3);
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay.set_read_timeout(Some(TIME)).unwrap();
        let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo])
            .unwrap();
        let mut data = [0; 64];
        relay.recv_from(&mut data).unwrap();
        (control, relay)
    });
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.send_to(b"first", TARGET).unwrap();
    let (control, relay) = server.join().unwrap();
    (sock, control, relay)
}

fn udp_control_loss_during_receive(l: &TcpListener, reset: bool) {
    let (sock, control, _relay) = udp_with_control(l);
    if reset {
        SockRef::from(&control)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    }
    sock.set_read_timeout(Some(TIME)).unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    let event = unsafe { WSACreateEvent() } as HANDLE;
    assert!(!event.is_null());
    let _event = unsafe { OwnedHandle::from_raw_handle(event) };
    // Keep storage alive even if the test times out with a pending receive.
    let pending = Box::into_raw(Box::new((OVERLAPPED::default(), [0u8; 4])));
    let (ov, data) = unsafe { &mut *pending };
    ov.hEvent = event;
    let buf = WSABUF {
        buf: data.as_mut_ptr(),
        len: 4,
    };
    let mut flags = 0;
    unsafe {
        assert_eq!(
            WSARecvFrom(
                s,
                &buf,
                1,
                null_mut(),
                &mut flags,
                null_mut(),
                null_mut(),
                ov,
                None
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
    }
    thread::scope(|scope| {
        let select_wait = scope.spawn(|| wait_udp_readable(&sock, false, 3000));
        let poll_wait = scope.spawn(|| {
            let mut fd = WSAPOLLFD {
                fd: s,
                events: POLLIN,
                revents: 0,
            };
            assert_eq!(unsafe { WSAPoll(&mut fd, 1, 3000) }, 1);
            assert_ne!(fd.revents & POLLERR, 0);
        });
        let event_handle = event as usize;
        scope.spawn(move || {
            assert_eq!(
                unsafe { WaitForSingleObject(event_handle as _, 100) },
                WAIT_TIMEOUT
            );
            drop(control);
        });
        assert_eq!(
            sock.recv_from(&mut [0; 4]).unwrap_err().raw_os_error(),
            Some(WSAECONNRESET)
        );
        assert_eq!(select_wait.join().unwrap(), 1);
        poll_wait.join().unwrap();
    });
    unsafe {
        assert_eq!(WaitForSingleObject(event, 1000), WAIT_OBJECT_0);
        let mut bytes = 0;
        assert_eq!(WSAGetOverlappedResult(s, ov, &mut bytes, 0, &mut flags), 0);
        assert_eq!(WSAGetLastError(), WSAECONNRESET);
        drop(Box::from_raw(pending));
    }
    sock.set_nonblocking(true).unwrap();
    assert_eq!(
        sock.recv_from(&mut [0; 4]).unwrap_err().raw_os_error(),
        Some(WSAECONNRESET)
    );
}

fn udp_control_disconnect(l: &TcpListener) {
    let (sock, control, _relay) = udp_with_control(l);
    drop(control);
    let until = std::time::Instant::now() + TIME;
    loop {
        match sock.send_to(b"again", TARGET) {
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(WSAECONNRESET));
                break;
            }
            Ok(_) if std::time::Instant::now() < until => thread::sleep(Duration::from_millis(10)),
            other => panic!("control connection loss was not detected: {other:?}"),
        }
    }
    // The failed session is not silently reopened.
    assert_eq!(
        sock.send_to(b"again", TARGET).unwrap_err().raw_os_error(),
        Some(WSAECONNRESET)
    );
    // A native reconnect must stop reporting errors from the old relay.
    let direct = UdpSocket::bind("127.0.0.1:0").unwrap();
    direct.set_read_timeout(Some(TIME)).unwrap();
    sock.connect(direct.local_addr().unwrap()).unwrap();
    sock.set_nonblocking(true).unwrap();
    assert_eq!(
        sock.recv(&mut [0]).unwrap_err().raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    for poll in [false, true] {
        assert_eq!(wait_udp_readable(&sock, poll, 20), 0);
    }
    sock.set_nonblocking(false).unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    sock.send(b"d").unwrap();
    let (_, peer) = direct.recv_from(&mut [0]).unwrap();
    direct.send_to(b"r", peer).unwrap();
    let mut reply = [0];
    assert_eq!(sock.recv(&mut reply).unwrap(), 1);
    assert_eq!(&reply, b"r");
    // Switching back must not silently reopen a failed association.
    sock.connect(TARGET).unwrap();
    assert_eq!(
        sock.send(b"x").unwrap_err().raw_os_error(),
        Some(WSAECONNRESET)
    );
    // Recovery requires a fresh socket and a fresh UDP association.
    let next_server = proxy(l, 3, 0);
    let next = UdpSocket::bind("0.0.0.0:0").unwrap();
    next.set_read_timeout(Some(TIME)).unwrap();
    next.send_to(b"ping", TARGET).unwrap();
    let mut response = [0; 4];
    let (n, source) = next.recv_from(&mut response).unwrap();
    assert_eq!((&response[..n], source), (&b"pong"[..], TARGET));
    drop(next);
    next_server.join().unwrap();
}

#[test]
#[ignore = "one process per TCP/UDP configuration"]
fn transport_policy_child() {
    let modes = std::env::var("WINSOCKS5_TEST_PROTOCOLS").unwrap();
    let (tcp_mode, udp_mode) = modes.split_at(1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 3);
    let (init, _, _) = exports::load();
    let settings = [
        ("SOCKS5_PROXY_TCP", tcp_mode),
        ("SOCKS5_PROXY_UDP", udp_mode),
    ];
    for (name, value) in settings {
        unsafe { std::env::set_var(name, "invalid") };
        assert_eq!(init(), WSAEINVAL);
        unsafe { std::env::set_var(name, value) };
    }
    assert_eq!(init(), 0);
    for (name, value) in settings {
        unsafe { std::env::set_var(name, if value == "0" { "1" } else { "0" }) };
        assert_eq!(init(), WSAEALREADY);
        unsafe { std::env::set_var(name, value) };
        assert_eq!(init(), 0);
    }
    check_ipv4_traffic(&listener, tcp_mode, udp_mode, WSAEACCES);
}

fn check_ipv4_traffic(listener: &TcpListener, tcp_mode: &str, udp_mode: &str, blocked: i32) {
    let local = std::env::var("WINSOCKS5_TEST_LOCAL_V4")
        .ok()
        .map(|ip| ip.parse::<Ipv4Addr>().unwrap());
    match tcp_mode {
        "0" => {
            if let Some(ip) = local {
                let sink = TcpListener::bind((ip, 0)).unwrap();
                let _stream = TcpStream::connect(sink.local_addr().unwrap()).unwrap();
                sink.set_nonblocking(true).unwrap();
                sink.accept().unwrap();
            }
        }
        "1" => {
            let server = proxy(listener, 1, 0);
            let sock = tcp_socket();
            sock.connect(&TARGET.into()).unwrap();
            exchange(sock, false);
            server.join().unwrap();
        }
        "2" => {
            let sock = tcp_socket();
            sock.set_nonblocking(true).unwrap();
            assert_eq!(
                sock.connect(&TARGET.into()).unwrap_err().raw_os_error(),
                Some(blocked)
            );
            sock.bind(&SocketAddr::from(([0; 4], 0)).into()).unwrap();
            let addr = SockAddr::from(TARGET);
            let raw = sock.as_raw_socket() as SOCKET;
            let mut ov = OVERLAPPED::default();
            unsafe {
                assert_eq!(
                    connect_ex_fn(raw).unwrap()(
                        raw,
                        addr.as_ptr().cast(),
                        addr.len(),
                        null(),
                        0,
                        null_mut(),
                        &mut ov
                    ),
                    0
                );
                assert_eq!(WSAGetLastError(), blocked);
            }
        }
        _ => unreachable!(),
    }
    match udp_mode {
        "0" => {
            if let Some(ip) = local {
                let sink = UdpSocket::bind((ip, 0)).unwrap();
                sink.set_read_timeout(Some(TIME)).unwrap();
                let target = sink.local_addr().unwrap();
                let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
                sock.set_read_timeout(Some(TIME)).unwrap();
                assert_eq!(msg::send_msg(&sock, target, b"a", false).unwrap(), 1);
                let mut buf = [0];
                let (n, peer) = sink.recv_from(&mut buf).unwrap();
                assert_eq!((n, buf), (1, *b"a"));
                sink.send_to(b"r", peer).unwrap();
                msg::check_reply(&sock, target, b"r");
                sock.connect(target).unwrap();
                sock.send(b"b").unwrap();
                assert_eq!(sink.recv(&mut buf).unwrap(), 1);
                assert_eq!(buf, *b"b");
            }
        }
        "1" => {
            udp(listener, true, false);
            udp(listener, false, false);
        }
        "2" => {
            let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
            assert_eq!(
                sock.connect(TARGET).unwrap_err().raw_os_error(),
                Some(blocked)
            );
            assert_eq!(
                sock.send_to(b"x", TARGET).unwrap_err().raw_os_error(),
                Some(blocked)
            );
            for export in [false, true] {
                assert_eq!(
                    msg::send_msg(&sock, TARGET, b"x", export)
                        .unwrap_err()
                        .raw_os_error(),
                    Some(blocked)
                );
            }
            udp_loopback_direct();
        }
        _ => unreachable!(),
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "one process per IPv4 configuration"]
fn ipv4_policy_child() {
    let mode = std::env::var("WINSOCKS5_TEST_IPV4").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 3);
    let (init, _, _) = exports::load();
    unsafe {
        std::env::set_var("SOCKS5_PROXY_IPV6", "1");
        std::env::set_var("SOCKS5_PROXY_IPV4", "invalid");
        assert_eq!(init(), WSAEINVAL);
        std::env::set_var("SOCKS5_PROXY_IPV4", &mode);
        assert_eq!(init(), 0);
        std::env::remove_var("SOCKS5_PROXY_IPV4");
        assert_eq!(init(), if mode == "1" { 0 } else { WSAEALREADY });
    }
    check_ipv4_traffic(&listener, &mode, &mode, WSAEAFNOSUPPORT);
    listener.set_nonblocking(false).unwrap();
    // Blocking IPv4 destinations must not disable the IPv4 SOCKS5 transport.
    dual_stack(&listener);
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
    sock.set_only_v6(false).unwrap();
    sock.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let sock = UdpSocket::from(sock);
    sock.set_read_timeout(Some(TIME)).unwrap();
    let relay = udp_echo_proxy(&listener);
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    sock.send_to(b"v6", v6).unwrap();
    msg::check_reply(&sock, v6, b"v6");
    let mapped: SocketAddr = "[::ffff:192.0.2.3]:443".parse().unwrap();
    match mode.as_str() {
        "2" => {
            assert_eq!(
                sock.send_to(b"x", mapped).unwrap_err().raw_os_error(),
                Some(WSAEAFNOSUPPORT)
            );
            let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
            tcp.set_only_v6(false).unwrap();
            assert_eq!(
                tcp.connect(&mapped.into()).unwrap_err().raw_os_error(),
                Some(WSAEAFNOSUPPORT)
            );
        }
        "1" => {
            sock.send_to(b"v4", mapped).unwrap();
            msg::check_reply(&sock, mapped, b"v4");
        }
        "0" => {
            if let Ok(ip) = std::env::var("WINSOCKS5_TEST_LOCAL_V4") {
                let ip = ip.parse::<Ipv4Addr>().unwrap();
                let sink = UdpSocket::bind((ip, 0)).unwrap();
                sink.set_read_timeout(Some(TIME)).unwrap();
                let target =
                    SocketAddr::from((ip.to_ipv6_mapped(), sink.local_addr().unwrap().port()));
                sock.send_to(b"v4", target).unwrap();
                let (_, peer) = sink.recv_from(&mut [0; 2]).unwrap();
                sink.send_to(b"reply", peer).unwrap();
                msg::check_reply(&sock, target, b"reply");
            }
        }
        _ => unreachable!(),
    }
    drop(sock);
    relay.join().unwrap();
}

#[test]
#[ignore = "one process per LAN configuration"]
fn lan_policy_child() {
    let mode = std::env::var("WINSOCKS5_TEST_LAN").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 3);
    let (init, _, _) = exports::load();
    unsafe {
        std::env::set_var("SOCKS5_PROXY_IPV6", "1");
        std::env::set_var("SOCKS5_PROXY_LAN", "invalid");
        assert_eq!(init(), WSAEINVAL);
        std::env::set_var("SOCKS5_PROXY_LAN", &mode);
        assert_eq!(init(), 0);
        std::env::remove_var("SOCKS5_PROXY_LAN");
        assert_eq!(init(), if mode == "1" { 0 } else { WSAEALREADY });
    }

    check_local_routes(&listener, &mode);
}

#[test]
#[ignore = "isolated bypass configuration"]
fn bypass_policy_child() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 3);
    let (init, _, _) = exports::load();
    let ip = std::env::var("WINSOCKS5_TEST_LOCAL_V4").unwrap_or_else(|_| "192.168.1.10".into());
    unsafe {
        std::env::set_var("SOCKS5_PROXY_IPV6", "1");
        std::env::set_var("SOCKS5_PROXY_DNS_ADDRESS", &ip);
        std::env::set_var("SOCKS5_PROXY_BYPASS", "10.0.0.0/8,invalid");
        assert_eq!(init(), WSAEINVAL);
        std::env::set_var(
            "SOCKS5_PROXY_BYPASS",
            format!("{ip}, fe80::1/10, fc00::/7, {ip}"),
        );
        assert_eq!(init(), 0);
        // Equivalent configurations must compare equal after normalization.
        std::env::set_var("SOCKS5_PROXY_BYPASS", format!("fc00::/7,{ip}/32,fe80::/10"));
        assert_eq!(init(), 0);
        std::env::remove_var("SOCKS5_PROXY_BYPASS");
        assert_eq!(init(), WSAEALREADY);
    }
    // The override must never be sent directly to an excluded resolver.
    let dns: SocketAddr = "192.0.2.53:53".parse().unwrap();
    assert_eq!(
        tcp_socket()
            .connect(&dns.into())
            .unwrap_err()
            .raw_os_error(),
        Some(WSAEACCES)
    );
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    assert_eq!(
        socket.send_to(b"query", dns).unwrap_err().raw_os_error(),
        Some(WSAEACCES)
    );
    let server = proxy(&listener, 1, 0);
    let sock = tcp_socket();
    sock.connect(&TARGET.into()).unwrap();
    exchange(sock, false);
    server.join().unwrap();
    // LAN remains in proxy mode. Only the configured addresses go direct.
    check_local_routes(&listener, "0");
}

fn check_local_routes(listener: &TcpListener, mode: &str) {
    let local_v4 = std::env::var("WINSOCKS5_TEST_LOCAL_V4")
        .ok()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .filter(|ip| ip.is_private() || ip.is_link_local());
    if mode != "1" {
        if let Some(ip) = local_v4 {
            check_lan_delivery(SocketAddr::from((ip, 0)), mode == "0");
        }
        if let Ok(ip) = std::env::var("WINSOCKS5_TEST_LOCAL_V6") {
            let addr: SocketAddr = format!("[{ip}]:0").parse().unwrap();
            if let std::net::IpAddr::V6(v6) = addr.ip()
                && (v6.is_unique_local() || v6.is_unicast_link_local())
            {
                check_lan_delivery(addr, mode == "0");
            }
        }
        if mode == "2" {
            let addr: SocketAddr = "10.0.0.1:53".parse().unwrap();
            assert_eq!(
                tcp_socket()
                    .connect(&addr.into())
                    .unwrap_err()
                    .raw_os_error(),
                Some(WSAEACCES)
            );
            let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
            assert_eq!(
                udp.connect(addr).unwrap_err().raw_os_error(),
                Some(WSAEACCES)
            );
            assert_eq!(
                msg::send_msg(&udp, addr, b"x", false)
                    .unwrap_err()
                    .raw_os_error(),
                Some(WSAEACCES)
            );
        }
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        listener.set_nonblocking(false).unwrap();
    }

    // Interleave private and public destinations on an active UDP association.
    let relay = udp_echo_proxy(listener);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(TIME)).unwrap();
    let echo = |target| {
        sock.send_to(b"echo", target).unwrap();
        msg::check_reply(&sock, target, b"echo");
    };
    echo(TARGET);
    match mode {
        "0" => {
            if let Some(ip) = local_v4 {
                let sink = UdpSocket::bind((ip, 0)).unwrap();
                sink.set_read_timeout(Some(TIME)).unwrap();
                let addr = sink.local_addr().unwrap();
                sock.send_to(b"L", addr).unwrap();
                let (_, peer) = sink.recv_from(&mut [0]).unwrap();
                sink.send_to(b"reply", peer).unwrap();
                msg::check_reply(&sock, addr, b"reply");
            }
        }
        "1" => echo("192.168.1.1:443".parse().unwrap()),
        "2" => assert_eq!(
            sock.send_to(b"x", "172.16.0.1:443")
                .unwrap_err()
                .raw_os_error(),
            Some(WSAEACCES)
        ),
        _ => unreachable!(),
    }
    echo(TARGET);
    drop(sock);
    relay.join().unwrap();
}

fn check_lan_delivery(addr: SocketAddr, direct: bool) {
    let listener = TcpListener::bind(addr).unwrap();
    listener.set_nonblocking(true).unwrap();
    let sink = UdpSocket::bind(addr).unwrap();
    let sender = UdpSocket::bind(addr).unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap());
    let udp = sender.send_to(b"L", sink.local_addr().unwrap());
    if direct {
        let _stream = tcp.unwrap();
        listener.accept().unwrap();
        assert_eq!(udp.unwrap(), 1);
        sink.set_read_timeout(Some(TIME)).unwrap();
        assert_eq!(sink.recv(&mut [0]).unwrap(), 1);
    } else {
        assert_eq!(tcp.unwrap_err().raw_os_error(), Some(WSAEACCES));
        assert_eq!(udp.unwrap_err().raw_os_error(), Some(WSAEACCES));
        sink.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            sink.recv(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn winsock_end_to_end() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "bypass_policy_child", "--nocapture"])
        .status()
        .unwrap();
    assert!(status.success(), "bypass policy");
    for mode in ["0", "1", "2"] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "ipv4_policy_child", "--nocapture"])
            .env("WINSOCKS5_TEST_IPV4", mode)
            .status()
            .unwrap();
        assert!(status.success(), "IPv4 mode {mode}");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "lan_policy_child", "--nocapture"])
            .env("WINSOCKS5_TEST_LAN", mode)
            .status()
            .unwrap();
        assert!(status.success(), "LAN mode {mode}");
    }
    for modes in ["00", "01", "02", "10", "11", "12", "20", "21", "22"] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "transport_policy_child",
                "--nocapture",
            ])
            .env("WINSOCKS5_TEST_PROTOCOLS", modes)
            .status()
            .unwrap();
        assert!(status.success(), "TCP/UDP modes {modes}");
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    native_udp_available_bytes();
    let (init, _, connect_ipv4) = exports::load();
    let endpoint = l.local_addr().unwrap();
    install(endpoint, init);

    let server = proxy(&l, 1, 0);
    let raw = connect_ipv4(0x7f000001, endpoint.port(), 0xc0000203, 443, 3000);
    assert_ne!(raw, INVALID_SOCKET);
    let mut stream = unsafe { TcpStream::from_raw_socket(raw as _) };
    stream.set_read_timeout(Some(TIME)).unwrap();
    stream.write_all(b"ping").unwrap();
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    drop(stream);
    server.join().unwrap();

    udp_send_errors();
    udp_fionread_and_peek(&l);
    udp_readiness_ignores_filtered_packets(&l);
    repeated_tcp_connect_preserves_direct_connection();
    eprintln!("blocking TCP");
    let server = proxy(&l, 1, 0);
    let sock = tcp_socket();
    sock.connect(&TARGET.into()).unwrap();
    exchange(sock, false);
    server.join().unwrap();
    eprintln!("nonblocking TCP");
    nonblocking(&l, 0);
    nonblocking(&l, 5);
    eprintln!("event select");
    event_select(&l);
    message_window(&l);
    dual_stack(&l);
    close_pending(&l);
    eprintln!("TCP proxy drop, close during negotiation, descriptor reuse");
    tcp_proxy_drop(&l);
    close_during_negotiation(&l);
    reuse_after_pending_close(&l);
    eprintln!("ConnectEx with IOCP");
    connect_ex(&l, 0, false);
    connect_ex(&l, 5, true);
    eprintln!("UDP");
    udp(&l, false, false);
    udp(&l, true, false);
    udp(&l, false, true);
    eprintln!("overlapped UDP");
    overlapped_udp(&l);
    eprintln!("UDP silent relay and control connection loss");
    udp_silent_relay(&l);
    udp_closed_relay(&l);
    udp_control_disconnect(&l);
    udp_control_loss_during_receive(&l, false);
    udp_control_loss_during_receive(&l, true);
    eprintln!("UDP cancellation, close, callback");
    cancelled_udp();
    udp_callback(&l);
    udp_cancel_opening_sender_keeps_same_association(&l);
    eprintln!("UDP multiple pending, cancellation, peek/scatter, loopback direct");
    udp_multiple_pending(&l);
    udp_peek_and_scatter(&l);
    udp_loopback_direct();
    udp_multicast_direct(&l);
    direct_loopback();
}
