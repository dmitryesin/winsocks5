mod common;
mod exports;
#[path = "common/msg.rs"]
mod msg;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{Read, Write},
    net::{Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    os::windows::io::{AsRawSocket, FromRawSocket},
    ptr, thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, WAIT_OBJECT_0},
    Networking::WinSock::*,
    System::{IO::OVERLAPPED, Threading::WaitForSingleObject},
};

const TIMEOUT: Duration = Duration::from_secs(4);
const CONNECT_V6: [u8; 22] = [
    5, 1, 0, 4, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187,
];

fn accept(listener: &TcpListener) -> TcpStream {
    let (mut client, peer) = listener.accept().unwrap();
    assert!(peer.is_ipv6());
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut hello = [0; 3];
    client.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 1, 0]);
    client.write_all(&[5, 0]).unwrap();
    client
}

fn tcp_echo(mut client: TcpStream, expected: &[u8]) {
    let mut request = vec![0; expected.len()];
    client.read_exact(&mut request).unwrap();
    assert_eq!(request, expected);
    client.write_all(&[5, 0, 0, 4]).unwrap();
    client.write_all(&[0; 16]).unwrap();
    client.write_all(&[0, 1]).unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).unwrap();
    client.write_all(&data).unwrap();
}

fn check_tcp(mut client: TcpStream) {
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.write_all(b"ping").unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"ping");
}

fn check_connect_ex(target: SocketAddr, blocked: bool) {
    let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    tcp.set_only_v6(true).unwrap();
    tcp.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let target = SockAddr::from(target);
    let s = tcp.as_raw_socket() as SOCKET;
    let id = WSAID_CONNECTEX;
    let mut connect_ex: LPFN_CONNECTEX = None;
    unsafe {
        assert_eq!(
            WSAIoctl(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&raw const id).cast(),
                size_of_val(&id) as u32,
                (&raw mut connect_ex).cast(),
                size_of::<LPFN_CONNECTEX>() as u32,
                &mut 0,
                ptr::null_mut(),
                None,
            ),
            0
        );
        let mut ov = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        assert!(!ov.hEvent.is_null());
        assert_eq!(
            connect_ex.unwrap()(
                s,
                target.as_ptr().cast(),
                target.len(),
                ptr::null(),
                0,
                ptr::null_mut(),
                &mut ov,
            ),
            0
        );
        if blocked {
            assert_eq!(WSAGetLastError(), WSAEAFNOSUPPORT);
            assert_eq!(
                WaitForSingleObject(ov.hEvent, 0),
                windows_sys::Win32::Foundation::WAIT_TIMEOUT
            );
            CloseHandle(ov.hEvent);
            return;
        }
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(WaitForSingleObject(ov.hEvent, 4000), WAIT_OBJECT_0);
        assert_eq!(
            WSAGetOverlappedResult(s, &ov, &mut 0, 0, &mut 0),
            1,
            "WSAGetOverlappedResult error {}",
            WSAGetLastError()
        );
        assert_eq!(
            setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, ptr::null(), 0),
            0
        );
        CloseHandle(ov.hEvent);
    }
    check_tcp(tcp.into());
}

// Hooks and configuration are process-wide. Run each mode in a fresh process.
#[test]
fn ipv6_policy() {
    for mode in ["default", "0", "1", "2"] {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "ipv6_child", "--nocapture"])
            .env("WINSOCKS5_TEST_MODE", mode)
            .status()
            .unwrap();
        assert!(status.success(), "IPv6 mode {mode}");
    }
}

#[test]
#[ignore = "subprocess helper"]
fn ipv6_child() {
    let mode = std::env::var("WINSOCKS5_TEST_MODE").unwrap();
    if mode == "1" {
        return ipv6_proxy_and_ipv6_only_sockets();
    }
    let listener = TcpListener::bind("[::1]:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 1);
    let (init, _, _) = exports::load();
    let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let native_connect = || {
        UdpSocket::bind("[::]:0")
            .unwrap()
            .connect(target)
            .err()
            .map(|e| e.raw_os_error())
    };
    let native = native_connect();
    unsafe {
        std::env::set_var("SOCKS5_PROXY_IPV6", "invalid");
        assert_eq!(init(), WSAEINVAL);
        if mode == "default" {
            std::env::remove_var("SOCKS5_PROXY_IPV6");
            std::env::remove_var("SOCKS5_PROXY_DNS");
        } else {
            std::env::set_var("SOCKS5_PROXY_IPV6", &mode);
        }
    }
    assert_eq!(init(), 0);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", "1") };
    assert_eq!(init(), WSAEALREADY);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", if mode == "0" { "0" } else { "2" }) };
    assert_eq!(init(), 0);
    if mode == "0" {
        assert_eq!(native_connect(), native);
    } else {
        check_blocked(target);
    }
    if let Ok(ip) = std::env::var("WINSOCKS5_TEST_LOCAL_V6") {
        check_local_delivery(&ip, mode == "0");
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    check_mapped_destination(listener);
}

fn check_blocked(target: SocketAddr) {
    let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    tcp.set_nonblocking(true).unwrap();
    assert_eq!(
        tcp.connect(&target.into()).unwrap_err().raw_os_error(),
        Some(WSAEAFNOSUPPORT)
    );
    check_connect_ex(target, true);
    let udp = UdpSocket::bind("[::]:0").unwrap();
    let local = UdpSocket::bind("[::1]:0").unwrap();
    local.set_read_timeout(Some(TIMEOUT)).unwrap();
    udp.connect(local.local_addr().unwrap()).unwrap();
    for addr in [target, "[2001:db8::1]:53".parse().unwrap()] {
        assert_eq!(
            udp.connect(addr).unwrap_err().raw_os_error(),
            Some(WSAEAFNOSUPPORT)
        );
        assert_eq!(
            udp.send_to(b"x", addr).unwrap_err().raw_os_error(),
            Some(WSAEAFNOSUPPORT)
        );
        for export in [false, true] {
            assert_eq!(
                msg::send_msg(&udp, addr, b"x", export)
                    .unwrap_err()
                    .raw_os_error(),
                Some(WSAEAFNOSUPPORT)
            );
        }
        let to = SockAddr::from(addr);
        unsafe {
            let s = udp.as_raw_socket() as SOCKET;
            let buf = WSABUF {
                len: 1,
                buf: b"x".as_ptr().cast_mut(),
            };
            assert_eq!(
                WSAConnect(
                    s,
                    to.as_ptr().cast(),
                    to.len(),
                    &buf,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null()
                ),
                SOCKET_ERROR
            );
            assert_eq!(WSAGetLastError(), WSAEAFNOSUPPORT);
            let mut ov = OVERLAPPED::default();
            assert_eq!(
                WSASendTo(
                    s,
                    &buf,
                    1,
                    ptr::null_mut(),
                    0,
                    to.as_ptr().cast(),
                    to.len(),
                    &mut ov,
                    None
                ),
                SOCKET_ERROR
            );
            assert_eq!(WSAGetLastError(), WSAEAFNOSUPPORT);
        }
    }
    // A rejected reconnect must leave the previous peer intact.
    udp.send(b"ok").unwrap();
    let mut data = [0; 2];
    assert_eq!(local.recv(&mut data).unwrap(), 2);
    assert_eq!(&data, b"ok");
}

fn check_local_delivery(ip: &str, direct: bool) {
    let sink = UdpSocket::bind(format!("[{ip}]:0")).unwrap();
    sink.set_nonblocking(true).unwrap();
    let sender = UdpSocket::bind("[::]:0").unwrap();
    let result = sender.send_to(b"test", sink.local_addr().unwrap());
    if direct {
        assert_eq!(result.unwrap(), 4);
        sink.set_nonblocking(false).unwrap();
        sink.set_read_timeout(Some(TIMEOUT)).unwrap();
        assert_eq!(sink.recv(&mut [0; 4]).unwrap(), 4);
        let tcp = TcpListener::bind(format!("[{ip}]:0")).unwrap();
        let _stream = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        tcp.set_nonblocking(true).unwrap();
        tcp.accept().unwrap();
    } else {
        assert_eq!(result.unwrap_err().raw_os_error(), Some(WSAEAFNOSUPPORT));
        assert_eq!(
            sink.recv(&mut [0; 4]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

fn check_mapped_destination(listener: TcpListener) {
    // An IPv4-mapped target still uses SOCKS5, even via an IPv6 proxy.
    listener.set_nonblocking(false).unwrap();
    let server = thread::spawn(move || {
        tcp_echo(accept(&listener), &[5, 1, 0, 1, 192, 0, 2, 3, 1, 187]);
    });
    let socket = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .connect(
            &"[::ffff:192.0.2.3]:443"
                .parse::<SocketAddr>()
                .unwrap()
                .into(),
        )
        .unwrap();
    check_tcp(socket.into());
    server.join().unwrap();
}

fn ipv6_proxy_and_ipv6_only_sockets() {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let target_v4: SocketAddr = "192.0.2.3:443".parse().unwrap();
    common::configure(proxy, 3);
    unsafe { std::env::set_var("SOCKS5_PROXY_IPV6", "1") };
    let (install, connect_via_proxy, _) = exports::load();
    assert_eq!(install(), 0);

    let incompatible = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    assert_eq!(
        incompatible
            .connect(&target_v4.into())
            .unwrap_err()
            .raw_os_error(),
        Some(WSAEAFNOSUPPORT)
    );

    let server = thread::spawn(move || {
        tcp_echo(accept(&listener), &CONNECT_V6);
        tcp_echo(accept(&listener), &CONNECT_V6);
        tcp_echo(accept(&listener), &[5, 1, 0, 1, 192, 0, 2, 3, 1, 187]);

        let mut control = accept(&listener);
        let mut request = [0; 22];
        control.read_exact(&mut request).unwrap();
        let mut associate = [0; 22];
        associate[..4].copy_from_slice(&[5, 3, 0, 4]);
        assert_eq!(request, associate);

        let relay = UdpSocket::bind("[::1]:0").unwrap();
        relay.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut reply = [0; 22];
        reply[..4].copy_from_slice(&[5, 0, 0, 4]);
        reply[20..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&reply).unwrap();

        for payload in [b"ping", b"msg6", b"pong"] {
            let mut packet = [0; 64];
            let (len, from) = relay.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..3], &[0, 0, 0]);
            assert_eq!(&packet[3..22], &CONNECT_V6[3..]);
            assert_eq!(&packet[22..len], payload);
            relay.send_to(&packet[..len], from).unwrap();
        }
    });

    let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
    tcp.set_only_v6(true).unwrap();
    tcp.connect(&target.into()).unwrap();
    assert_eq!(tcp.peer_addr().unwrap().as_socket(), Some(target));
    check_tcp(tcp.into());
    check_connect_ex(target, false);

    let proxy = SockAddr::from(proxy);
    let v4 = SockAddr::from(target_v4);
    assert_eq!(
        unsafe { connect_via_proxy(ptr::null(), 0, v4.as_ptr().cast(), v4.len(), 3000) },
        usize::MAX
    );
    assert_eq!(
        unsafe { connect_via_proxy(proxy.as_ptr().cast(), 2, v4.as_ptr().cast(), v4.len(), 3000) },
        usize::MAX
    );
    let raw = unsafe {
        connect_via_proxy(
            proxy.as_ptr().cast(),
            proxy.len(),
            v4.as_ptr().cast(),
            v4.len(),
            3000,
        )
    };
    assert_ne!(raw, usize::MAX);
    check_tcp(unsafe { TcpStream::from_raw_socket(raw as _) });

    let group: Ipv6Addr = "ff12::114".parse().unwrap();
    let loopback = 1; // Windows loopback interface index.
    let receiver = UdpSocket::bind("[::]:0").unwrap();
    receiver.join_multicast_v6(&group, loopback).unwrap();
    receiver.set_read_timeout(Some(TIMEOUT)).unwrap();
    let multicast = SocketAddrV6::new(group, receiver.local_addr().unwrap().port(), 0, loopback);

    let udp = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
    udp.set_only_v6(true).unwrap();
    udp.set_multicast_if_v6(loopback).unwrap();
    udp.set_multicast_hops_v6(0).unwrap();
    udp.set_multicast_loop_v6(true).unwrap();
    let udp = UdpSocket::from(udp);
    let expect_multicast = |expected: &[u8]| {
        let mut data = [0; 8];
        let (n, source) = receiver.recv_from(&mut data).unwrap();
        assert_eq!(&data[..n], expected);
        assert_eq!(source.port(), udp.local_addr().unwrap().port());
    };
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();
    assert_eq!(udp.send_to(b"group", multicast).unwrap(), 5);
    expect_multicast(b"group");

    udp.send_to(b"ping", target).unwrap();
    unsafe {
        let mut fd = WSAPOLLFD {
            fd: udp.as_raw_socket() as _,
            events: POLLIN,
            revents: 0,
        };
        assert_eq!(WSAPoll(&mut fd, 1, TIMEOUT.as_millis() as i32), 1);
        let mut available = 0;
        assert_eq!(ioctlsocket(fd.fd, FIONREAD, &mut available), 0);
        assert_eq!(available, 4);
    }
    let mut data = [0; 4];
    assert_eq!(udp.recv_from(&mut data).unwrap(), (4, target));
    assert_eq!(&data, b"ping");
    assert_eq!(msg::send_msg(&udp, target, b"msg6", false).unwrap(), 4);
    msg::check_reply(&udp, target, b"msg6");
    let port = udp.local_addr().unwrap().port();
    udp.connect(multicast).unwrap();
    assert_eq!(udp.peer_addr().unwrap(), SocketAddr::V6(multicast));
    assert_eq!(udp.send(b"joined").unwrap(), 6);
    expect_multicast(b"joined");

    udp.connect(target).unwrap();
    assert_eq!(udp.local_addr().unwrap().port(), port);
    assert_eq!(udp.peer_addr().unwrap(), target);
    udp.send(b"pong").unwrap();
    assert_eq!(udp.recv(&mut data).unwrap(), 4);
    assert_eq!(&data, b"pong");
    server.join().unwrap();
}
