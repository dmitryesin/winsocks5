mod exports;

#[path = "common/msg.rs"]
mod msg;
use msg::{check_reply, extension, send_msg};
use socket2::Socket;
use std::{
    env,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::windows::io::AsRawSocket,
    process::Command,
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, WAIT_OBJECT_0},
    Networking::WinSock::*,
    System::{IO::OVERLAPPED, Threading::WaitForSingleObject},
};
use winsocks5_core::{Address, decode_udp, encode_udp};

const WAIT: Duration = Duration::from_secs(3);
const DNS: &[u8] =
    b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05route\x07invalid\x00\x00\x01\x00\x01";

fn connected_scatter(
    sock: &UdpSocket,
    target: SocketAddr,
    send: LPFN_WSASENDMSG,
    recv: LPFN_WSARECVMSG,
) {
    sock.connect(target).unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    let mut data = *b"hello";
    let mut buffers = [
        WSABUF {
            buf: data.as_mut_ptr(),
            len: 2,
        },
        WSABUF {
            buf: data[2..].as_mut_ptr(),
            len: 3,
        },
    ];
    let mut msg = WSAMSG {
        lpBuffers: buffers.as_mut_ptr(),
        dwBufferCount: 2,
        ..Default::default()
    };
    unsafe {
        for sending in [true, false] {
            let mut ov = OVERLAPPED {
                hEvent: WSACreateEvent() as _,
                ..Default::default()
            };
            assert!(!ov.hEvent.is_null());
            let rc = if sending {
                send.unwrap()(s, &msg, 0, null_mut(), &mut ov, None)
            } else {
                data.fill(0);
                recv.unwrap()(s, &mut msg, null_mut(), &mut ov, None)
            };
            assert_eq!(rc, SOCKET_ERROR);
            assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
            if WaitForSingleObject(ov.hEvent, 3000) != WAIT_OBJECT_0 {
                std::process::exit(2);
            }
            let mut bytes = 0;
            let mut flags = 0;
            assert_eq!(WSAGetOverlappedResult(s, &ov, &mut bytes, 0, &mut flags), 1);
            assert_eq!((bytes, flags), (5, 0));
            CloseHandle(ov.hEvent);
        }
    }
    assert_eq!(&data, b"reply");
}

fn peek_short(sock: &UdpSocket, target: SocketAddr) {
    let s = sock.as_raw_socket() as SOCKET;
    let receive = extension!(s, WSAID_WSARECVMSG, LPFN_WSARECVMSG);
    let mut data = [0; 3];
    let mut buffer = WSABUF {
        buf: data.as_mut_ptr(),
        len: 3,
    };
    let mut msg = WSAMSG {
        lpBuffers: &mut buffer,
        dwBufferCount: 1,
        dwFlags: MSG_PEEK as u32,
        ..Default::default()
    };
    let mut bytes = 0;
    unsafe {
        assert_eq!(
            receive(s, &mut msg, &mut bytes, null_mut(), None),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSAEMSGSIZE);
    }
    assert_eq!((bytes, msg.dwFlags, &data), (3, MSG_TRUNC, b"rep"));
    check_reply(sock, target, b"reply");
}

#[test]
#[ignore = "isolated client launched by the routing tests"]
fn msg_client() {
    let case = env::var("MSG_TEST_CASE").unwrap();
    let target: SocketAddr = env::var("MSG_TEST_TARGET").unwrap().parse().unwrap();
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    let s = sock.as_raw_socket() as SOCKET;
    let cached = (case == "scatter").then(|| {
        (
            extension!(s, WSAID_WSASENDMSG, LPFN_WSASENDMSG),
            extension!(s, WSAID_WSARECVMSG, LPFN_WSARECVMSG),
        )
    });
    let (init, _, _) = exports::load();
    assert_eq!(init(), 0);
    sock.set_read_timeout(Some(WAIT)).unwrap();
    match case.as_str() {
        "unsupported" => {
            let addr = socket2::SockAddr::from(target);
            let mut buffer = WSABUF {
                buf: b"test".as_ptr().cast_mut(),
                len: 4,
            };
            let mut control = [0u8; 32];
            let mut msg = WSAMSG {
                name: addr.as_ptr().cast_mut().cast(),
                namelen: addr.len(),
                lpBuffers: &mut buffer,
                dwBufferCount: 1,
                Control: WSABUF {
                    buf: control.as_mut_ptr(),
                    len: 32,
                },
                ..Default::default()
            };
            for flags in [0, MSG_OOB as u32] {
                unsafe {
                    assert_eq!(
                        WSASendMsg(s, &msg, flags, &mut 0, null_mut(), None),
                        SOCKET_ERROR
                    );
                    assert_eq!(WSAGetLastError(), WSAEOPNOTSUPP);
                }
                msg.Control = WSABUF::default();
            }
        }
        "scatter" => {
            let (send, recv) = cached.unwrap();
            connected_scatter(&sock, target, Some(send), Some(recv));
        }
        "peek" => {
            sock.send_to(b"first", target).unwrap();
            peek_short(&sock, target);
        }
        "nonblocking" => {
            sock.set_nonblocking(true).unwrap();
            let send = || send_msg(&sock, target, b"ready", true);
            assert_eq!(send().unwrap_err().raw_os_error(), Some(WSAEWOULDBLOCK));
            let mut fd = WSAPOLLFD {
                fd: s,
                events: POLLOUT,
                revents: 0,
            };
            assert_eq!(unsafe { WSAPoll(&mut fd, 1, 3000) }, 1);
            assert_eq!(send().unwrap(), 5);
        }
        "loopback" => {
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_read_timeout(Some(WAIT)).unwrap();
            for export in [true, false] {
                let local = peer.local_addr().unwrap();
                send_msg(&sock, local, b"local", export).unwrap();
                let mut data = [0; 16];
                let (n, source) = peer.recv_from(&mut data).unwrap();
                assert_eq!(&data[..n], b"local");
                peer.send_to(b"reply", source).unwrap();
                check_reply(&sock, local, b"reply");
            }
        }
        "baseline" | "mixed" | "receive" => {
            assert_eq!(sock.send_to(b"first", target).unwrap(), 5);
            if case == "receive" {
                check_reply(&sock, target, b"reply");
            } else if case == "mixed" {
                assert_eq!(send_msg(&sock, target, b"second", false).unwrap(), 6);
            }
        }
        "denied" | "down" => {
            let err = sock
                .send_to(b"first", target)
                .unwrap_err()
                .raw_os_error()
                .unwrap();
            if case == "denied" {
                assert_eq!(err, WSAEACCES);
            } else {
                assert!(matches!(err, WSAETIMEDOUT | WSAECONNREFUSED), "{err}");
            }
            let retry = send_msg(&sock, target, b"retry", false);
            assert_eq!(retry.unwrap_err().raw_os_error(), Some(err));
        }
        "extension" | "export" | "dns" => {
            let body = if case == "dns" { DNS } else { b"message" };
            assert_eq!(
                send_msg(&sock, target, body, case == "export").unwrap(),
                body.len()
            );
        }
        _ => panic!("unknown test case {case}"),
    }
}

fn associate(mut control: TcpStream, relay: &UdpSocket, deny: bool) -> TcpStream {
    control.set_nonblocking(false).unwrap();
    control.set_read_timeout(Some(WAIT)).unwrap();
    let mut hello = [0; 3];
    control.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 1, 0]);
    control.write_all(&[5, 0]).unwrap();
    let mut request = [0; 10];
    control.read_exact(&mut request).unwrap();
    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
    let rep = if deny { 2 } else { 0 };
    control
        .write_all(&[5, rep, 0, 1, 127, 0, 0, 1, hi, lo])
        .unwrap();
    control
}

fn run(case: &str, expected: &[&[u8]]) {
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("192.0.2.1:9").unwrap();
    let ip = probe.local_addr().unwrap().ip();
    assert!(!ip.is_loopback() && !ip.is_unspecified());
    let direct = UdpSocket::bind((ip, if case == "dns" { 53 } else { 0 })).unwrap();
    let target = direct.local_addr().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let proxy = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    proxy
        .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    if case != "down" {
        proxy.listen(4).unwrap();
    }
    let listener: TcpListener = proxy.into();
    listener.set_nonblocking(true).unwrap();
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "msg_client", "--nocapture"])
        .env("MSG_TEST_CASE", case)
        .env("MSG_TEST_TARGET", target.to_string())
        .env("SOCKS5_PROXY_ADDRESS", "127.0.0.1")
        .env(
            "SOCKS5_PROXY_PORT",
            listener.local_addr().unwrap().port().to_string(),
        )
        .env("SOCKS5_PROXY_TIMEOUT", "1")
        .env("SOCKS5_PROXY_DNS", "1")
        .env_remove("SOCKS5_PROXY_TCP")
        .env_remove("SOCKS5_PROXY_UDP")
        .env_remove("SOCKS5_PROXY_LAN")
        .env_remove("SOCKS5_PROXY_DNS_ADDRESS")
        .env_remove("SOCKS5_PROXY_IPV4")
        .env_remove("SOCKS5_PROXY_BYPASS")
        .env_remove("SOCKS5_PROXY_LOGIN")
        .env_remove("SOCKS5_PROXY_PASSWORD")
        .spawn()
        .unwrap();
    let mut control = None;
    let mut packets = Vec::new();
    let mut data = [0; 512];
    let deadline = Instant::now() + WAIT * 2;
    let status = loop {
        let status = child.try_wait().unwrap();
        if case != "down" {
            match listener.accept() {
                Ok((stream, _)) => {
                    assert!(control.is_none(), "unexpected second association");
                    control = Some(associate(stream, &relay, case == "denied"));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
        loop {
            match relay.recv_from(&mut data) {
                Ok((n, peer)) => {
                    let (body, destination) = decode_udp(&data[..n]).unwrap();
                    assert_eq!(destination, Address::Ip(target));
                    packets.push(body.to_vec());
                    if matches!(case, "receive" | "peek" | "scatter") {
                        let reply = encode_udp(b"reply", &destination).unwrap();
                        relay.send_to(&reply, peer).unwrap();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        if let Some(status) = status {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("client timed out in {case}");
        }
        thread::sleep(Duration::from_millis(5));
    };
    direct
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    match direct.recv_from(&mut data) {
        Ok((n, peer)) => panic!(
            "{case}: direct packet from {peer} to {target}: {:?}",
            &data[..n]
        ),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) => {}
        Err(e) => panic!("{e}"),
    }
    assert!(status.success(), "{case}: client failed");
    assert_eq!(
        control.is_some(),
        !matches!(case, "down" | "loopback" | "unsupported"),
        "{case}: UDP ASSOCIATE"
    );
    assert_eq!(packets, expected, "{case}: relay payloads");
}

#[test]
fn sendto_control() {
    run("baseline", &[b"first"]);
}
#[test]
fn wsasendmsg_export_uses_relay() {
    run("export", &[b"message"]);
}
#[test]
fn wsasendmsg_extension_uses_relay() {
    run("extension", &[b"message"]);
}
#[test]
fn wsarecvmsg_decodes_payload_and_source() {
    run("receive", &[b"first"]);
}
#[test]
fn wsasendmsg_after_associate_denied() {
    run("denied", &[]);
}
#[test]
fn wsasendmsg_after_proxy_unavailable() {
    run("down", &[]);
}
#[test]
fn wsasendmsg_dns_uses_relay() {
    run("dns", &[DNS]);
}
#[test]
fn sendto_then_wsasendmsg_share_association() {
    run("mixed", &[b"first", b"second"]);
}

#[test]
fn cached_extensions_connected_overlapped_scatter() {
    run("scatter", &[b"hello"]);
}

#[test]
fn wsarecvmsg_peek_truncation_preserves_datagram() {
    run("peek", &[b"first"]);
}

#[test]
fn wsasendmsg_nonblocking_retries_once_ready() {
    run("nonblocking", &[b"ready"]);
}

#[test]
fn message_loopback_stays_direct() {
    run("loopback", &[]);
}

#[test]
fn unsupported_message_options_do_not_send() {
    run("unsupported", &[]);
}
