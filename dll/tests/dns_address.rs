mod common;
mod exports;
#[path = "common/msg.rs"]
mod msg;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    process::Command,
    thread,
    time::Duration,
};
use windows_sys::Win32::Networking::WinSock::{WSAEALREADY, WSAEINVAL};
use winsocks5_core::{Address, decode_udp, encode_udp};

const WAIT: Duration = Duration::from_secs(4);
const CONCURRENT: u8 = 16;

fn send_overlapped(sock: &UdpSocket, target: SocketAddr) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        Networking::WinSock::*,
        System::{IO::OVERLAPPED, Threading::WaitForSingleObject},
    };
    let s = sock.as_raw_socket() as SOCKET;
    let addr = socket2::SockAddr::from(target);
    // Split the two bytes of the ID across buffers.
    let buffers = [&QUERY[..1], &QUERY[1..]].map(|buf| WSABUF {
        len: buf.len() as u32,
        buf: buf.as_ptr().cast_mut(),
    });
    unsafe {
        let mut ov = OVERLAPPED {
            hEvent: WSACreateEvent() as _,
            ..Default::default()
        };
        assert!(!ov.hEvent.is_null());
        assert_eq!(
            WSASendTo(
                s,
                buffers.as_ptr(),
                2,
                std::ptr::null_mut(),
                0,
                addr.as_ptr().cast(),
                addr.len(),
                &mut ov,
                None
            ),
            SOCKET_ERROR
        );
        assert_eq!(WSAGetLastError(), WSA_IO_PENDING);
        assert_eq!(WaitForSingleObject(ov.hEvent, 4000), WAIT_OBJECT_0);
        let mut sent = 0;
        assert_eq!(WSAGetOverlappedResult(s, &ov, &mut sent, 0, &mut 0), 1);
        assert_eq!(sent as usize, QUERY.len());
        CloseHandle(ov.hEvent);
    }
}
const QUERY: &[u8] = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03dns\x07invalid\0\0\x01\0\x01";

fn accept(listener: &TcpListener) -> TcpStream {
    let (mut client, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut hello = [0; 3];
    client.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 1, 0]);
    client.write_all(&[5, 0]).unwrap();
    client
}

fn serve(listener: TcpListener, resolver: SocketAddr, other: SocketAddr) {
    let mut tcp = accept(&listener);
    let mut expected = encode_udp(&[], &Address::Ip(resolver)).unwrap();
    expected[..3].copy_from_slice(&[5, 1, 0]);
    let mut request = vec![0; expected.len()];
    tcp.read_exact(&mut request).unwrap();
    assert_eq!(request, expected);
    tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
    let mut data = vec![0; QUERY.len()];
    tcp.read_exact(&mut data).unwrap();
    assert_eq!(data, QUERY);
    tcp.write_all(&data).unwrap();

    let mut control = accept(&listener);
    let mut associate = [0; 10];
    control.read_exact(&mut associate).unwrap();
    assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay.set_read_timeout(Some(WAIT)).unwrap();
    let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
    control
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
        .unwrap();
    let read = |target| {
        let mut packet = [0; 256];
        let (n, from) = relay.recv_from(&mut packet).unwrap();
        let (body, destination) = decode_udp(&packet[..n]).unwrap();
        assert_eq!(destination, Address::Ip(target));
        (body.to_vec(), from)
    };
    let reply = |body: &[u8], target, peer: SocketAddr| {
        relay
            .send_to(&encode_udp(body, &Address::Ip(target)).unwrap(), peer)
            .unwrap();
    };
    let (first, peer) = read(resolver);
    let (second, from) = read(resolver);
    assert_eq!(peer, from);
    assert_eq!(first, QUERY);
    assert_ne!(first[..2], second[..2]);
    assert_eq!(first[2..], second[2..]);
    // Unknown sender, truncated ID and unknown ID must not reach the application.
    reply(&first, "192.0.2.99:53".parse().unwrap(), peer);
    reply(&[1], resolver, peer);
    let unknown = if second[..2] == [0, 0] {
        [0, 1]
    } else {
        [0, 0]
    };
    reply(&unknown, resolver, peer);
    reply(&second, resolver, peer);
    reply(&first, resolver, peer);
    let (plain, from) = read(other);
    assert_eq!(plain, b"x");
    reply(&plain, other, from);
    // Collect all requests before replying. IDs must be unique on the wire.
    let mut batch = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for _ in 0..CONCURRENT {
        let (body, from) = read(resolver);
        assert_eq!(from, peer);
        assert!(ids.insert([body[0], body[1]]));
        batch.push(body);
    }
    for body in batch.iter().rev() {
        reply(body, resolver, peer);
    }
    let (connected, from) = read(resolver);
    reply(&first, resolver, from);
    reply(&connected, resolver, from);
    assert_eq!(control.read(&mut [0]).unwrap(), 0);
}

#[test]
fn dns_override() {
    for ip in ["203.0.113.53", "2001:db8::53"] {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "dns_child", "--nocapture"])
            .env("WINSOCKS5_TEST_RESOLVER", ip)
            .status()
            .unwrap();
        assert!(status.success(), "resolver {ip}");
    }
}

#[test]
#[ignore = "one process per resolver"]
fn dns_child() {
    let ip = std::env::var("WINSOCKS5_TEST_RESOLVER").unwrap();
    let resolver = SocketAddr::new(ip.parse().unwrap(), 53);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    common::configure(listener.local_addr().unwrap(), 3);
    let (init, _, _) = exports::load();
    unsafe {
        std::env::set_var("SOCKS5_PROXY_LAN", "0");
        std::env::set_var("SOCKS5_PROXY_IPV6", "1");
        std::env::set_var("SOCKS5_PROXY_DNS_ADDRESS", "invalid");
        assert_eq!(init(), WSAEINVAL);
        std::env::set_var("SOCKS5_PROXY_DNS_ADDRESS", ip);
        let start = std::sync::Barrier::new(8);
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    assert_eq!(init(), 0);
                });
            }
        });
        assert_eq!(init(), 0);
        std::env::remove_var("SOCKS5_PROXY_DNS_ADDRESS");
        assert_eq!(init(), WSAEALREADY);
    }
    let first: SocketAddr = "192.168.1.1:53".parse().unwrap();
    let second: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:853".parse().unwrap();
    let worker = thread::spawn(move || serve(listener, resolver, other));
    let mut tcp = TcpStream::connect(first).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(tcp.peer_addr().unwrap(), first);
    tcp.write_all(QUERY).unwrap();
    let mut data = vec![0; QUERY.len()];
    tcp.read_exact(&mut data).unwrap();
    assert_eq!(data, QUERY);
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(
        sock.send_to(b"x", first).unwrap_err().raw_os_error(),
        Some(WSAEINVAL)
    );
    send_overlapped(&sock, first);
    assert_eq!(
        msg::send_msg(&sock, second, QUERY, false).unwrap(),
        QUERY.len()
    );
    assert_eq!(sock.peek_from(&mut data).unwrap(), (QUERY.len(), second));
    assert_eq!(data, QUERY);
    msg::check_reply(&sock, second, QUERY);
    assert_eq!(sock.recv_from(&mut data).unwrap(), (QUERY.len(), first));
    assert_eq!(data, QUERY);
    sock.send_to(b"x", other).unwrap();
    msg::check_reply(&sock, other, b"x");
    // Use the first letter of the DNS label as an independent sender tag.
    let target_for = |i| SocketAddr::from(([192, 0, 2, i + 10], 53));
    let start = std::sync::Barrier::new(CONCURRENT.into());
    thread::scope(|scope| {
        for i in 0..CONCURRENT {
            let (sock, start) = (&sock, &start);
            scope.spawn(move || {
                let mut query = QUERY.to_vec();
                query[13] = b'a' + i;
                start.wait();
                assert_eq!(sock.send_to(&query, target_for(i)).unwrap(), query.len());
            });
        }
    });
    let mut seen = std::collections::HashSet::new();
    for _ in 0..CONCURRENT {
        let (n, source) = sock.recv_from(&mut data).unwrap();
        assert_eq!(n, QUERY.len());
        assert_eq!(&data[..2], &QUERY[..2]);
        assert_eq!(source, target_for(data[13] - b'a'));
        assert!(seen.insert(source));
    }
    sock.connect(second).unwrap();
    assert_eq!(sock.peer_addr().unwrap(), second);
    sock.send(QUERY).unwrap();
    assert_eq!(sock.recv_from(&mut data).unwrap(), (QUERY.len(), second));
    assert_eq!(data, QUERY);
    drop(sock);
    worker.join().unwrap();
}

fn response() -> Vec<u8> {
    let mut answer = QUERY.to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x83]); // NXDOMAIN
    answer
}

#[test]
#[ignore = "requires a local SOCKS5 proxy and a free local TCP/UDP port 53"]
fn dns_through_real_proxy() {
    let ip = std::env::var("WINSOCKS5_TEST_LOCAL_V4").unwrap();
    let addr: SocketAddr = format!("{ip}:53").parse().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    let udp = UdpSocket::bind(addr).unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "real_dns_client", "--nocapture"])
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let mut client = loop {
        match tcp.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < WAIT => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("local DNS TCP accept: {e}"),
        }
    };
    client.set_nonblocking(false).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut frame = vec![0; QUERY.len() + 2];
    client.read_exact(&mut frame).unwrap();
    assert_eq!(&frame[2..], QUERY);
    frame[2..].copy_from_slice(&response());
    client.write_all(&frame).unwrap();
    let mut packet = [0; 512];
    let (n, peer) = udp.recv_from(&mut packet).unwrap();
    assert_eq!(&packet[..n], QUERY);
    udp.send_to(&response(), peer).unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "isolated client for dns_through_real_proxy"]
fn real_dns_client() {
    let proxy = std::env::var("WINSOCKS5_REAL_PROXY")
        .unwrap()
        .parse()
        .unwrap();
    common::configure(proxy, 3);
    unsafe {
        std::env::set_var(
            "SOCKS5_PROXY_DNS_ADDRESS",
            std::env::var("WINSOCKS5_TEST_LOCAL_V4").unwrap(),
        );
    }
    let (init, _, _) = exports::load();
    assert_eq!(init(), 0);
    let original: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let mut tcp = TcpStream::connect(original).unwrap();
    tcp.set_read_timeout(Some(WAIT)).unwrap();
    assert_eq!(tcp.peer_addr().unwrap(), original);
    let mut frame = (QUERY.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(QUERY);
    tcp.write_all(&frame).unwrap();
    tcp.read_exact(&mut frame).unwrap();
    assert_eq!(frame[2..], response());
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(WAIT)).unwrap();
    udp.send_to(QUERY, original).unwrap();
    msg::check_reply(&udp, original, &response());
}
