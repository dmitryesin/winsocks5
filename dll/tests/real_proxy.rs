mod common;
mod exports;
#[path = "common/msg.rs"]
mod msg;
use socket2::{Domain, Socket, Type};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    os::windows::io::AsRawSocket,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use windows_sys::Win32::Networking::WinSock::{POLLOUT, WSAEWOULDBLOCK, WSAPOLLFD, WSAPoll};
use winsocks5_core::{Address, Socks5Client};

#[test]
#[ignore = "helper for the real proxy test"]
fn proxy_echo_helper() {
    let tcp = TcpListener::bind("0.0.0.0:0").unwrap();
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    println!(
        "ECHO_PORTS {} {}",
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port()
    );
    let worker = thread::spawn(move || {
        let (mut client, _) = tcp.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0; 4];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        client.write_all(b"pong").unwrap();
    });
    for _ in 0..4 {
        let mut buf = [0; 32];
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        udp.send_to(b"pong", peer).unwrap();
    }
    worker.join().unwrap();
}

#[test]
#[ignore = "isolated transport policy for the real proxy test"]
fn udp_with_tcp_blocked() {
    let proxy = std::env::var("WINSOCKS5_REAL_PROXY")
        .unwrap()
        .parse()
        .unwrap();
    let target: SocketAddr = std::env::var("WINSOCKS5_ECHO_TARGET")
        .unwrap()
        .parse()
        .unwrap();
    common::configure(proxy, 5);
    unsafe { std::env::set_var("SOCKS5_PROXY_TCP", "2") };
    let (init, _, _) = exports::load();
    assert_eq!(init(), 0);
    let tcp = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    assert_eq!(
        tcp.connect(&target.into()).unwrap_err().raw_os_error(),
        Some(windows_sys::Win32::Networking::WinSock::WSAEACCES)
    );
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    udp.connect(target).unwrap();
    udp.send(b"ping").unwrap();
    let mut reply = [0; 4];
    assert_eq!(udp.recv(&mut reply).unwrap(), 4);
    assert_eq!(&reply, b"pong");
}

// PowerShell: $env:WINSOCKS5_REAL_PROXY='127.0.0.1:1080'; cargo test --test real_proxy -- --ignored --exact tcp_and_udp_through_real_proxy --nocapture
#[test]
#[ignore = "requires a user-supplied local SOCKS5 proxy"]
fn tcp_and_udp_through_real_proxy() {
    let proxy: SocketAddr = std::env::var("WINSOCKS5_REAL_PROXY")
        .unwrap()
        .parse()
        .unwrap();
    let SocketAddr::V4(proxy) = proxy else {
        panic!("IPv4 proxy required")
    };
    let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
    probe.connect("1.1.1.1:53").unwrap();
    let local = match probe.local_addr().unwrap() {
        SocketAddr::V4(v) => *v.ip(),
        _ => unreachable!(),
    };
    assert!(!local.is_loopback() && !local.is_unspecified());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "proxy_echo_helper", "--nocapture"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let (tcp_port, udp_port) = loop {
        line.clear();
        assert!(
            output.read_line(&mut line).unwrap() > 0,
            "echo helper exited"
        );
        if let Some(ports) = line.split("ECHO_PORTS ").nth(1) {
            let mut ports = ports.split_whitespace();
            break (
                ports.next().unwrap().parse::<u16>().unwrap(),
                ports.next().unwrap().parse::<u16>().unwrap(),
            );
        }
    };
    let tcp_target = SocketAddr::from((local, tcp_port));
    let udp_target = SocketAddr::from((local, udp_port));
    let client = Socks5Client::new(SocketAddr::V4(proxy), Duration::from_secs(5), None).unwrap();
    let association = client.associate_udp().unwrap();
    association
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    association
        .send_to(b"ping", &Address::Ip(udp_target))
        .unwrap();
    let (body, _) = association
        .receive()
        .expect("UDP via SOCKS5 core timed out or failed");
    assert_eq!(body, b"pong");
    eprintln!("SOCKS5 core UDP exchange passed");
    drop(association);
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "udp_with_tcp_blocked",
            "--nocapture",
        ])
        .env("WINSOCKS5_ECHO_TARGET", udp_target.to_string())
        .status()
        .unwrap();
    assert!(status.success());
    common::configure(SocketAddr::V4(proxy), 5);
    let (init, _, _) = exports::load();
    assert_eq!(init(), 0);
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket
            .connect(&tcp_target.into())
            .unwrap_err()
            .raw_os_error(),
        Some(WSAEWOULDBLOCK)
    );
    let mut fd = WSAPOLLFD {
        fd: socket.as_raw_socket() as _,
        events: POLLOUT,
        revents: 0,
    };
    assert_eq!(unsafe { WSAPoll(&mut fd, 1, 6000) }, 1);
    assert!(socket.take_error().unwrap().is_none());
    socket.set_nonblocking(false).unwrap();
    let mut stream = std::net::TcpStream::from(socket);
    stream.write_all(b"ping").unwrap();
    let mut buf = [0; 4];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    eprintln!("hooked nonblocking TCP exchange passed");
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.send_to(b"ping", udp_target).unwrap();
    let (n, source) = socket
        .recv_from(&mut buf)
        .expect("hooked UDP exchange timed out or failed");
    assert_eq!(&buf[..n], b"pong");
    assert_eq!(source, udp_target);
    assert_eq!(
        msg::send_msg(&socket, udp_target, b"ping", false).unwrap(),
        4
    );
    msg::check_reply(&socket, udp_target, b"pong");
    eprintln!("hooked WSASendMsg and WSARecvMsg exchange passed");
    assert!(child.wait().unwrap().success());
}
