mod exports;
use socket2::{Domain, Socket, Type};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    process::Command,
    time::Duration,
};
use windows_sys::Win32::Networking::WinSock::{WSAEALREADY, WSAEINVAL};

const TARGET: &str = "192.0.2.3:443";

#[test]
#[ignore = "subprocess helper"]
fn authenticated_client() {
    let (install_env, _, _) = exports::load();
    assert_eq!(install_env(), 0);
    assert_eq!(install_env(), 0);
    unsafe { std::env::set_var("SOCKS5_PROXY_TIMEOUT", "6") };
    assert_eq!(install_env(), WSAEALREADY);
    unsafe { std::env::set_var("SOCKS5_PROXY_TIMEOUT", "5") };
    if std::env::var_os("SOCKS5_PROXY_LOGIN").is_some() {
        unsafe { std::env::set_var("SOCKS5_PROXY_PASSWORD", "") };
        assert_eq!(install_env(), WSAEINVAL);
        unsafe { std::env::set_var("SOCKS5_PROXY_PASSWORD", "changed") };
        assert_eq!(install_env(), WSAEALREADY);
        unsafe { std::env::set_var("SOCKS5_PROXY_PASSWORD", "pass") };
        assert_eq!(install_env(), 0);
    }
    let target: SocketAddr = TARGET.parse().unwrap();
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    if std::env::var_os("AUTH_REJECT").is_some() {
        assert!(sock.connect(&target.into()).is_err());
        return;
    }
    sock.connect(&target.into()).unwrap();
    let mut stream = std::net::TcpStream::from(sock);
    stream.write_all(b"ping").unwrap();
    let mut response = [0; 4];
    stream.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    assert_eq!(udp.send_to(b"ping", target).unwrap(), 4);
    let (n, source) = udp.recv_from(&mut response).unwrap();
    assert_eq!((&response[..n], source), (&b"ping"[..], target));
}

#[test]
fn authenticated_tcp_udp_and_rejection() {
    for (reject, no_auth) in [(false, false), (true, false), (false, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            "authenticated_client",
            "--nocapture",
        ])
        .env("SOCKS5_PROXY_ADDRESS", "127.0.0.1")
        .env(
            "SOCKS5_PROXY_PORT",
            listener.local_addr().unwrap().port().to_string(),
        )
        .env("SOCKS5_PROXY_TIMEOUT", "5")
        .env("SOCKS5_PROXY_DNS", "1")
        .env_remove("SOCKS5_PROXY_TCP")
        .env_remove("SOCKS5_PROXY_UDP")
        .env_remove("SOCKS5_PROXY_LAN")
        .env_remove("SOCKS5_PROXY_DNS_ADDRESS")
        .env_remove("SOCKS5_PROXY_IPV4")
        .env_remove("SOCKS5_PROXY_BYPASS")
        .env("SOCKS5_PROXY_LOGIN", "user")
        .env("SOCKS5_PROXY_PASSWORD", "pass");
        if reject {
            cmd.env("AUTH_REJECT", "1");
        } else {
            cmd.env_remove("AUTH_REJECT");
        }
        if no_auth {
            cmd.env_remove("SOCKS5_PROXY_LOGIN")
                .env_remove("SOCKS5_PROXY_PASSWORD")
                .env("AUTH_NONE", "1");
        } else {
            cmd.env_remove("AUTH_NONE");
        }
        let mut child = cmd.spawn().unwrap();
        for index in 0..if reject { 1 } else { 2 } {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, if no_auth { 0 } else { 2 }]);
            client.write_all(&[5, if no_auth { 0 } else { 2 }]).unwrap();
            if !no_auth {
                let mut auth = [0; 11];
                client.read_exact(&mut auth).unwrap();
                assert_eq!(&auth, b"\x01\x04user\x04pass");
                if reject {
                    client.write_all(&[1, 1]).unwrap();
                    assert_eq!(
                        client.read(&mut [0; 1]).unwrap(),
                        0,
                        "request sent after authentication failure"
                    );
                    break;
                }
                client.write_all(&[1, 0]).unwrap();
            }
            let mut request = [0; 10];
            client.read_exact(&mut request).unwrap();
            assert_eq!(request[1], if index == 0 { 1 } else { 3 });
            if index == 0 {
                client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).unwrap();
                let mut body = [0; 4];
                client.read_exact(&mut body).unwrap();
                assert_eq!(&body, b"ping");
                client.write_all(b"pong").unwrap();
            } else {
                let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
                relay
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                    .unwrap();
                let mut packet = [0; 100];
                let (n, from) = relay.recv_from(&mut packet).unwrap();
                relay.send_to(&packet[..n], from).unwrap();
            }
        }
        assert!(child.wait().unwrap().success());
    }
}
