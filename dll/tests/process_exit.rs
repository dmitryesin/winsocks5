mod common;
use socket2::{Domain, Socket, Type};
use std::{
    io::Read,
    net::{SocketAddr, TcpListener},
    process::Command,
    thread,
    time::Duration,
};

#[test]
#[ignore = "subprocess helper"]
fn exit_during_negotiation_helper() {
    let port: u16 = std::env::var("WINSOCKS5_EXIT_PROXY_PORT")
        .unwrap()
        .parse()
        .unwrap();
    common::configure(SocketAddr::from(([127, 0, 0, 1], port)), 5);
    assert_eq!(winsocks5::winsocks5_init(), 0);
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    sock.set_nonblocking(true).unwrap();
    let target: SocketAddr = "192.0.2.3:443".parse().unwrap();
    assert!(sock.connect(&target.into()).is_err());
    thread::sleep(Duration::from_millis(300));
    // Deliberately terminate with a negotiation worker still waiting for SOCKS5.
    std::process::exit(0);
}

#[test]
fn process_exit_while_negotiating() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "exit_during_negotiation_helper",
            "--nocapture",
        ])
        .env(
            "WINSOCKS5_EXIT_PROXY_PORT",
            listener.local_addr().unwrap().port().to_string(),
        )
        .spawn()
        .unwrap();
    let (mut client, _) = listener.accept().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut hello = [0; 3];
    client.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 1, 0]);
    let mut buf = [0; 1];
    match client.read(&mut buf) {
        Ok(0) => (),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            ()
        }
        other => panic!("connection did not close when child exited: {other:?}"),
    }
    assert!(child.wait().unwrap().success());
}
