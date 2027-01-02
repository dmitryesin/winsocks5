mod common;
use socket2::{Domain, Socket, Type};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

#[repr(C)]
#[derive(Default)]
struct MemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged_pool: usize,
    quota_paged_pool: usize,
    quota_peak_nonpaged_pool: usize,
    quota_nonpaged_pool: usize,
    pagefile: usize,
    peak_pagefile: usize,
}
#[repr(C)]
#[derive(Default)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_pid: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> u32;
    fn GetProcessHandleCount(process: HANDLE, count: *mut u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Thread32First(snapshot: HANDLE, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: HANDLE, entry: *mut ThreadEntry) -> i32;
}
#[link(name = "psapi")]
unsafe extern "system" {
    fn GetProcessMemoryInfo(process: HANDLE, counters: *mut MemoryCounters, size: u32) -> i32;
}
fn metrics() -> (u32, usize, u32) {
    unsafe {
        let mut handles = 0;
        assert_ne!(GetProcessHandleCount(GetCurrentProcess(), &mut handles), 0);
        let mut memory = MemoryCounters {
            cb: size_of::<MemoryCounters>() as u32,
            ..Default::default()
        };
        assert_ne!(
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut memory,
                size_of::<MemoryCounters>() as u32
            ),
            0
        );
        let snapshot = CreateToolhelp32Snapshot(4, 0);
        assert_ne!(snapshot as isize, -1);
        let mut entry = ThreadEntry {
            size: size_of::<ThreadEntry>() as u32,
            ..Default::default()
        };
        let mut count = 0;
        let mut ok = Thread32First(snapshot, &mut entry);
        while ok != 0 {
            if entry.owner_pid == GetCurrentProcessId() {
                count += 1;
            }
            ok = Thread32Next(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
        (handles, memory.working_set, count)
    }
}

#[test]
fn concurrent_pending_connections_release_resources() {
    let rounds = std::env::var("WINSOCKS5_LOAD_ROUNDS")
        .ok()
        .map(|v| v.parse::<usize>().expect("invalid WINSOCKS5_LOAD_ROUNDS"))
        .unwrap_or(3);
    assert!((1..=1000).contains(&rounds));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    common::configure(listener.local_addr().unwrap(), 10);
    unsafe { std::env::set_var("SOCKS5_PROXY_DNS_ADDRESS", "203.0.113.53") };
    assert_eq!(winsocks5::winsocks5_init(), 0);
    let baseline = metrics();
    let mut warm_handles = None;
    for count in [16usize, 64, 128] {
        for round in 0..rounds {
            let (ready_tx, ready_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let l = listener.try_clone().unwrap();
            let server = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(8);
                let mut held = Vec::new();
                while held.len() < count {
                    match l.accept() {
                        Ok((mut socket, _)) => {
                            socket
                                .set_read_timeout(Some(Duration::from_secs(5)))
                                .unwrap();
                            let mut hello = [0; 3];
                            socket.read_exact(&mut hello).unwrap();
                            assert_eq!(hello, [5, 1, 0]);
                            held.push(socket);
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                }
                ready_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(8)).unwrap();
            });
            let target: SocketAddr = "192.0.2.3:443".parse().unwrap();
            let mut clients = Vec::new();
            for _ in 0..count {
                let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
                sock.set_nonblocking(true).unwrap();
                assert!(sock.connect(&target.into()).is_err());
                clients.push(sock);
            }
            ready_rx.recv_timeout(Duration::from_secs(8)).unwrap();
            let peak = metrics();
            drop(clients);
            release_tx.send(()).unwrap();
            server.join().unwrap();
            thread::sleep(Duration::from_secs(1));
            let after = metrics();
            eprintln!(
                "connections={count} round={}: handles/working-set-bytes/threads baseline={baseline:?} pending={peak:?} after={after:?}",
                round + 1
            );
            assert!(
                peak.2 <= baseline.2 + 3 && after.2 <= baseline.2 + 3,
                "TCP negotiations created workers per connection"
            );
            let warm_handles = *warm_handles.get_or_insert(after.0);
            assert!(
                after.0 <= warm_handles + 4,
                "TCP handles accumulated after closing connections"
            );
        }
    }
    udp_dns_churn(listener, rounds);
}

fn udp_dns_churn(mut listener: TcpListener, rounds: usize) {
    const SOCKETS: usize = 16;
    const QUERIES: u16 = 256;
    let wait = Some(Duration::from_secs(5));
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay.set_read_timeout(wait).unwrap();
    let [hi, lo] = relay.local_addr().unwrap().port().to_be_bytes();
    listener.set_nonblocking(false).unwrap();
    let target: SocketAddr = "192.0.2.3:53".parse().unwrap();
    let mut warm_handles = None;
    for round in 1..=rounds {
        let server = thread::spawn(move || {
            for _ in 0..SOCKETS {
                let (mut control, _) = listener.accept().unwrap();
                control.set_read_timeout(wait).unwrap();
                let mut hello = [0; 3];
                control.read_exact(&mut hello).unwrap();
                assert_eq!(hello, [5, 1, 0]);
                control.write_all(&[5, 0]).unwrap();
                let mut request = [0; 10];
                control.read_exact(&mut request).unwrap();
                assert_eq!(request[..4], [5, 3, 0, 1]);
                control
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
                    .unwrap();
                // Closing the application socket must drop the association.
                assert_eq!(control.read(&mut [0]).unwrap(), 0);
            }
            listener
        });
        for _ in 0..SOCKETS {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(wait).unwrap();
            for id in 0..QUERIES {
                let mut packet = [0; 12];
                socket.send_to(&id.to_be_bytes(), target).unwrap();
                let (n, from) = relay.recv_from(&mut packet).unwrap();
                assert_eq!(n, packet.len());
                assert_eq!(&packet[..10], &[0, 0, 0, 1, 203, 0, 113, 53, 0, 53]);
                relay.send_to(&packet, from).unwrap();
                let mut response = [0; 2];
                assert_eq!(socket.recv_from(&mut response).unwrap(), (2, target));
                assert_eq!(response, id.to_be_bytes());
            }
        }
        listener = server.join().unwrap();
        let after = metrics();
        eprintln!("udp-dns round={round}: handles/working-set-bytes/threads after={after:?}");
        assert!(after.0 <= *warm_handles.get_or_insert(after.0) + 4);
    }
}
