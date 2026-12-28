mod common;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::windows::{ffi::OsStrExt, io::AsRawSocket},
    ptr::null_mut,
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Networking::WinSock::{FD_SET, POLLRDNORM, SOCKET, TIMEVAL, WSAPOLLFD, WSAPoll, select},
    System::{
        LibraryLoader::{GetProcAddress, LoadLibraryW},
        Threading::{GetCurrentThread, GetThreadTimes},
    },
};

const SAMPLE_MS: i32 = 1500;
const ROUNDS: usize = 3;
const SOCKETS: usize = 1024;

#[derive(Clone, Copy)]
enum Api {
    Poll,
    Select,
}
impl Api {
    fn name(self) -> &'static str {
        match self {
            Self::Poll => "WSAPoll",
            Self::Select => "select",
        }
    }
}

fn thread_cpu() -> u64 {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    assert_ne!(
        unsafe {
            GetThreadTimes(
                GetCurrentThread(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        },
        0
    );
    let ticks =
        |value: FILETIME| (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime);
    ticks(kernel) + ticks(user)
}

fn sample(api: Api, sockets: &[SOCKET], waiters: usize) -> (f64, f64) {
    // Measure only the waiting threads. All waiters observe the same idle set.
    let start = Barrier::new(waiters);
    let (cpu, wall) = thread::scope(|scope| {
        let workers: Vec<_> = (0..waiters)
            .map(|_| {
                scope.spawn(|| {
                    let mut poll_fds = Vec::new();
                    let mut read_fds = FD_SET::default();
                    let tv = TIMEVAL {
                        tv_sec: SAMPLE_MS / 1000,
                        tv_usec: (SAMPLE_MS % 1000) * 1000,
                    };
                    match api {
                        Api::Poll => poll_fds.extend(sockets.iter().map(|&fd| WSAPOLLFD {
                            fd,
                            events: POLLRDNORM,
                            revents: 0,
                        })),
                        Api::Select => {
                            read_fds.fd_count = sockets.len() as u32;
                            read_fds.fd_array[..sockets.len()].copy_from_slice(sockets);
                        }
                    }
                    start.wait();
                    let wall = Instant::now();
                    let before = thread_cpu();
                    let rc = unsafe {
                        match api {
                            Api::Poll => {
                                WSAPoll(poll_fds.as_mut_ptr(), poll_fds.len() as u32, SAMPLE_MS)
                            }
                            Api::Select => select(0, &mut read_fds, null_mut(), null_mut(), &tv),
                        }
                    };
                    let cpu = thread_cpu() - before;
                    let wall = wall.elapsed();
                    assert_eq!(rc, 0, "{} returned before its idle timeout", api.name());
                    assert!(wall >= Duration::from_millis((SAMPLE_MS - 25) as u64));
                    (cpu, wall)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .fold(
                (0, Duration::ZERO),
                |(cpu, wall), (thread_cpu, thread_wall)| (cpu + thread_cpu, wall.max(thread_wall)),
            )
    });
    (cpu as f64 / 10_000.0, wall.as_secs_f64() * 1000.0)
}

fn run_cases(mode: &str, sockets: &[UdpSocket]) {
    let sockets: Vec<_> = sockets
        .iter()
        .map(|s| s.as_raw_socket() as SOCKET)
        .collect();
    println!("udp_wait_mode,{mode}");
    for (api, count, waiters) in [
        (Api::Select, 1, 1),
        (Api::Select, 16, 1),
        (Api::Select, 64, 1),
        (Api::Poll, 1, 1),
        (Api::Poll, 16, 1),
        (Api::Poll, 64, 1),
        (Api::Poll, 256, 1),
        (Api::Poll, 512, 1),
        (Api::Poll, 1024, 1),
        (Api::Poll, 512, 4),
    ] {
        for round in 1..=ROUNDS {
            let (cpu_ms, wall_ms) = sample(api, &sockets[..count], waiters);
            println!(
                "udp_wait,{mode},{},{count},{waiters},{round},{cpu_ms:.3},{wall_ms:.3},{:.4}",
                api.name(),
                100.0 * cpu_ms / wall_ms
            );
        }
    }
}

fn sockets() -> Vec<UdpSocket> {
    (0..SOCKETS)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect()
}

fn install(proxy: SocketAddr) {
    common::configure(proxy, 5);
    let init = if let Some(path) = std::env::var_os("WINSOCKS5_TEST_DLL") {
        let path: Vec<_> = path.encode_wide().chain([0]).collect();
        unsafe {
            let dll = LoadLibraryW(path.as_ptr());
            assert!(!dll.is_null());
            let init = GetProcAddress(dll, c"winsocks5_init".as_ptr().cast()).unwrap();
            std::mem::transmute::<unsafe extern "system" fn() -> isize, extern "system" fn() -> i32>(
                init,
            )
        }
    } else {
        winsocks5::winsocks5_init
    };
    assert_eq!(init(), 0);
}

fn serve_associations(listener: TcpListener, relay_port: u16) -> Vec<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut connections = Vec::with_capacity(SOCKETS);
    let [high, low] = relay_port.to_be_bytes();
    listener.set_nonblocking(true).unwrap();
    while connections.len() < SOCKETS {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(err) => panic!("UDP ASSOCIATE listener: {err}"),
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut hello = [0; 3];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request[..4], [5, 3, 0, 1]);
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, high, low])
            .unwrap();
        connections.push(stream);
    }
    connections
}

#[test]
#[ignore = "manual UDP idle CPU benchmark"]
fn udp_wait_cpu() {
    println!(
        "udp_wait_config,logical_cpus={},sample_ms={SAMPLE_MS},rounds={ROUNDS}",
        thread::available_parallelism().unwrap()
    );
    println!("udp_wait,mode,api,sockets_per_waiter,waiters,round,cpu_ms,wall_ms,pct_one_core");
    run_cases("native", &sockets());

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    install(proxy.local_addr().unwrap());
    let sockets = sockets();
    run_cases("hooked_direct", &sockets);

    let relay_port = relay.local_addr().unwrap().port();
    relay
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let worker = thread::spawn(move || serve_associations(proxy, relay_port));
    let target: SocketAddr = ([192, 0, 2, 3], 443).into();
    for socket in &sockets {
        socket.connect(target).unwrap();
        socket.send(b"open UDP association").unwrap();
        let mut packet = [0; 64];
        let (bytes, source) = relay.recv_from(&mut packet).unwrap();
        assert_eq!(source.port(), socket.local_addr().unwrap().port());
        assert_eq!(
            &packet[..bytes],
            b"\x00\x00\x00\x01\xc0\x00\x02\x03\x01\xbbopen UDP association"
        );
    }
    let _controls = worker.join().unwrap();
    run_cases("hooked_relay", &sockets);
    drop(relay);
}
