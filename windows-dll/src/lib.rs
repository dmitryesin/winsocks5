// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

mod hooks;
pub use hooks::winsocks5_install_from_env;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::IntoRawSocket;
use std::time::Duration;
use winsocks5_core::{Address, Socks5Client};
#[unsafe(no_mangle)]
pub extern "system" fn winsocks5_connect_ipv4(
    proxy_ipv4: u32,
    proxy_port: u16,
    target_ipv4: u32,
    target_port: u16,
    timeout_ms: u32,
) -> usize {
    std::panic::catch_unwind(|| {
        hooks::internal(|| {
            let proxy = SocketAddr::from((Ipv4Addr::from(proxy_ipv4), proxy_port));
            let destination =
                Address::Ip(SocketAddr::from((Ipv4Addr::from(target_ipv4), target_port)));
            if proxy_port == 0 {
                return usize::MAX;
            }
            Socks5Client::new(proxy, Duration::from_millis(timeout_ms as u64), None)
                .and_then(|client| client.connect(&destination))
                .map(|stream| stream.into_raw_socket() as usize)
                .unwrap_or(usize::MAX)
        })
    })
    .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::io::FromRawSocket;
    use std::thread;

    #[test]
    fn exported_function_returns_working_socket() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let worker = thread::spawn(move || -> io::Result<()> {
            let (mut client, _) = listener.accept()?;
            client.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut hello = [0; 3];
            client.read_exact(&mut hello)?;
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 0])?;
            let mut request = [0; 10];
            client.read_exact(&mut request)?;
            assert_eq!(request, [5, 1, 0, 1, 1, 2, 3, 4, 1, 187]);
            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1, 42])
        });
        let raw = winsocks5_connect_ipv4(0x7f000001, port, 0x01020304, 443, 3000);
        assert_ne!(raw, usize::MAX);
        let mut connection = unsafe { TcpStream::from_raw_socket(raw as _) };
        let mut data = [0];
        connection.read_exact(&mut data)?;
        assert_eq!(data, [42]);
        worker.join().unwrap()?;
        Ok(())
    }
}
