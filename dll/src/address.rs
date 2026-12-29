// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Winsock address conversion shared by the C exports and the hooks.

use socket2::SockAddr;
use std::{net::SocketAddr, ptr};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

/// # Safety
/// A non-null pointer must be readable for the supplied positive length.
pub(crate) unsafe fn from_sockaddr(ptr: *const SOCKADDR, len: i32) -> Option<SocketAddr> {
    if ptr.is_null() || len < 2 {
        return None;
    }
    let n = match unsafe { ptr.cast::<u16>().read_unaligned() } {
        AF_INET => size_of::<SOCKADDR_IN>(),
        AF_INET6 => size_of::<SOCKADDR_IN6>(),
        _ => return None,
    };
    if len < n as i32 {
        return None;
    }
    let mut storage = socket2::SockAddrStorage::zeroed();
    unsafe {
        ptr::copy_nonoverlapping(
            ptr.cast::<u8>(),
            (&mut storage as *mut socket2::SockAddrStorage).cast(),
            n,
        );
        SockAddr::new(storage, n as _).as_socket()
    }
}

pub(crate) fn canonical_address(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::from((ip, addr.port()))),
        SocketAddr::V4(_) => addr,
    }
}

pub(crate) fn valid_proxy(proxy: SocketAddr) -> bool {
    !proxy.ip().is_unspecified() && proxy.port() != 0
}
