// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use std::{
    cell::UnsafeCell,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};

#[derive(Default)]
struct Query {
    ov: OVERLAPPED,
    result: *mut ADDRINFOEXW,
    cancel: HANDLE,
}

pub(super) struct Lookup {
    query: Box<UnsafeCell<Query>>,
    event: OwnedHandle,
    _name: Vec<u16>,
    port: u16,
    pending: bool,
}

unsafe impl Send for Lookup {}

impl Lookup {
    pub(super) fn start(name: &str, port: u16) -> Result<Self> {
        if name.contains('\0') {
            return Err(WSAECONNREFUSED);
        }
        let event = unsafe { WSACreateEvent() } as HANDLE;
        if event.is_null() {
            return Err(last());
        }
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let query = Box::new(UnsafeCell::new(Query {
            ov: OVERLAPPED {
                hEvent: event.as_raw_handle(),
                ..Default::default()
            },
            ..Default::default()
        }));
        let raw = query.get();
        let status = unsafe {
            GetAddrInfoExW(
                name.as_ptr(),
                ptr::null(),
                NS_ALL,
                ptr::null(),
                ptr::null(),
                &raw mut (*raw).result,
                ptr::null(),
                &raw const (*raw).ov,
                None,
                &raw mut (*raw).cancel,
            )
        };
        let lookup = Self {
            query,
            event,
            _name: name,
            port,
            pending: status == WSA_IO_PENDING,
        };
        match status {
            0 | WSA_IO_PENDING => Ok(lookup),
            err => Err(err),
        }
    }

    pub(super) fn wait(&mut self, timeout: u32) -> Result<Option<SocketAddr>> {
        let query = self.query.get();
        if self.pending {
            match unsafe { WaitForSingleObject(self.event.as_raw_handle(), timeout) } {
                WAIT_TIMEOUT => return Ok(None),
                WAIT_OBJECT_0 => {}
                _ => return Err(unsafe { GetLastError() } as i32),
            }
            self.pending = false;
            let result = unsafe { GetAddrInfoExOverlappedResult(&raw const (*query).ov) };
            if result != 0 {
                return Err(result);
            }
        }
        let mut next = unsafe { (*query).result };
        while let Some(info) = unsafe { next.as_ref() } {
            if let Some(mut addr) = unsafe { address(info.ai_addr, info.ai_addrlen as i32) } {
                addr.set_port(self.port);
                return Ok(Some(addr));
            }
            next = info.ai_next;
        }
        Err(WSAHOST_NOT_FOUND)
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        let query = self.query.get();
        if self.pending {
            unsafe {
                GetAddrInfoExCancel(&raw const (*query).cancel);
                WaitForSingleObject(self.event.as_raw_handle(), INFINITE);
            }
        }
        let result = unsafe { (*query).result };
        if !result.is_null() {
            unsafe { FreeAddrInfoExW(result) };
        }
    }
}
