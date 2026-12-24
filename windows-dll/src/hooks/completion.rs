// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::AtomicUsize;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetIoCompletion(
        port: HANDLE,
        key: usize,
        context: usize,
        status: NTSTATUS,
        bytes: usize,
    ) -> NTSTATUS;
}

pub(super) fn associate(file: HANDLE, port: HANDLE, key: usize, threads: u32) -> HANDLE {
    let mut sockets = SOCKETS.lock().unwrap();
    let result = unsafe { CreateIoCompletionPort(file, port, key, threads) };
    let saved = unsafe { GetLastError() };
    if !result.is_null() && file != INVALID_HANDLE_VALUE && kind(file as usize) != 0 {
        #[cfg(test)]
        test_gate::reach(test_gate::IOCP_ASSOCIATE);
        if let Ok(entry) = entry_locked(&mut sockets, file as usize) {
            entry.lock().unwrap().port = Some((result as usize, key));
        }
    }
    drop(sockets);
    unsafe { SetLastError(saved) };
    result
}

pub(super) fn cancel(file: HANDLE, ov: *const OVERLAPPED) -> i32 {
    let mut found = false;
    let session = {
        let sockets = SOCKETS.lock().unwrap();
        let entry = sockets.get(&(file as usize));
        #[cfg(test)]
        if test_gate::CANCEL_SOCKET.load(Ordering::Acquire) == file as usize {
            test_gate::reach(test_gate::CANCEL_LOOKUP);
        }
        let session = entry.and_then(|entry| {
            let st = entry.lock().unwrap();
            for (&key, flag) in &st.pending {
                if ov.is_null() || key == ov as usize {
                    found = true;
                    flag.store(true, Ordering::Release);
                }
            }
            found.then(|| st.udp.clone())
        });
        drop(sockets);
        session
    };
    if let Some(session) = session {
        session.cancel_queued();
    }
    if found && !ov.is_null() {
        return 1;
    }
    let rc = unsafe { CancelIoEx(file, ov) };
    if found { 1 } else { rc }
}

fn status(code: i32) -> NTSTATUS {
    match code {
        0 => STATUS_SUCCESS,
        WSA_OPERATION_ABORTED => STATUS_CANCELLED,
        WSAEMSGSIZE => STATUS_BUFFER_OVERFLOW,
        WSAECONNREFUSED => STATUS_CONNECTION_REFUSED,
        WSAECONNRESET => STATUS_CONNECTION_RESET,
        WSAETIMEDOUT => STATUS_IO_TIMEOUT,
        WSAENETUNREACH => STATUS_NETWORK_UNREACHABLE,
        WSAEHOSTUNREACH => STATUS_HOST_UNREACHABLE,
        WSAEACCES => STATUS_ACCESS_DENIED,
        WSAEINVAL => STATUS_INVALID_PARAMETER,
        _ => STATUS_UNSUCCESSFUL,
    }
}

pub(super) fn get_result(
    s: SOCKET,
    ov: *const OVERLAPPED,
    count: *mut u32,
    wait: i32,
    flags: *mut u32,
) -> i32 {
    if flags.is_null() {
        unsafe { WSASetLastError(WSAEFAULT) };
        return 0;
    }
    if wait != 0
        && let Some(entry) = lookup(s)
    {
        let mut st = entry.lock().unwrap();
        let completed = st.completed.clone();
        while st.pending.contains_key(&(ov as usize)) {
            st = completed.wait(st).unwrap();
        }
    }
    unsafe { WSAGetOverlappedResult(s, ov, count, wait, flags) }
}

struct Call(Callback, u32, u32, usize, u32);
unsafe extern "system" fn dispatch(p: usize) {
    let call = unsafe { Box::from_raw(p as *mut Call) };
    unsafe { call.0.unwrap()(call.1, call.2, call.3 as _, call.4) };
}

pub(super) struct Operation {
    entry: Entry,
    address: usize,
    event: usize,
    callback: Callback,
    thread: Option<OwnedHandle>,
    pub(super) cancelled: Arc<AtomicBool>,
}
impl Operation {
    pub(super) fn new(entry: &Entry, ov: *mut OVERLAPPED, cb: Callback) -> Result<Self> {
        if ov.is_null() {
            return Err(WSAEINVAL);
        }
        let thread = if cb.is_some() {
            let handle = unsafe { OpenThread(THREAD_SET_CONTEXT, 0, GetCurrentThreadId()) };
            if handle.is_null() {
                return Err(last());
            }
            Some(unsafe { OwnedHandle::from_raw_handle(handle) })
        } else {
            None
        };
        let address = ov as usize;
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut st = entry.lock().unwrap();
        if st.closed {
            return Err(WSA_OPERATION_ABORTED);
        }
        if st.pending.contains_key(&address) {
            return Err(WSAEINVAL);
        }
        let event = if cb.is_some() {
            0
        } else {
            unsafe { (*ov).hEvent as usize }
        };
        if event & !1 != 0 && unsafe { ResetEvent((event & !1) as HANDLE) } == 0 {
            return Err(WSA_INVALID_HANDLE);
        }
        unsafe {
            (*ov).Internal = STATUS_PENDING as usize;
            (*ov).InternalHigh = 0
        };
        st.pending.insert(address, cancelled.clone());
        Ok(Self {
            entry: entry.clone(),
            address,
            event,
            callback: cb,
            thread,
            cancelled,
        })
    }

    pub(super) fn finish(self, result: Result<usize>, flags: u32) {
        let mut st = self.entry.lock().unwrap();
        if st
            .pending
            .get(&self.address)
            .is_some_and(|v| Arc::ptr_eq(v, &self.cancelled))
        {
            st.pending.remove(&self.address);
        }
        let port = st.port;
        let (code, bytes) = if self.cancelled.load(Ordering::Acquire) {
            (WSA_OPERATION_ABORTED, 0)
        } else {
            match result {
                Ok(n) => (0, n),
                Err(e) => (e, 0),
            }
        };
        let nt = status(code);
        let ov = self.address as *mut OVERLAPPED;
        unsafe {
            (*ov).InternalHigh = bytes;
            (*ov).Anonymous.Anonymous.Offset = flags;
            AtomicUsize::from_ptr(&raw mut (*ov).Internal).store(nt as usize, Ordering::Release);
        }
        st.completed.notify_all();
        drop(st);
        if let Some(handle) = &self.thread {
            let p = Box::into_raw(Box::new(Call(
                self.callback,
                code as u32,
                bytes as u32,
                self.address,
                flags,
            )));
            if unsafe { QueueUserAPC(Some(dispatch), handle.as_raw_handle(), p as usize) } == 0 {
                unsafe { drop(Box::from_raw(p)) };
            }
        } else {
            if self.event & !1 != 0 {
                unsafe { SetEvent((self.event & !1) as HANDLE) };
            }
            if self.event & 1 == 0
                && let Some((port, key)) = port
            {
                unsafe { NtSetIoCompletion(port as HANDLE, key, self.address, nt, bytes) };
            }
        }
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        let mut st = self.entry.lock().unwrap();
        if st
            .pending
            .get(&self.address)
            .is_some_and(|v| Arc::ptr_eq(v, &self.cancelled))
        {
            st.pending.remove(&self.address);
            st.completed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::os::windows::io::IntoRawSocket;
    use std::sync::mpsc;

    #[test]
    fn iocp_association_serializes_close() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.into_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        let (hook_tx, hook_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::install(
            test_gate::IOCP_ASSOCIATE,
            Box::new(move || {
                hook_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );
        let caller = thread::spawn(move || associate(s as HANDLE, null_mut(), 7, 1) as usize);
        hook_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let lock_held = SOCKETS.try_lock().is_err();
        let (closed_tx, closed_rx) = mpsc::channel();
        let closer = thread::spawn(move || {
            let rc = close(s);
            let _ = closed_tx.send(rc);
        });
        let early_close = match closed_rx.recv_timeout(Duration::from_millis(100)) {
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Ok(rc) => Some(rc),
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(i32::MIN),
        };
        release_tx.send(()).unwrap();
        let port = caller.join().unwrap();
        let close_result = match early_close {
            Some(rc) => Some(rc),
            None => closed_rx.recv_timeout(Duration::from_secs(2)).ok(),
        };
        closer.join().unwrap();

        assert!(lock_held, "IOCP association ran without SOCKETS lock");
        assert!(
            early_close.is_none(),
            "close interleaved between IOCP bind and state update"
        );
        assert_ne!(port, 0, "CreateIoCompletionPort failed");
        assert_eq!(close_result, Some(0));
        let st = entry.lock().unwrap();
        assert_eq!(st.port, Some((port, 7)));
        assert!(st.closed);
        drop(st);
        assert_ne!(unsafe { CloseHandle(port as HANDLE) }, 0);
    }
}
