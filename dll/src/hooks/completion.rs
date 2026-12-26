// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use apc::Apc;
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
    if let Some(entry) = lookup(s) {
        let mut st = entry.lock().unwrap();
        if st.pending.contains_key(&(ov as usize)) {
            if wait == 0 {
                unsafe { WSASetLastError(WSA_IO_INCOMPLETE) };
                return 0;
            }
            let completed = st.completed.clone();
            while st.pending.contains_key(&(ov as usize)) {
                st = completed.wait(st).unwrap();
            }
        }
    }
    unsafe { WSAGetOverlappedResult(s, ov, count, wait, flags) }
}

pub(super) struct Operation {
    entry: Entry,
    address: usize,
    event: Option<OwnedHandle>,
    suppress_port: bool,
    apc: Option<Apc>,
    pub(super) cancelled: Arc<AtomicBool>,
}
impl Operation {
    pub(super) fn new(entry: &Entry, ov: *mut OVERLAPPED, cb: Callback) -> Result<Self> {
        if ov.is_null() {
            return Err(WSAEINVAL);
        }
        let address = ov as usize;
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut st = entry.lock().unwrap();
        if st.closed {
            return Err(WSA_OPERATION_ABORTED);
        }
        if st.pending.contains_key(&address) {
            return Err(WSAEINVAL);
        }
        let apc = cb.map(Apc::new).transpose()?;
        let raw_event = if cb.is_some() {
            0
        } else {
            unsafe { (*ov).hEvent as usize }
        };
        let event = if raw_event & !1 == 0 {
            None
        } else {
            let process = unsafe { GetCurrentProcess() };
            let mut handle = null_mut();
            if unsafe {
                DuplicateHandle(
                    process,
                    (raw_event & !1) as HANDLE,
                    process,
                    &mut handle,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            } == 0
            {
                return Err(unsafe { GetLastError() } as i32);
            }
            let event = unsafe { OwnedHandle::from_raw_handle(handle) };
            if unsafe { ResetEvent(event.as_raw_handle()) } == 0 {
                return Err(WSA_INVALID_HANDLE);
            }
            Some(event)
        };
        unsafe {
            (*ov).Internal = STATUS_PENDING as usize;
            (*ov).InternalHigh = 0
        };
        st.pending.insert(address, cancelled.clone());
        Ok(Self {
            entry: entry.clone(),
            address,
            event,
            suppress_port: raw_event & 1 != 0,
            apc,
            cancelled,
        })
    }

    pub(super) fn finish(mut self, result: Result<usize>, flags: u32) {
        let mut st = self.entry.lock().unwrap();
        if !st
            .pending
            .get(&self.address)
            .is_some_and(|v| Arc::ptr_eq(v, &self.cancelled))
        {
            return;
        }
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
        #[cfg(test)]
        if test_gate::NOTIFY_ADDRESS.load(Ordering::Acquire) == self.address {
            test_gate::reach(test_gate::OVERLAPPED_NOTIFY);
        }
        if let Some(apc) = self.apc.take() {
            apc.queue(code as u32, bytes as u32, self.address, flags);
        } else {
            if !self.suppress_port
                && let Some((port, key)) = st.port
            {
                unsafe { NtSetIoCompletion(port as HANDLE, key, self.address, nt, bytes) };
            }
            if let Some(event) = &self.event {
                unsafe { SetEvent(event.as_raw_handle()) };
            }
        }
        st.pending.remove(&self.address);
        st.completed.notify_all();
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
    use apc::LIVE_APC_CALLS;
    use socket2::{Domain, Socket, Type};
    use std::os::windows::io::IntoRawSocket;
    use std::sync::mpsc;

    #[test]
    fn apc_payload_is_released_when_target_thread_exits() {
        static CALLBACKS: AtomicUsize = AtomicUsize::new(0);
        const CALLS: usize = 32;
        unsafe extern "system" fn callback(_: u32, _: u32, _: *mut OVERLAPPED, _: u32) {
            CALLBACKS.fetch_add(1, Ordering::Release);
        }

        for exit_before_queue in [false, true] {
            let event = unsafe { WSACreateEvent() } as HANDLE;
            assert!(!event.is_null());
            let event = unsafe { OwnedHandle::from_raw_handle(event) };
            let resume = event.as_raw_handle() as usize;
            let mut ov = [OVERLAPPED::default(); CALLS];
            let addresses = ov.each_mut().map(|ov| ptr::from_mut(ov) as usize);
            let (op_tx, op_rx) = mpsc::channel();
            let receiver = thread::spawn(move || {
                let entry = Entry::default();
                let operations = addresses
                    .map(|address| Operation::new(&entry, address as _, Some(callback)).unwrap());
                op_tx.send(operations).unwrap();
                if !exit_before_queue {
                    assert_eq!(
                        unsafe { WaitForSingleObject(resume as HANDLE, 5000) },
                        WAIT_OBJECT_0
                    );
                }
            });
            let operations = op_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut receiver = Some(receiver);
            if exit_before_queue {
                receiver.take().unwrap().join().unwrap();
            }
            for operation in operations {
                operation.finish(Ok(7), 0);
            }
            let queued = LIVE_APC_CALLS.load(Ordering::Acquire);
            if let Some(receiver) = receiver {
                assert_ne!(unsafe { SetEvent(event.as_raw_handle()) }, 0);
                receiver.join().unwrap();
            }

            let deadline = Instant::now() + Duration::from_secs(2);
            while LIVE_APC_CALLS.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(queued, if exit_before_queue { 0 } else { CALLS });
            assert_eq!(CALLBACKS.load(Ordering::Acquire), 0);
            assert_eq!(
                LIVE_APC_CALLS.load(Ordering::Acquire),
                0,
                "APC payload leaked"
            );
        }
    }

    #[test]
    fn overlapped_result_waits_for_notification() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.into_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        let event = unsafe { WSACreateEvent() } as HANDLE;
        assert!(!event.is_null());
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let mut ov = OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        };
        let operation = Operation::new(&entry, &mut ov, None).unwrap();
        let mut bytes = 0;
        let mut flags = 0;
        assert_eq!(get_result(s, &ov, &mut bytes, 0, &mut flags), 0);
        assert_eq!(last(), WSA_IO_INCOMPLETE);
        let address = &raw mut ov as usize;
        let (reached_tx, reached_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::NOTIFY_ADDRESS.store(address, Ordering::Release);
        test_gate::install(
            test_gate::OVERLAPPED_NOTIFY,
            Box::new(move || {
                reached_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );

        thread::scope(move |scope| {
            scope.spawn(move || operation.finish(Ok(7), 0));
            reached_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let event_before = unsafe { WaitForSingleObject(event.as_raw_handle(), 0) };
            let (started_tx, started_rx) = mpsc::channel();
            let (result_tx, result_rx) = mpsc::channel();
            scope.spawn(move || {
                let mut bytes = 0;
                let mut flags = 0;
                started_tx.send(()).unwrap();
                let rc = get_result(s, address as _, &mut bytes, 0, &mut flags);
                result_tx.send((rc, bytes)).unwrap();
            });
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let before = result_rx.recv_timeout(Duration::from_millis(100));
            release_tx.send(()).unwrap();
            let after = before.or_else(|_| result_rx.recv_timeout(Duration::from_secs(2)));

            assert_eq!(event_before, WAIT_TIMEOUT);
            assert_eq!(before, Err(mpsc::RecvTimeoutError::Timeout));
            assert_eq!(after.unwrap(), (1, 7));
            assert_eq!(
                unsafe { WaitForSingleObject(event.as_raw_handle(), 0) },
                WAIT_OBJECT_0
            );
        });
        test_gate::NOTIFY_ADDRESS.store(0, Ordering::Release);
        assert_eq!(close(s), 0);
    }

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
