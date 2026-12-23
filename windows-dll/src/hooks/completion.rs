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
    let result = unsafe { CreateIoCompletionPort(file, port, key, threads) };
    let saved = unsafe { GetLastError() };
    if !result.is_null() && file != INVALID_HANDLE_VALUE && kind(file as usize) != 0 {
        state(file as usize).lock().unwrap().port = Some((result as usize, key));
    }
    unsafe { SetLastError(saved) };
    result
}

pub(super) fn cancel(file: HANDLE, ov: *const OVERLAPPED) -> i32 {
    let mut found = false;
    if let Some(entry) = lookup(file as usize) {
        for (&key, flag) in &entry.lock().unwrap().pending {
            if ov.is_null() || key == ov as usize {
                found = true;
                flag.store(true, Ordering::Release);
            }
        }
        if found {
            let session = entry.lock().unwrap().udp.clone();
            session.cancel_queued();
        }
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
        st.pending.remove(&self.address);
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
