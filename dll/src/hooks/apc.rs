// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::AtomicUsize;

type Routine = unsafe extern "system" fn(u32, u32, *mut OVERLAPPED, u32);

pub(super) struct Apc {
    id: usize,
    wait: PTP_WAIT,
    thread: OwnedHandle,
    routine: Routine,
}

struct Call {
    code: u32,
    bytes: u32,
    address: usize,
    flags: u32,
}

struct Pending {
    apc: Apc,
    call: Call,
}

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
static PENDING: LazyLock<Mutex<HashMap<usize, Pending>>> = LazyLock::new(Default::default);

#[cfg(test)]
pub(super) static LIVE_APC_CALLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
impl Drop for Call {
    fn drop(&mut self) {
        LIVE_APC_CALLS.fetch_sub(1, Ordering::Release);
    }
}

impl Apc {
    pub(super) fn new(routine: Routine) -> Result<Self> {
        #[allow(deprecated)]
        let id = NEXT_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| WSAENOBUFS)?;
        let thread = unsafe {
            OpenThread(
                THREAD_SET_CONTEXT | THREAD_SYNCHRONIZE,
                0,
                GetCurrentThreadId(),
            )
        };
        if thread.is_null() {
            return Err(unsafe { GetLastError() } as i32);
        }
        let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
        let wait = unsafe { CreateThreadpoolWait(Some(thread_exited), id as _, ptr::null()) };
        if wait == 0 {
            return Err(unsafe { GetLastError() } as i32);
        }
        Ok(Self {
            id,
            wait,
            thread,
            routine,
        })
    }

    pub(super) fn queue(self, code: u32, bytes: u32, address: usize, flags: u32) {
        let id = self.id;
        let wait = self.wait;
        let thread = self.thread.as_raw_handle();
        let mut pending = PENDING.lock().unwrap();
        #[cfg(test)]
        LIVE_APC_CALLS.fetch_add(1, Ordering::Release);
        pending.insert(
            id,
            Pending {
                apc: self,
                call: Call {
                    code,
                    bytes,
                    address,
                    flags,
                },
            },
        );
        if unsafe { QueueUserAPC(Some(dispatch), thread, id) } == 0 {
            let failed = pending.remove(&id);
            drop(pending);
            drop(failed);
        } else {
            unsafe { SetThreadpoolWait(wait, thread, ptr::null()) };
        }
    }
}

impl Drop for Apc {
    fn drop(&mut self) {
        unsafe { CloseThreadpoolWait(self.wait) };
    }
}

fn take(id: usize) -> Option<Pending> {
    PENDING.lock().unwrap().remove(&id)
}

unsafe extern "system" fn dispatch(id: usize) {
    if let Some(Pending { apc, call }) = take(id) {
        let routine = apc.routine;
        drop(apc);
        unsafe { routine(call.code, call.bytes, call.address as _, call.flags) };
    }
}

unsafe extern "system" fn thread_exited(
    _: PTP_CALLBACK_INSTANCE,
    context: *mut c_void,
    _: PTP_WAIT,
    _: u32,
) {
    drop(take(context as usize));
}
