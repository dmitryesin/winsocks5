// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

use super::*;
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

#[derive(Default, Copy, Clone)]
pub(super) enum Notification {
    #[default]
    None,
    Event(WSAEVENT, i32),
    Window(usize, u32, i32),
}
impl Notification {
    fn apply(self, s: SOCKET) -> i32 {
        unsafe {
            match self {
                Self::None => WSAEventSelect(s, 0, 0),
                Self::Event(h, mask) => WSAEventSelect(s, h, mask),
                Self::Window(h, msg, mask) => WSAAsyncSelect(s, h as _, msg, mask),
            }
        }
    }
    pub(super) fn pause(self, s: SOCKET) -> Result<()> {
        if !matches!(self, Self::None) && Self::None.apply(s) != 0 {
            Err(last())
        } else {
            Ok(())
        }
    }
    pub(super) fn resume(self, s: SOCKET, st: &mut State, err: i32) {
        if matches!(self, Self::None) {
            return;
        }
        self.apply(s);
        let bits = (FD_CONNECT | if err == 0 { FD_WRITE } else { 0 }) as i32;
        match self {
            Self::Event(h, mask) => {
                st.events = bits & mask;
                if st.events != 0 {
                    unsafe { WSASetEvent(h) };
                }
            }
            Self::Window(h, msg, mask) => {
                for event in [FD_CONNECT, FD_WRITE] {
                    if bits & mask & event as i32 != 0 {
                        unsafe {
                            PostMessageW(h as _, msg, s, (event | ((err as u32) << 16)) as isize)
                        };
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) fn ioctl(s: SOCKET, cmd: i32, arg: *mut u32) -> i32 {
    if cmd == FIONREAD
        && !arg.is_null()
        && let Some((_, session)) = udp::availability(s)
    {
        return match udp::available_bytes(s, &session) {
            Ok(bytes) => {
                unsafe { arg.write_unaligned(bytes) };
                0
            }
            Err(err) => fail(err),
        };
    }
    let mut sockets = SOCKETS.lock().unwrap();
    if cmd == FIONBIO
        && !arg.is_null()
        && let Some(entry) = sockets.get(&s).cloned()
    {
        let mut st = entry.lock().unwrap();
        if matches!(st.phase, Phase::Pending) {
            if unsafe { *arg } == 0 && !matches!(st.notification, Notification::None) {
                return fail(WSAEINVAL);
            }
            st.nonblocking = unsafe { *arg } != 0;
            return 0;
        }
    }
    let rc = unsafe { ioctlsocket(s, cmd, arg) };
    if rc == 0 && cmd == FIONBIO && !arg.is_null() {
        #[cfg(test)]
        test_gate::reach_for(test_gate::READY_IOCTL, s);
        if let Ok(entry) = entry_locked(&mut sockets, s) {
            entry.lock().unwrap().nonblocking = unsafe { *arg } != 0;
        }
    }
    rc
}

#[allow(clippy::too_many_arguments)]
pub(super) fn wsa_ioctl(
    s: SOCKET,
    cmd: u32,
    input: *const c_void,
    size: u32,
    out: *mut c_void,
    len: u32,
    count: *mut u32,
    ov: *mut OVERLAPPED,
    cb: Callback,
) -> i32 {
    if cmd == FIONREAD as u32
        && let Some((entry, session)) = udp::availability(s)
    {
        if out.is_null() || len < size_of::<u32>() as u32 || (ov.is_null() && count.is_null()) {
            return fail(WSAEFAULT);
        }
        let bytes = match udp::available_bytes(s, &session) {
            Ok(bytes) => bytes,
            Err(err) => return fail(err),
        };
        let op = if ov.is_null() {
            None
        } else {
            match completion::Operation::new(&entry, ov, cb) {
                Ok(op) => Some(op),
                Err(err) => return fail(err),
            }
        };
        unsafe { out.cast::<u32>().write_unaligned(bytes) };
        if let Some(op) = op {
            op.finish(Ok(size_of::<u32>()), 0);
            return fail(WSA_IO_PENDING);
        }
        unsafe { count.write_unaligned(size_of::<u32>() as u32) };
        return 0;
    }
    if cmd == FIONBIO as u32 && size >= 4 && !input.is_null() {
        if ov.is_null() {
            let mut value = unsafe { input.cast::<u32>().read_unaligned() };
            let rc = ioctl(s, FIONBIO, &mut value);
            if rc == 0 && !count.is_null() {
                unsafe { *count = 0 }
            }
            return rc;
        }
        let mut sockets = SOCKETS.lock().unwrap();
        if let Some(entry) = sockets.get(&s) {
            let mut st = entry.lock().unwrap();
            if st.kind == SOCK_STREAM && matches!(st.phase, Phase::Pending) {
                let nonblocking = unsafe { input.cast::<u32>().read_unaligned() } != 0;
                if !nonblocking && !matches!(st.notification, Notification::None) {
                    return fail(WSAEINVAL);
                }
                static NONBLOCKING: u32 = 1;
                let rc = unsafe {
                    WSAIoctl(
                        s,
                        cmd,
                        (&raw const NONBLOCKING).cast(),
                        size_of::<u32>() as u32,
                        out,
                        len,
                        count,
                        ov,
                        cb,
                    )
                };
                if rc == 0 {
                    st.nonblocking = nonblocking;
                }
                return rc;
            }
        }
        let rc = unsafe { WSAIoctl(s, cmd, input, size, out, len, count, ov, cb) };
        if rc == 0 {
            #[cfg(test)]
            test_gate::reach_for(test_gate::WSA_IOCTL, s);
            if let Ok(entry) = entry_locked(&mut sockets, s) {
                entry.lock().unwrap().nonblocking =
                    unsafe { input.cast::<u32>().read_unaligned() } != 0;
            }
        }
        return rc;
    }
    unsafe { WSAIoctl(s, cmd, input, size, out, len, count, ov, cb) }
}

fn subscribe(s: SOCKET, what: Notification, mask: i32) -> i32 {
    let mut sockets = SOCKETS.lock().unwrap();
    let (entry, created) = match sockets.get(&s) {
        Some(entry) => (entry.clone(), false),
        None => match new_socket_entry(s) {
            Ok(entry) => (entry, true),
            Err(err) => return fail(err),
        },
    };
    let mut st = entry.lock().unwrap();
    if !matches!(st.phase, Phase::Pending) && what.apply(s) != 0 {
        return SOCKET_ERROR;
    }
    if created {
        sockets.insert(s, entry.clone());
    }
    st.events = 0;
    st.notification = if mask == 0 { Notification::None } else { what };
    if mask != 0 {
        st.nonblocking = true;
    }
    let advertised = (mask & FD_READ as i32 != 0 && st.udp.has_datagrams()).then(|| st.udp.clone());
    drop(st);
    drop(sockets);
    if let Some(session) = advertised {
        udp_event(s, &session, FD_READ);
    }
    0
}
pub(super) fn event(s: SOCKET, h: WSAEVENT, mask: i32) -> i32 {
    subscribe(s, Notification::Event(h, mask), mask)
}
pub(super) fn window(s: SOCKET, h: HWND, msg: u32, mask: i32) -> i32 {
    subscribe(s, Notification::Window(h as _, msg, mask), mask)
}
pub(super) fn enumerate(s: SOCKET, h: WSAEVENT, out: *mut WSANETWORKEVENTS) -> i32 {
    let Some(entry) = lookup(s) else {
        return unsafe { WSAEnumNetworkEvents(s, h, out) };
    };
    let mut st = entry.lock().unwrap();
    let rc = unsafe { WSAEnumNetworkEvents(s, h, out) };
    if rc == 0 && !out.is_null() {
        let events = unsafe { &mut *out };
        if matches!(st.phase, Phase::Pending) {
            *events = WSANETWORKEVENTS::default();
        }
        if st.events != 0 {
            events.lNetworkEvents |= std::mem::take(&mut st.events);
            events.iErrorCode[FD_CONNECT_BIT as usize] = match st.phase {
                Phase::Failed(e) => e,
                _ => 0,
            };
        }
    }
    rc
}
pub(super) fn option(s: SOCKET, level: i32, name: i32, out: *mut u8, len: *mut i32) -> i32 {
    if level == SOL_SOCKET
        && name == SO_ERROR
        && let Some(entry) = lookup(s)
    {
        let mut st = entry.lock().unwrap();
        if matches!(st.phase, Phase::Pending | Phase::Failed(_)) {
            if out.is_null() || len.is_null() || unsafe { *len } < 4 {
                return fail(WSAEFAULT);
            }
            unsafe {
                out.cast::<i32>()
                    .write_unaligned(std::mem::take(&mut st.error));
                *len = 4;
            }
            return 0;
        }
    }
    unsafe { getsockopt(s, level, name, out, len) }
}
fn pause(start: Instant, limit: Option<Duration>) -> bool {
    let remaining = limit.map_or(Duration::MAX, |d| d.saturating_sub(start.elapsed()));
    if remaining.is_zero() {
        return false;
    }
    thread::sleep(remaining.min(Duration::from_millis(2)));
    true
}

fn readiness(s: SOCKET, writing: bool) -> Phase {
    let Some(entry) = lookup(s) else {
        return Phase::Idle;
    };
    let st = entry.lock().unwrap();
    readiness_for(&st, writing)
}

fn readiness_for(st: &State, writing: bool) -> Phase {
    if writing && st.udp.starting() {
        Phase::Pending
    } else {
        st.phase
    }
}

pub(super) fn poll(fds: *mut WSAPOLLFD, n: u32, t: i32) -> i32 {
    if fds.is_null() || n == 0 {
        return unsafe { WSAPoll(fds, n, t) };
    }
    let array = unsafe { std::slice::from_raw_parts_mut(fds, n as usize) };
    if array
        .iter()
        .any(|fd| fd.events & POLLRDNORM != 0 && kind(fd.fd) == SOCK_DGRAM)
    {
        return poll_datagrams(array, t);
    }
    let start = Instant::now();
    loop {
        let array = unsafe { std::slice::from_raw_parts_mut(fds, n as usize) };
        if !array.iter().any(|fd| {
            matches!(
                readiness(fd.fd, fd.events & POLLOUT != 0),
                Phase::Pending | Phase::Failed(_)
            )
        }) {
            let wait = if t < 0 {
                t
            } else {
                (t as u128).saturating_sub(start.elapsed().as_millis()) as i32
            };
            return unsafe { WSAPoll(fds, n, wait) };
        }
        let mut count = 0;
        for fd in array {
            match readiness(fd.fd, fd.events & POLLOUT != 0) {
                Phase::Pending => fd.revents = 0,
                Phase::Failed(_) => fd.revents = POLLERR | POLLHUP | POLLWRNORM,
                _ => {
                    if unsafe { WSAPoll(fd, 1, 0) } < 0 {
                        return SOCKET_ERROR;
                    }
                }
            }
            if fd.revents != 0 {
                count += 1
            }
        }
        if count > 0 || !pause(start, (t >= 0).then(|| Duration::from_millis(t as u64))) {
            return count;
        }
    }
}

fn wait_remaining(start: Instant, limit: Option<Duration>) -> Duration {
    limit.map_or(Duration::MAX, |limit| limit.saturating_sub(start.elapsed()))
}

fn revalidate_poll_entries(
    entries: &mut [Option<Entry>],
    indices: &[usize],
    native: &mut [WSAPOLLFD],
) {
    let sockets = SOCKETS.lock().unwrap();
    for (&index, fd) in indices.iter().zip(native) {
        let current = sockets.get(&fd.fd);
        if let Some(original) = &entries[index] {
            if current.is_none_or(|current| !Arc::ptr_eq(current, original)) {
                fd.revents = POLLNVAL;
            }
        } else if fd.events & POLLRDNORM != 0 {
            entries[index] = current.cloned();
        }
    }
}

fn poll_datagrams(fds: &mut [WSAPOLLFD], timeout_ms: i32) -> i32 {
    let start = Instant::now();
    let limit = (timeout_ms >= 0).then(|| Duration::from_millis(timeout_ms as u64));
    let mut native = Vec::with_capacity(fds.len());
    let mut indices = Vec::with_capacity(fds.len());
    let mut entries = Vec::with_capacity(fds.len());
    let mut controls = Vec::new();
    loop {
        native.clear();
        controls.clear();
        indices.clear();
        entries.clear();
        {
            let sockets = SOCKETS.lock().unwrap();
            entries.extend(fds.iter().map(|fd| sockets.get(&fd.fd).cloned()));
        }
        let mut pending = false;
        for (index, (fd, entry)) in fds.iter_mut().zip(&entries).enumerate() {
            fd.revents = 0;
            let (phase, session) = match entry {
                Some(entry) => {
                    let st = entry.lock().unwrap();
                    if st.closed {
                        fd.revents = POLLNVAL;
                        continue;
                    }
                    let phase = readiness_for(&st, fd.events & POLLOUT != 0);
                    let session = (fd.events & POLLRDNORM != 0
                        && !matches!(phase, Phase::Pending | Phase::Failed(_))
                        && st.udp.uses_receive_queue(st.kind, phase))
                    .then(|| st.udp.clone());
                    (phase, session)
                }
                None => (Phase::Idle, None),
            };
            match phase {
                Phase::Pending => pending = true,
                Phase::Failed(_) => fd.revents = POLLERR | POLLHUP | POLLWRNORM,
                _ => {
                    native.push(*fd);
                    indices.push(index);
                    if let Some(session) = session {
                        if session.has_datagrams() {
                            fd.revents = POLLRDNORM;
                        } else {
                            match session.receive_control() {
                                Ok(Some(control)) => {
                                    controls.push((index, control.as_raw_socket() as SOCKET))
                                }
                                Ok(None) => {}
                                Err(_) => fd.revents = POLLERR,
                            }
                        }
                    }
                }
            }
        }
        let remaining = wait_remaining(start, limit);
        let slice = if pending {
            Duration::from_millis(2)
        } else {
            udp::UDP_WAIT_SLICE
        };
        if !native.is_empty() {
            let timeout = if remaining.is_zero() || fds.iter().any(|fd| fd.revents != 0) {
                0
            } else {
                remaining.min(slice).as_millis().max(1) as i32
            };
            native.extend(controls.iter().map(|&(_, fd)| WSAPOLLFD {
                fd,
                events: POLLRDNORM,
                revents: 0,
            }));
            if unsafe { WSAPoll(native.as_mut_ptr(), native.len() as u32, timeout) } < 0 {
                return SOCKET_ERROR;
            }
            #[cfg(test)]
            for fd in &native {
                test_gate::reach_for(test_gate::POLL_REVALIDATE, fd.fd);
            }
            let (data, control_events) = native.split_at_mut(indices.len());
            for (&(index, _), fd) in controls.iter().zip(control_events) {
                if fd.revents != 0
                    && let Some(entry) = &entries[index]
                    && entry.lock().unwrap().udp.check_receive_control().is_err()
                {
                    fds[index].revents |= POLLERR;
                }
            }
            revalidate_poll_entries(&mut entries, &indices, data);
            for (&index, fd) in indices.iter().zip(data) {
                let mut events = fd.revents;
                if events & POLLNVAL != 0 {
                    fds[index].revents = events;
                    continue;
                }
                if fd.events & POLLRDNORM != 0
                    && let Some(entry) = &entries[index]
                    && let Some(session) = udp::receive_session(entry)
                {
                    if events & POLLRDNORM != 0 {
                        match udp::queued_readable(fd.fd, &session) {
                            Ok(false) => events &= !POLLRDNORM,
                            Ok(true) => {}
                            Err(_) => events = events & !POLLRDNORM | POLLERR,
                        }
                    } else if session.has_datagrams() {
                        events |= POLLRDNORM;
                    }
                }
                fds[index].revents |= events;
            }
        }
        let count = fds.iter().filter(|fd| fd.revents != 0).count() as i32;
        let remaining = wait_remaining(start, limit);
        if count != 0 || remaining.is_zero() {
            return count;
        }
        if native.is_empty() {
            thread::sleep(remaining.min(slice));
        }
    }
}

fn members(set: *mut FD_SET) -> Vec<SOCKET> {
    if set.is_null() {
        return Vec::new();
    }
    unsafe {
        std::slice::from_raw_parts(
            (&raw const (*set).fd_array).cast::<SOCKET>(),
            (*set).fd_count as usize,
        )
        .to_vec()
    }
}
fn fill(set: *mut FD_SET, values: &[SOCKET]) {
    if !set.is_null() {
        unsafe {
            (*set).fd_count = values.len() as u32;
            ptr::copy_nonoverlapping(
                values.as_ptr(),
                (&raw mut (*set).fd_array).cast::<SOCKET>(),
                values.len(),
            );
        }
    }
}

pub(super) fn select_sets(
    n: i32,
    r: *mut FD_SET,
    w: *mut FD_SET,
    x: *mut FD_SET,
    t: *const TIMEVAL,
) -> i32 {
    let sets = [r, w, x];
    let input = sets.map(members);
    let datagrams = input[0].iter().any(|&s| kind(s) == SOCK_DGRAM);
    if !datagrams
        && !input
            .iter()
            .flatten()
            .any(|&s| matches!(readiness(s, true), Phase::Pending | Phase::Failed(_)))
    {
        return unsafe { select(n, r, w, x, t) };
    }
    let start = Instant::now();
    let limit = if t.is_null() {
        None
    } else {
        let tv = unsafe { *t };
        if tv.tv_sec < 0 || tv.tv_usec < 0 {
            return fail(WSAEINVAL);
        }
        Some(Duration::from_secs(tv.tv_sec as u64) + Duration::from_micros(tv.tv_usec as u64))
    };
    let zero = TIMEVAL {
        tv_sec: 0,
        tv_usec: 0,
    };
    loop {
        let mut any = false;
        let mut errors = Vec::new();
        let mut buffered_reads = Vec::new();
        let mut pending = false;
        for (i, &set) in sets.iter().enumerate() {
            let mut active = Vec::new();
            for &s in &input[i] {
                match readiness(s, i == 1) {
                    Phase::Pending => pending = true,
                    Phase::Failed(_) => {
                        if i == 2 {
                            errors.push(s)
                        }
                    }
                    _ => {
                        active.push(s);
                        if datagrams
                            && i == 0
                            && let Some((_, session)) = udp::availability(s)
                            && (session.has_datagrams() || session.check_receive_control().is_err())
                        {
                            buffered_reads.push(s);
                        }
                    }
                }
            }
            any |= !active.is_empty();
            fill(set, &active);
        }
        let mut count = 0;
        if any {
            let mut left = TIMEVAL::default();
            let timeout =
                if !errors.is_empty() || !buffered_reads.is_empty() || (pending && !datagrams) {
                    &zero as *const _
                } else if datagrams {
                    let slice = if pending {
                        Duration::from_millis(2)
                    } else {
                        udp::UDP_WAIT_SLICE
                    };
                    left.tv_usec = wait_remaining(start, limit).min(slice).as_micros() as i32;
                    &left
                } else if let Some(duration) = limit {
                    let d = duration.saturating_sub(start.elapsed());
                    left.tv_sec = d.as_secs() as i32;
                    left.tv_usec = d.subsec_micros() as i32;
                    &left
                } else {
                    ptr::null()
                };
            count = unsafe { select(n, r, w, x, timeout) };
            if count < 0 {
                return count;
            }
        }
        if datagrams {
            let native_reads = members(r);
            for &s in &native_reads {
                if buffered_reads.contains(&s) {
                    continue;
                }
                if let Some((_, session)) = udp::availability(s) {
                    match udp::queued_readable(s, &session) {
                        Ok(false) => continue,
                        Ok(true) => {}
                        Err(err) => return fail(err),
                    }
                }
                buffered_reads.push(s);
            }
            for &s in &input[0] {
                if !buffered_reads.contains(&s)
                    && let Some((_, session)) = udp::availability(s)
                    && session.has_datagrams()
                {
                    buffered_reads.push(s);
                }
            }
            count += buffered_reads.len() as i32 - native_reads.len() as i32;
            fill(r, &buffered_reads);
        }
        if !errors.is_empty() {
            count += errors.len() as i32;
            errors.extend(members(x));
            fill(x, &errors);
        }
        if count != 0 || wait_remaining(start, limit).is_zero() {
            return count;
        }
        if datagrams && any {
            continue;
        }
        if (!pending && any) || !pause(start, limit) {
            return count;
        }
    }
}
pub(super) fn udp_event(s: SOCKET, session: &Arc<udp::Session>, event: u32) {
    if let Some(entry) = lookup(s) {
        let mut st = entry.lock().unwrap();
        if st.closed || !Arc::ptr_eq(&st.udp, session) {
            return;
        }
        match st.notification {
            Notification::Event(h, mask) if mask & event as i32 != 0 => {
                st.events |= event as i32;
                unsafe { WSASetEvent(h) };
            }
            Notification::Window(h, msg, mask) if mask & event as i32 != 0 => {
                unsafe { PostMessageW(h as _, msg, s, event as _) };
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Type};
    use std::os::windows::io::IntoRawSocket;
    use std::sync::mpsc;

    #[test]
    fn udp_poll_rejects_replaced_socket_state() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let s = receiver.as_raw_socket() as SOCKET;
        let peer = sender.local_addr().unwrap();
        let original = state(s).unwrap();
        original.lock().unwrap().phase = Phase::Connected(peer);
        sender
            .send_to(b"packet", receiver.local_addr().unwrap())
            .unwrap();

        let (ready_tx, ready_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        test_gate::install_for(
            test_gate::POLL_REVALIDATE,
            s,
            Box::new(move || {
                ready_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
            }),
        );
        let waiter = thread::spawn(move || {
            let mut fd = WSAPOLLFD {
                fd: s,
                events: POLLRDNORM,
                revents: 0,
            };
            let count = poll(&mut fd, 1, 2000);
            (count, fd.revents)
        });
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let replacement = Entry::default();
        replacement.lock().unwrap().phase = Phase::Connected(peer);
        SOCKETS.lock().unwrap().insert(s, replacement);
        resume_tx.send(()).unwrap();
        let result = waiter.join().unwrap();
        SOCKETS.lock().unwrap().remove(&s);

        assert_eq!(result, (1, POLLNVAL));
        let mut data = [0; 8];
        let received = receiver.recv(&mut data).unwrap();
        assert_eq!(&data[..received], b"packet");
    }

    #[test]
    fn udp_poll_observes_state_registered_during_wait() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let s = receiver.as_raw_socket() as SOCKET;
        let (ready_tx, ready_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        test_gate::install_for(
            test_gate::POLL_REVALIDATE,
            s,
            Box::new(move || {
                ready_tx.send(()).unwrap();
                resume_rx.recv().unwrap();
            }),
        );
        let waiter = thread::spawn(move || {
            let mut fd = WSAPOLLFD {
                fd: s,
                events: POLLRDNORM,
                revents: 0,
            };
            let count = poll(&mut fd, 1, 0);
            (count, fd.revents)
        });
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let entry = state(s).unwrap();
        entry.lock().unwrap().phase = Phase::Connected(sender.local_addr().unwrap());
        sender
            .send_to(b"packet", receiver.local_addr().unwrap())
            .unwrap();
        let mut fd = WSAPOLLFD {
            fd: s,
            events: POLLRDNORM,
            revents: 0,
        };
        let native_result = unsafe { WSAPoll(&mut fd, 1, 2000) };
        let mut available = 0;
        let ioctl_result = ioctl(s, FIONREAD, &mut available);
        resume_tx.send(()).unwrap();
        let result = waiter.join().unwrap();
        SOCKETS.lock().unwrap().remove(&s);

        assert_eq!(native_result, 1);
        assert_eq!((ioctl_result, available), (0, 6));
        assert_eq!(result, (1, POLLRDNORM));
    }

    fn serializes_descriptor_update(
        site: u8,
        label: &'static str,
        call: impl FnOnce(SOCKET, &mut OVERLAPPED) -> i32 + Send + 'static,
    ) {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        let s = socket.into_raw_socket() as SOCKET;
        let entry = state(s).unwrap();
        let (hook_tx, hook_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        test_gate::install_for(
            site,
            s,
            Box::new(move || {
                hook_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }),
        );
        let ov = Box::into_raw(Box::new(OVERLAPPED::default()));
        let ov_addr = ov as usize;
        let caller = thread::spawn(move || call(s, unsafe { &mut *(ov_addr as *mut OVERLAPPED) }));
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
        let rc = caller.join().unwrap();
        let close_result = match early_close {
            Some(rc) => Some(rc),
            None => closed_rx.recv_timeout(Duration::from_secs(2)).ok(),
        };
        closer.join().unwrap();
        drop(unsafe { Box::from_raw(ov) });

        assert!(lock_held, "{label}: update ran without SOCKETS lock");
        assert!(
            early_close.is_none(),
            "{label}: close interleaved between OS call and state update"
        );
        assert_eq!(rc, 0, "{label}: call failed with {}", unsafe {
            WSAGetLastError()
        });
        assert_eq!(close_result, Some(0), "{label}: close failed");
        let st = entry.lock().unwrap();
        assert!(st.nonblocking, "{label}: mode was not saved");
        assert!(st.closed, "{label}: old socket was not marked closed");
    }

    #[test]
    fn ioctl_state_update_serializes_close() {
        serializes_descriptor_update(test_gate::READY_IOCTL, "ioctlsocket", |s, _ov| {
            let mut value = 1u32;
            ioctl(s, FIONBIO, &mut value)
        });
    }

    #[test]
    fn wsa_ioctl_state_update_serializes_close() {
        serializes_descriptor_update(test_gate::WSA_IOCTL, "WSAIoctl", |s, ov| {
            let value = 1u32;
            let mut returned = 0u32;
            wsa_ioctl(
                s,
                FIONBIO as u32,
                (&value as *const u32).cast(),
                size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut returned,
                ov as *mut OVERLAPPED,
                None,
            )
        });
    }
}
