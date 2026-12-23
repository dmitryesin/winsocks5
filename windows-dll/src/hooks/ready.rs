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
    if cmd == FIONBIO
        && !arg.is_null()
        && let Some(entry) = lookup(s)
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
    if rc == 0 && cmd == FIONBIO {
        state(s).lock().unwrap().nonblocking = unsafe { *arg != 0 };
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
    if cmd == FIONBIO as u32 && size >= 4 && !input.is_null() && ov.is_null() {
        let mut value = unsafe { input.cast::<u32>().read_unaligned() };
        let rc = ioctl(s, FIONBIO, &mut value);
        if rc == 0 && !count.is_null() {
            unsafe { *count = 0 }
        }
        return rc;
    }
    let rc = unsafe { WSAIoctl(s, cmd, input, size, out, len, count, ov, cb) };
    if rc == 0 && cmd == FIONBIO as u32 && size >= 4 && !input.is_null() {
        state(s).lock().unwrap().nonblocking = unsafe { input.cast::<u32>().read_unaligned() } != 0;
    }
    rc
}

fn subscribe(s: SOCKET, what: Notification, mask: i32) -> i32 {
    let entry = state(s);
    let mut st = entry.lock().unwrap();
    if !matches!(st.phase, Phase::Pending) && what.apply(s) != 0 {
        return SOCKET_ERROR;
    }
    st.events = 0;
    st.notification = if mask == 0 { Notification::None } else { what };
    if mask != 0 {
        st.nonblocking = true;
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
    if !input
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
                    _ => active.push(s),
                }
            }
            any |= !active.is_empty();
            fill(set, &active);
        }
        let mut count = 0;
        if any {
            let mut left = TIMEVAL::default();
            let timeout = if pending || !errors.is_empty() {
                &zero as *const _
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
        if !errors.is_empty() {
            count += errors.len() as i32;
            errors.extend(members(x));
            fill(x, &errors);
        }
        if count != 0 || (!pending && any) || !pause(start, limit) {
            return count;
        }
    }
}
pub(super) fn writable(s: SOCKET, session: &Arc<udp::Session>) {
    if let Some(entry) = lookup(s) {
        let mut st = entry.lock().unwrap();
        if !Arc::ptr_eq(&st.udp, session) {
            return;
        }
        match st.notification {
            Notification::Event(h, mask) if mask & FD_WRITE as i32 != 0 => {
                st.events |= FD_WRITE as i32;
                unsafe { WSASetEvent(h) };
            }
            Notification::Window(h, msg, mask) if mask & FD_WRITE as i32 != 0 => {
                unsafe { PostMessageW(h as _, msg, s, FD_WRITE as _) };
            }
            _ => {}
        }
    }
}
