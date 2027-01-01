use socket2::SockAddr;
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    ptr::null_mut,
};
use windows_sys::Win32::Networking::WinSock::*;

macro_rules! extension {
    ($s:expr, $id:ident, $ty:ty) => {{
        let mut function: $ty = None;
        let mut bytes = 0;
        let rc = unsafe {
            WSAIoctl(
                $s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&$id as *const windows_sys::core::GUID).cast(),
                size_of_val(&$id) as u32,
                (&mut function as *mut $ty).cast(),
                size_of::<$ty>() as u32,
                &mut bytes,
                null_mut(),
                None,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        assert_eq!(bytes as usize, size_of::<$ty>());
        function.unwrap()
    }};
}

pub fn send_msg(
    sock: &UdpSocket,
    target: SocketAddr,
    body: &[u8],
    export: bool,
) -> io::Result<usize> {
    let s = sock.as_raw_socket() as SOCKET;
    let send = if export {
        WSASendMsg
    } else {
        self::extension!(s, WSAID_WSASENDMSG, LPFN_WSASENDMSG)
    };
    let addr = SockAddr::from(target);
    let mut buffer = WSABUF {
        buf: body.as_ptr().cast_mut(),
        len: body.len() as _,
    };
    let msg = WSAMSG {
        name: addr.as_ptr().cast_mut().cast(),
        namelen: addr.len() as _,
        lpBuffers: &mut buffer,
        dwBufferCount: 1,
        ..Default::default()
    };
    let mut n = 0;
    if unsafe { send(s, &msg, 0, &mut n, null_mut(), None) } == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(n as usize)
}

pub fn check_reply(sock: &UdpSocket, target: SocketAddr, expected: &[u8]) {
    let s = sock.as_raw_socket() as SOCKET;
    let receive = extension!(s, WSAID_WSARECVMSG, LPFN_WSARECVMSG);
    let mut data = [0; 128];
    let mut buffer = WSABUF {
        buf: data.as_mut_ptr(),
        len: data.len() as _,
    };
    let (n, source) = unsafe {
        SockAddr::try_init(|addr, len| {
            let mut msg = WSAMSG {
                name: addr.cast(),
                namelen: *len as _,
                lpBuffers: &mut buffer,
                dwBufferCount: 1,
                ..Default::default()
            };
            let mut n = 0;
            if receive(s, &mut msg, &mut n, null_mut(), None) == SOCKET_ERROR {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
            assert!(msg.namelen > 0 && msg.namelen as usize <= *len as usize);
            *len = msg.namelen as _;
            Ok(n as usize)
        })
    }
    .unwrap();
    assert_eq!((&data[..n], source.as_socket()), (expected, Some(target)));
}

pub(crate) use extension;
