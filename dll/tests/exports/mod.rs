use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::{
    Networking::WinSock::SOCKADDR,
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};

type Init = extern "system" fn() -> i32;
type Connect = unsafe extern "system" fn(*const SOCKADDR, i32, *const SOCKADDR, i32, u32) -> usize;
type ConnectIpv4 = extern "system" fn(u32, u16, u32, u16, u32) -> usize;
type Proc = unsafe extern "system" fn() -> isize;

pub fn load() -> (Init, Connect, ConnectIpv4) {
    let Some(path) = std::env::var_os("WINSOCKS5_TEST_DLL") else {
        return (
            winsocks5::winsocks5_init,
            winsocks5::winsocks5_connect,
            winsocks5::winsocks5_connect_ipv4,
        );
    };
    let wide: Vec<_> = path.encode_wide().chain([0]).collect();
    // Keep the module loaded for the entire test process. The signatures
    // below match the three exports in winsocks5.h.
    unsafe {
        let dll = LoadLibraryW(wide.as_ptr());
        assert!(
            !dll.is_null(),
            "cannot load {path:?}: {}",
            std::io::Error::last_os_error()
        );
        let symbol = |name: &std::ffi::CStr| {
            GetProcAddress(dll, name.as_ptr().cast())
                .unwrap_or_else(|| panic!("missing {name:?} in {path:?}"))
        };
        (
            std::mem::transmute::<Proc, Init>(symbol(c"winsocks5_init")),
            std::mem::transmute::<Proc, Connect>(symbol(c"winsocks5_connect")),
            std::mem::transmute::<Proc, ConnectIpv4>(symbol(c"winsocks5_connect_ipv4")),
        )
    }
}
