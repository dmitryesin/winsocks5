mod common;
use minhook::{MH_STATUS, MinHook};
use std::{ffi::c_void, net::TcpListener};
use windows_sys::Win32::Networking::WinSock::{WSAConnect, connect};

unsafe extern "system" fn unused_detour() {}

#[test]
fn partial_installation_removes_created_hooks() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let first = connect as *mut c_void;
    let conflict = WSAConnect as *mut c_void;
    // Occupy the second target, forcing failure after the first hook was created.
    unsafe {
        MinHook::create_hook(conflict, unused_detour as *mut c_void).unwrap();
    }
    common::configure(listener.local_addr().unwrap().port(), 1);
    let result = winsocks5_windows::winsocks5_install_from_env();
    assert_ne!(result, 0, "failure injection did not work");
    let removal = unsafe { MinHook::remove_hook(first) };
    unsafe {
        MinHook::remove_hook(conflict).unwrap();
    }
    assert_eq!(
        removal,
        Err(MH_STATUS::MH_ERROR_NOT_CREATED),
        "failed installation left the first hook registered"
    );
}
