// Each integration test runs in a separate process. Windows supports concurrent
// reads of the process environment while the test updates these variables.
pub fn configure(port: u16, timeout_seconds: u32) {
    unsafe {
        std::env::set_var("SOCKS5_PROXY_ADDRESS", "127.0.0.1");
        std::env::set_var("SOCKS5_PROXY_PORT", port.to_string());
        std::env::set_var("SOCKS5_PROXY_TIMEOUT", timeout_seconds.to_string());
        std::env::remove_var("SOCKS5_PROXY_LOGIN");
        std::env::remove_var("SOCKS5_PROXY_PASSWORD");
    }
}
