use std::net::SocketAddr;

// Each integration test runs in a separate process. Windows supports concurrent
// reads of the process environment while the test updates these variables.
pub fn configure(proxy: SocketAddr, timeout_seconds: u32) {
    unsafe {
        std::env::set_var("SOCKS5_PROXY_ADDRESS", proxy.ip().to_string());
        std::env::set_var("SOCKS5_PROXY_PORT", proxy.port().to_string());
        std::env::set_var("SOCKS5_PROXY_TIMEOUT", timeout_seconds.to_string());
        std::env::set_var("SOCKS5_PROXY_DNS", "1");
        std::env::remove_var("SOCKS5_PROXY_IPV6");
        std::env::remove_var("SOCKS5_PROXY_IPV4");
        std::env::remove_var("SOCKS5_PROXY_BYPASS");
        std::env::remove_var("SOCKS5_PROXY_TCP");
        std::env::remove_var("SOCKS5_PROXY_UDP");
        std::env::remove_var("SOCKS5_PROXY_LAN");
        std::env::remove_var("SOCKS5_PROXY_DNS_ADDRESS");
        std::env::remove_var("SOCKS5_PROXY_LOGIN");
        std::env::remove_var("SOCKS5_PROXY_PASSWORD");
    }
}
