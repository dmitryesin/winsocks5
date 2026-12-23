#pragma once

#include <winsock2.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

__declspec(dllimport) int WINAPI winsock_socks5_router_install_ipv4(
    uint32_t proxy_ipv4, uint16_t proxy_port, uint32_t timeout_ms);

__declspec(dllimport) SOCKET WINAPI winsock_socks5_router_connect_ipv4(
    uint32_t proxy_ipv4, uint16_t proxy_port, uint32_t target_ipv4,
    uint16_t target_port, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
