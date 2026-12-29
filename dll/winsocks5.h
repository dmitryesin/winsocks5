// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

#pragma once

#include <winsock2.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Call after WSAStartup and outside DllMain. Returns zero or a Winsock error.
__declspec(dllimport) int WINAPI winsocks5_init(void);

// Both connect functions return INVALID_SOCKET on failure. The caller must
// close a successful result with closesocket. Use a nonzero timeout in ms.
// The two SOCKADDR pointers must refer to readable IPv4 or IPv6 structures.
__declspec(dllimport) SOCKET WINAPI winsocks5_connect(
    const SOCKADDR *proxy, int proxy_len, const SOCKADDR *target,
    int target_len, uint32_t timeout_ms);

// Pass addresses and ports in host byte order (127.0.0.1 is 0x7f000001).
__declspec(dllimport) SOCKET WINAPI winsocks5_connect_ipv4(
    uint32_t proxy_ipv4, uint16_t proxy_port, uint32_t target_ipv4,
    uint16_t target_port, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
