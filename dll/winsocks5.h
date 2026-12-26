// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

#pragma once

#include <winsock2.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

__declspec(dllimport) int WINAPI winsocks5_install_from_env(void);

__declspec(dllimport) SOCKET WINAPI winsocks5_connect(
    const SOCKADDR *proxy, int proxy_len, const SOCKADDR *target,
    int target_len, uint32_t timeout_ms);

__declspec(dllimport) SOCKET WINAPI winsocks5_connect_ipv4(
    uint32_t proxy_ipv4, uint16_t proxy_port, uint32_t target_ipv4,
    uint16_t target_port, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif
