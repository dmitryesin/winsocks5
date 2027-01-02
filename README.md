<div align="center">

# Winsocks5

**A SOCKS5 client and Winsock interception library for Windows**

<em>Connect through a SOCKS5 proxy from Rust, or route supported Winsock calls in a Windows process through the same protocol.</em>

</div>

---

## About

Winsocks5 consists of a Rust SOCKS5 client and a Windows DLL that intercepts supported Winsock calls in the current process. The client implements TCP CONNECT and UDP ASSOCIATE; the DLL adapts those operations for applications that explicitly enable its hooks.

| Component | Role | Stack |
| --- | --- | --- |
| **winsocks5-core** | SOCKS5 negotiation, authentication, and UDP datagram encoding | Rust standard library |
| **winsocks5** | Winsock interception and a C-compatible DLL interface | Rust, MinHook, socket2, Windows API |

The project is experimental. The DLL handles a subset of Winsock APIs and should not be treated as a guarantee that every connection in a process goes through the proxy.

## Features

- **TCP and UDP** — SOCKS5 CONNECT and UDP ASSOCIATE, including username/password authentication.
- **Destination addresses** — IPv4, IPv6, and ASCII domain names in the Rust client.
- **Proxy addresses** — IPv4 and IPv6 in the Rust client and Windows DLL.
- **Winsock interception** — supported TCP and UDP calls can use a proxy after explicit initialization in the current process.
- **Asynchronous operations** — supported nonblocking calls, overlapped UDP and `ConnectEx`, events, completion routines, and IOCP.
- **C-compatible interface** — initialize the DLL from an application or open a TCP connection through the exported function.

## Architecture

```text
Application (Rust) ──> winsocks5-core ──> SOCKS5 proxy ──> destination

Windows application ──> Winsock hooks ──> winsocks5-core ──> SOCKS5 proxy
                              │
                              └──> direct connection for excluded addresses
```

The DLL only affects the process that initializes it. Loading the DLL alone does not install hooks. Loopback, unspecified addresses, and the proxy address itself are excluded from proxy routing.

### Interfaces

| Interface | Purpose |
| --- | --- |
| `Socks5Client::connect` | Open a TCP connection through the proxy. |
| `Socks5Client::negotiate_connected` / `negotiate_transport` | Negotiate SOCKS5 on an existing connected stream or transport. |
| `Socks5Client::associate_udp` | Create a UDP association and keep its control connection alive. |
| `udp_relay`, `encode_udp`, `decode_udp` | Work with a relay and SOCKS5 UDP datagrams using an existing socket. |
| `winsocks5_init` | Install Winsock hooks using environment configuration. |
| `winsocks5_connect` | Open a TCP connection without SOCKS5 authentication using IPv4 or IPv6 Winsock addresses for the proxy and destination. Each address is passed with its length. |
| `winsocks5_connect_ipv4` | Open a TCP connection using the original IPv4-only ABI. |

When using `decode_udp` with an existing socket, verify the sender is the expected relay before decoding the datagram.

## Quick Start

### Requirements

- Rust and Cargo with support for edition 2024.
- For the DLL: Windows x64, the Rust MSVC toolchain, Visual Studio Build Tools, and the Windows SDK with the resource compiler (`rc.exe`).
- A SOCKS5 proxy. UDP requires a proxy that supports UDP ASSOCIATE.

### Build and test

From the project root, build and test the core library:

```powershell
cargo build --locked
cargo test --locked
```

Build and test the Windows DLL separately:

```powershell
cd dll
cargo build --release --locked
cargo test --locked
```

The release DLL is generated at `dll/target/release/winsocks5.dll` relative to the project root.

### Enable Winsock interception

Set the proxy configuration in the application's environment before it starts. For example, with the default proxy address and port:

```powershell
$env:SOCKS5_PROXY_ADDRESS = "127.0.0.1"
$env:SOCKS5_PROXY_PORT = "12334"
$env:SOCKS5_PROXY_TIMEOUT = "30"
```

Link the application against `dll/target/release/winsocks5.dll.lib`, place the DLL alongside the application, and include [`winsocks5.h`](dll/winsocks5.h). After `WSAStartup`, call the initialization function outside `DllMain`, before creating network sockets or starting network threads:

```cpp
#include "winsocks5.h"

int start_network() {
    WSADATA data{};
    int error = WSAStartup(MAKEWORD(2, 2), &data);
    if (error != 0) return error;

    error = winsocks5_init();
    if (error != 0) WSACleanup();
    return error;
}
```

A return value of `0` indicates success; otherwise the function returns a Winsock error code. Close sockets with `closesocket` and call `WSACleanup` when finished. Hooks remain installed for the life of the process; changing the proxy requires a restart.

### Configuration

| Environment variable | Description | Default |
| --- | --- | --- |
| `SOCKS5_PROXY_ADDRESS` | IPv4 or IPv6 literal. Use an unbracketed IPv6 address such as `::1` or `fe80::1%12`. | `127.0.0.1` |
| `SOCKS5_PROXY_PORT` | Proxy port, from 1 to 65535. | `12334` |
| `SOCKS5_PROXY_LOGIN` | Username for SOCKS5 authentication. | Unset |
| `SOCKS5_PROXY_PASSWORD` | Password for SOCKS5 authentication. | Unset |
| `SOCKS5_PROXY_TIMEOUT` | Positive timeout in seconds, up to 4,294,967. | `30` |
| `SOCKS5_PROXY_TCP` | Intercepted TCP connections, including `ConnectEx`. `0` direct, `1` normal proxy rules, `2` block with `WSAEACCES`. | `1` |
| `SOCKS5_PROXY_UDP` | Intercepted UDP connections and datagrams. `0` direct, `1` normal proxy rules, `2` block with `WSAEACCES`. | `1` |
| `SOCKS5_PROXY_IPV4` | Intercepted TCP and UDP to IPv4 destinations, including IPv4-mapped IPv6 addresses. `0` direct, `1` normal routing rules, `2` block with `WSAEAFNOSUPPORT`. Invalid values return `WSAEINVAL`. | `1` |
| `SOCKS5_PROXY_IPV6` | Intercepted TCP and UDP to IPv6 destinations. `0` uses Winsock directly, `1` applies normal proxy and DNS rules, `2` rejects the operation immediately with `WSAEAFNOSUPPORT`. Other values fail initialization with `WSAEINVAL`. | `2` |
| `SOCKS5_PROXY_DNS` | Set to `1` to apply normal proxy routing rules to intercepted TCP and UDP traffic on destination port 53. `0` selects direct delivery unless blocked by the address family, transport or LAN policy. | `0` |
| `SOCKS5_PROXY_DNS_ADDRESS` | Optional resolver IP for proxied TCP and UDP port 53 when `SOCKS5_PROXY_DNS=1`. Enter a single IPv4 or IPv6 literal without brackets, port or zone. Invalid values return `WSAEINVAL` even when DNS proxying is disabled. | Unset |
| `SOCKS5_PROXY_LAN` | Private and link-local destinations. `0` direct, `1` normal routing rules, `2` block with `WSAEACCES`. Other values fail initialization with `WSAEINVAL`. | `1` |
| `SOCKS5_PROXY_BYPASS` | Comma-separated IPv4 and IPv6 addresses or CIDR networks for direct TCP and UDP on all ports. | Empty |

Set both login and password to enable authentication; each must contain 1–255 UTF-8 bytes. If both are unset or empty, authentication is disabled. Credentials remain in the process memory for its lifetime.

## Testing

The two crates have separate manifests and lockfiles. On Windows, run `.\scripts\check.ps1` from the project root to check formatting, run Clippy with warnings treated as errors for all targets, and run both test suites.

The core and DLL tests use local test servers. The DLL suite covers TCP, UDP, authentication, overlapped operations, cancellation, socket lifecycle, and process exit. To test the three exports in a release DLL explicitly, run the following commands from `dll`.

```powershell
cargo build --release --locked
$env:WINSOCKS5_TEST_DLL = (Resolve-Path .\target\release\winsocks5.dll).Path
try {
    cargo test --release --locked --test winsock --test ipv6 --test dns_address --test auth_config -- --nocapture
} finally {
    Remove-Item Env:WINSOCKS5_TEST_DLL
}
```

An optional test also exercises TCP and UDP through a user-supplied local SOCKS5 proxy. Run it from `dll` with `WINSOCKS5_REAL_PROXY` set to the proxy address and port:

```powershell
cargo test --locked --test real_proxy -- --ignored --exact tcp_and_udp_through_real_proxy --nocapture
```

The external-proxy test has passed with one local proxy without authentication. Short load tests have also been run; long-running behavior and compatibility across proxy implementations remain to be verified.

## Limitations

- SOCKS5 does not encrypt traffic or credentials. Destination domain names supplied to the core are sent to the proxy, while DNS resolution performed by an application or for a UDP relay domain remains local.
- With interception enabled, the application socket must be able to reach the TCP proxy or the UDP relay. An IPv6-only socket requires an IPv6 endpoint. A dual-stack socket can use an IPv4 endpoint through an IPv4-mapped address. Incompatible families return `WSAEAFNOSUPPORT`.
- UDP interception includes the `WSASendMsg` export and the `WSASendMsg` and `WSARecvMsg` extension entry points of the default IPv4 UDP provider. The tested IPv6 provider shares these entry points. Proxied sends with ancillary data or nonzero send flags return `WSAEOPNOTSUPP`. Intercepted UDP `WSARecvMsg` returns the sender and payload without ancillary data, including for direct packets. Keep the receive `WSAMSG` and its buffers valid until overlapped completion.
- Unhooked APIs and providers, including RIO, other provider entry points, and direct handle operations, may bypass interception. Windows Thread Pool I/O is not supported.
- SOCKS5 UDP fragmentation, domain-name senders in received UDP datagrams, and automatic reconnection are not supported.
- When the DLL detects loss of the UDP association's TCP control connection, pending and subsequent receives return `WSAECONNRESET` once available datagrams have been drained. This includes overlapped receives. For read waits, `select` reports the socket as readable and `WSAPoll` reports `POLLERR`. Connecting that UDP socket to a direct peer allows direct traffic again. Create a new socket to establish a new proxy association.
- For overlapped operations, keep buffers and `OVERLAPPED` structures alive until completion, including after cancellation or socket closure.
- Intercepted overlapped UDP has a limit of 128 operations and 2 MiB of queued packet data or receive buffer metadata per socket direction. Process-wide limits are 1,024 operations and 16 MiB. The limits include active operations. A submission rejected with `WSAENOBUFS` has no completion notification. Retry after an outstanding operation completes.
- Compatibility, error handling, process shutdown, and resource use have not been exhaustively tested. IOCP uses `NtSetIoCompletion` and needs further validation across Windows versions.

## Project Structure

```text
winsocks5/
├── src/lib.rs                  # SOCKS5 client and public API
├── src/address.rs              # SOCKS5 address validation and encoding
├── src/tcp.rs                  # Blocking and resumable SOCKS5 negotiation
├── src/udp.rs                  # UDP associations and datagram codec
├── scripts/check.ps1           # Formatting, Clippy, and tests for both crates
├── Cargo.toml                  # Core crate
├── Cargo.lock
├── dll/
│   ├── src/lib.rs              # DLL exports
│   ├── src/address.rs          # Winsock address conversion
│   ├── src/hooks/              # Configuration, installation, socket state, TCP, UDP, and completions
│   ├── tests/                  # Windows integration and lifecycle tests
│   ├── winsocks5.h             # C-compatible interface
│   ├── Cargo.toml              # Windows DLL crate
│   └── Cargo.lock
└── .gitignore
```

## Tech Stack

- **Core:** Rust · SOCKS5
- **Windows DLL:** Rust · Winsock · MinHook · socket2 · windows-sys
- **Build:** Cargo · MSVC toolchain

## License

Winsocks5 is licensed under the [GNU General Public License version 3.0 only](LICENSE).
The Windows DLL embeds a copy of this license and the [third-party notices](THIRD-PARTY-NOTICES.txt).