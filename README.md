<div align="center">

# OProto

Multiplexed proxy transport protocol and standalone Go core for TCP and Full Cone NAT UDP.

**English** · [简体中文](README.zh-CN.md)

<p>
  <a href="https://github.com/obrdx/OProto/releases"><img src="https://img.shields.io/github/v/release/obrdx/OProto?include_prereleases&style=flat-square&logo=github&label=Release&color=2563eb" alt="Release"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/obrdx/OProto?style=flat-square&logo=go&logoColor=white&color=00ADD8" alt="Go">
  <img src="https://img.shields.io/badge/Protocol-v1-0ea5e9?style=flat-square" alt="Protocol v1">
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20FreeBSD-1e293b?style=flat-square&logo=linux&logoColor=white" alt="Platform">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/obrdx/OProto?style=flat-square&logo=gnu&logoColor=white&label=License&color=16a34a" alt="License"></a>
</p>

<p>
  <a href="docs/PROTOCOL.md"><img src="https://img.shields.io/badge/Spec-PROTOCOL.md-0ea5e9?style=flat-square&logo=readthedocs&logoColor=white" alt="Protocol Spec"></a>
  <a href="docs/USAGE.md"><img src="https://img.shields.io/badge/Usage-USAGE.md-0ea5e9?style=flat-square&logo=readthedocs&logoColor=white" alt="Usage Guide"></a>
  <a href="https://github.com/obrdx/oboard"><img src="https://img.shields.io/badge/Panel-obrdx%2Foboard-6366f1?style=flat-square&logo=github&logoColor=white" alt="OBoard"></a>
  <a href="https://github.com/obrdx/oboard-agent"><img src="https://img.shields.io/badge/Agent-obrdx%2Foboard--agent-6366f1?style=flat-square&logo=github&logoColor=white" alt="oboard-agent"></a>
</p>

</div>

OProto is the transport protocol used by [OBoard](https://github.com/obrdx/oboard) and [oboard-agent](https://github.com/obrdx/oboard-agent) (`oboard-sb`), maintained here as a standalone Go library and single-binary CLI (`oproto`). It handles multiplexed TCP and Full Cone NAT UDP over native PSK TCP, attached native UDP, mTLS QUIC, or automatic QUIC-to-TCP failover.

## Features

- **Salted PSK handshake with X25519 PFS**: `ClientHello` authenticates peers with a per-connection random salt and keyed BLAKE3 tag, leaving no static plaintext identifier on the wire. Ephemeral X25519 key exchange runs inside the handshake with zero extra RTT, and invalid probes are silently drained before closing.
- **Native UDP and automatic UoT fallback**: TCP links can attach an authenticated native UDP carrier on the same port with QUIC-sized MTU probing (`1260 B` / `1232 B`). When UDP is blocked or oversized, flows switch to UDP-over-TCP (UoT) on an isolated carrier link with backoff recovery, plus optional `quic_mode` (`allow` / `reject_on_uot` / `reject`).
- **Full Cone NAT (NAT 1)**: Compact `PacketAddr` framing (`OPEN` flag `0x01`) carries per-packet addresses across native UDP, UoT, and QUIC, preserving Endpoint-Independent Mapping and Filtering on one server UDP socket.
- **High-throughput multiplexing**: Lock-free link pooling (`max_links` 1–32, 256 flows per link, up to 64 MiB link window), dynamic AES-128-GCM record sizing (`4 KiB` to `65400 B`), in-place sealing, `writev` batch writes, and optional bounded padding/pacing.
- **Dual QUIC/TCP transport and strict policy checks**: Supports mTLS TLS 1.3 QUIC with unidirectional stream fallback for large datagrams and `transport=auto` failover to TCP. Every stream and packet destination is checked against allow/deny rules and private-IP guards; TCP peers hot-reload via `SIGHUP` on Unix.
- **Standalone bare-core client with system proxy**: `oproto client` starts a local SOCKS5 (TCP + Full Cone UDP) and HTTP proxy on `127.0.0.1:1080`, configures the OS system proxy automatically (macOS, Windows, Linux GNOME/KDE), and restores previous settings on exit. Includes basic `direct` / `block` / `bypass_private` routing, `-check`, `-test`, and loopback `/stats`.

## Support Matrix

| Category | Supported |
| :--- | :--- |
| **Transports** | Native PSK TCP (+ attached Native UDP / UoT) · TLS 1.3 mTLS QUIC · Dual `auto` (QUIC with TCP+UoT failover) |
| **UDP & NAT** | Full Cone NAT (NAT 1) · `auto` / `native` / `uot` / `off` · `quic_mode` (`allow` / `reject_on_uot` / `reject`) |
| **Local Proxy & System Proxy** | Mixed SOCKS5 + HTTP or pure SOCKS5 · Automatic snapshot/restore on macOS (`networksetup`), Windows (WinINET + console close hook), Linux/BSD (GNOME `gsettings`, KDE Plasma 5/6) |
| **Platforms** | macOS (`amd64` / `arm64`) · Windows (`amd64` / `arm64`) · Linux (`amd64` / `arm64`) · FreeBSD (`amd64`) |

## Quick Start

Generate a 98-character PSK credential, `oproto://` share URI, and ready-to-run configs (add `-mtls` for QUIC / `auto` mode):

```sh
oproto keygen -server <server-ip>:9443 -out-dir ./oproto-run
```

Start the server:

```sh
oproto server -c ./oproto-run/server.json
```

Start the bare-core client (exposes SOCKS5 + HTTP on `127.0.0.1:1080` and sets the OS system proxy; press `Ctrl+C` to stop and restore):

```sh
oproto client -c ./oproto-run/client.json
```

Common commands:

```sh
oproto client -share-uri "oproto://op1-aes128gcm:<cred>@<server-ip>:9443/#Node"
oproto client -c ./oproto-run/client.json -proxy-mode socks5 -system-proxy-mode socks5
oproto client -c ./oproto-run/client.json -system-proxy=false
oproto client -c ./oproto-run/client.json -test
oproto sysproxy status
oproto sysproxy off
```

## Build from Source

Requires Go 1.26 or later (`CGO_ENABLED=0`):

```sh
go build -o ./bin/oproto ./cmd/oproto
go test -race ./...
```

Dedicated role binaries (`cmd/oproto-client`, `cmd/oproto-server`, `cmd/oproto-keygen`) can be built individually or via `make build-all`.

## Documentation

- [docs/PROTOCOL.md](docs/PROTOCOL.md) — Wire format, handshakes, record framing, Full Cone `PacketAddr`, and Share URI specification
- [docs/USAGE.md](docs/USAGE.md) — Full CLI flags, JSON configuration reference, routing, benchmarks, and Go library usage (`github.com/obrdx/OProto/pkg/oproto`)

## License

Copyright 2026 OBoard contributors.

`OProto` is released under the [GNU GPL v3](LICENSE).
