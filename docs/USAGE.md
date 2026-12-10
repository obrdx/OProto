# OProto Usage Guide

`github.com/obrdx/OProto` is the standalone open-source Go implementation and bare-core CLI for the **OProto v1** transport protocol (GPL-3.0-or-later).

See [PROTOCOL.md](./PROTOCOL.md) for the wire protocol specification.

---

## Highlights

- **Complete OProto v1 Protocol Core**:
  - Native PSK TCP with salted stealth peer tags (no static plaintext handle), 0-extra-RTT ephemeral X25519 PFS, anti-active-probing silent drain, active PING/PONG keepalive, graceful `GOAWAY` drain, lock-free connection pooling (`max_links` 1–32, default 8; 256 flows/link; up to 64 MiB flow-control windows), and logical clock injection (`SetTimeFunc`).
  - Attached Native UDP (`udp: "auto"` / `"native"`) with QUIC-ready MTU probing (`1260 B` / `1232 B`), 0 ms exponential-backoff UoT fallback, seamless mid-flow UoT failover, dedicated UoT TCP carrier isolation, and `quic_mode` (`allow` / `reject_on_uot` / `reject`).
  - Mutually authenticated TLS 1.3 QUIC (`transport: "quic"`) and Dual QUIC-to-TCP automatic failover (`transport: "auto"`).
  - True **Full Cone NAT (NAT 1)** via compact `PacketAddr` (`OPEN` flag `0x01`) across Native UDP, UoT, and QUIC.
  - Dynamic record sizing (`4 KiB -> 65400 B`), optional bounded padding/pacing traffic shaping, and `memory_profile` scaling (`normal` / `low` / `minimal`).
- **Bare-Core Client with SOCKS5 + Cross-OS System Proxy**:
  - Running `oproto client` (or `oproto-client`) starts a high-performance local **SOCKS5 (TCP + RFC 1928 Full Cone UDP) + HTTP/HTTPS Mixed proxy** (default `127.0.0.1:1080`, or pure SOCKS5 via `-proxy-mode socks5`) and **automatically configures the OS system proxy** on startup, snapshotting your previous OS settings and restoring them cleanly on exit (`Ctrl+C`, `SIGTERM`, `SIGHUP`, or closing the Windows console window).
  - **Cross-OS Compatibility**:
    - **macOS**: Uses `networksetup` on active network services (default-route interface + active Ethernet/Wi-Fi services, skipping disabled/virtual services); configures SOCKS5 + HTTP/HTTPS (or SOCKS5-only) and bypass domains, and restores exact prior values on exit.
    - **Windows**: Uses `wininet.dll` (`InternetSetOptionW` + live refresh notifications) with HKCU `Internet Settings` snapshot/restore and a `SetConsoleCtrlHandler` hook so clicking the terminal `X` button still restores the system proxy.
    - **Linux & BSD**: Supports **GNOME / Cinnamon / MATE / Budgie** (`gsettings`, compatible with both GNOME 42+ and older schemas) and **KDE Plasma 5 & 6** (`kwriteconfig6` / `kwriteconfig5` + KIO D-Bus reload), with safe `SUDO_USER` privilege drop. On headless servers or unsupported WMs, prints copy-pasteable `ALL_PROXY` / `HTTP_PROXY` shell exports and keeps serving the local proxy without failing.
- **High-Performance Zero-Copy Relay & Essential Features**:
  - Zero-copy `net.Conn <-> TCPFlow` relay (`writev(2)` batch drain + in-place AES-GCM sealing) and high-PPS batch Full Cone UDP relay.
  - Client-side basic routing (`routing.bypass_private`, `routing.direct`, `routing.block`) across TCP and Full Cone UDP.
  - Built-in config checker (`-check`), live tunnel connectivity & RTT self-test (`-test`), multi-stream throughput benchmark (`-bench-target`), Share URI inspector/encoder (`oproto uri`), standalone system proxy CLI (`oproto sysproxy`), server `SIGHUP` zero-downtime peer hot-reload (Unix), and loopback `/stats` + `/healthz` endpoints.

---

## Build

Requires Go `1.26+` (zero CGO required).

```bash
# Build unified bare-core binary (recommended)
go build -o ./bin/oproto ./cmd/oproto

# Or build dedicated role binaries
go build -o ./bin/oproto-client ./cmd/oproto-client
go build -o ./bin/oproto-server ./cmd/oproto-server
go build -o ./bin/oproto-keygen ./cmd/oproto-keygen
```

Cross-compile examples:

```bash
GOOS=linux   GOARCH=amd64 go build -o ./bin/oproto-linux-amd64   ./cmd/oproto
GOOS=linux   GOARCH=arm64 go build -o ./bin/oproto-linux-arm64   ./cmd/oproto
GOOS=darwin  GOARCH=arm64 go build -o ./bin/oproto-darwin-arm64  ./cmd/oproto
GOOS=windows GOARCH=amd64 go build -o ./bin/oproto-windows-amd64.exe ./cmd/oproto
```

---

## Quick Start

### 1. Generate Credentials & Configs

Generate a 98-character PSK credential, `oproto://` Share URI, and ready-to-run `server.json` + `client.json` (add `-mtls` to also generate CA/server/client certificates for QUIC / Dual `auto` mode):

```bash
./bin/oproto keygen -server <YOUR_SERVER_IP>:9443 -out-dir ./oproto-run
```

### 2. Start the Server

```bash
./bin/oproto server -c ./oproto-run/server.json
```

Quick one-liner server (without a config file):

```bash
./bin/oproto server -listen 0.0.0.0:9443 -cred "<98-char-cred>" -native-udp
```

On Unix, reload `tcp_peers` live without dropping surviving sessions:

```bash
kill -HUP <server-pid>
```

### 3. Run the Bare-Core Client (SOCKS5 + Auto System Proxy)

```bash
./bin/oproto client -c ./oproto-run/client.json
```

Or connect directly from a Share URI or raw credential:

```bash
./bin/oproto client -share-uri "oproto://op1-aes128gcm:<98-char-cred>@<YOUR_SERVER_IP>:9443/?udp=auto#MyNode"
./bin/oproto client -server <YOUR_SERVER_IP>:9443 -cred "<98-char-cred>"
```

By default, running `oproto client`:
1. Listens on `127.0.0.1:1080` serving **SOCKS5 (TCP + Full Cone UDP)** and **HTTP/HTTPS proxy** on the same port.
2. Automatically sets the OS system proxy (`system_proxy: true`, `system_proxy_mode: "auto"`).
3. Restores the exact previous OS system proxy configuration when you press `Ctrl+C` (or close the console window on Windows).

### Common Bare-Core Options

```bash
# Expose pure SOCKS5 only and set strictly the OS SOCKS5 proxy setting
./bin/oproto client -c ./oproto-run/client.json -proxy-mode socks5 -system-proxy-mode socks5

# Run SOCKS5/HTTP proxy WITHOUT modifying the OS system proxy
./bin/oproto client -c ./oproto-run/client.json -system-proxy=false

# Bypass private/LAN targets directly (direct TCP + direct Full Cone UDP)
./bin/oproto client -c ./oproto-run/client.json -bypass-private

# Validate config without opening sockets or modifying system proxy
./bin/oproto client -c ./oproto-run/client.json -check
./bin/oproto server -c ./oproto-run/server.json -check

# Run an end-to-end tunnel connectivity & RTT check
./bin/oproto client -c ./oproto-run/client.json -test
./bin/oproto client -c ./oproto-run/client.json -test -test-url https://cp.cloudflare.com/generate_204

# Inspect or manually reset OS system proxy (e.g. after SIGKILL)
./bin/oproto sysproxy status
./bin/oproto sysproxy off
./bin/oproto sysproxy on -listen 127.0.0.1:1080 -mode socks5

# Inspect or encode Share URIs (secret redacted by default)
./bin/oproto uri parse "oproto://op1-aes128gcm:...@example.com:9443/#Node"
./bin/oproto uri encode -server example.com:9443 -cred "<98-char-cred>" -udp auto -name Node
```

---

## Configuration Reference

Complete example files live under [`examples/`](../examples):
- [`examples/client.tcp.json`](../examples/client.tcp.json) — Native PSK TCP + Native UDP/UoT client
- [`examples/server.tcp.json`](../examples/server.tcp.json) — Native PSK TCP + Native UDP server
- [`examples/client.auto.json`](../examples/client.auto.json) — Dual QUIC (mTLS) + Native TCP failover client
- [`examples/server.auto.json`](../examples/server.auto.json) — Dual QUIC + Native TCP server

### Key Client Fields (`client.json`)

| Field | Default | Description |
| :--- | :--- | :--- |
| `transport` | `"tcp"` | `"tcp"`, `"quic"`, or `"auto"` (QUIC preferred with TCP+UoT failover) |
| `share_uri` | `""` | Optional `oproto://` Share URI (auto-fills server, credential/mTLS ref, mux, udp, udp_port) |
| `server` | required | Server `host:port` |
| `credential` | `""` | 98-character PSK credential (for `tcp` and `auto`) |
| `listen` | `"127.0.0.1:1080"` | Local SOCKS5/Mixed proxy listen address |
| `proxy_mode` | `"mixed"` | `"mixed"` (SOCKS5 + HTTP), `"socks5"` (pure SOCKS5), or `"http"` |
| `system_proxy` | `true` | Automatically configure OS system proxy while running and restore on exit |
| `system_proxy_mode` | `"auto"` | `"auto"` (SOCKS5 + HTTP/HTTPS), `"socks5"` (SOCKS5 only), or `"http"` |
| `system_proxy_bypass` | LAN/loopback | Custom bypass domains/CIDRs for OS system proxy |
| `routing` | `null` | Client-side rules: `{"bypass_private": true, "direct": ["*.cn:*"], "block": ["ads.example:*"]}` |
| `mux` / `max_links` | `"auto"` / `8` | Multiplexing mode (`auto`/`on`/`off`) and TCP link pool size (`1..32`) |
| `udp` / `udp_port` | `"auto"` / `0` | UDP carrier (`auto`/`native`/`uot`/`off`) and optional alternate server UDP port |
| `quic_mode` | `"allow"` | Proxied UDP/443 policy: `"allow"`, `"reject_on_uot"`, or `"reject"` |
| `memory_profile` | `"normal"` | Flow/link window profile: `"normal"`, `"low"`, or `"minimal"` |
| `stats_listen` | `""` | Loopback HTTP diagnostics endpoint exposing `GET /stats` and `GET /healthz` |
| `forwards` | `[]` | Direct local TCP/UDP port forwarders: `[{"listen":"127.0.0.1:8080","target":"1.2.3.4:80","udp":false}]` |

---

## Testing & Benchmarks

```bash
go vet ./...
go test -race ./...
go test -bench=BenchmarkDemo -benchmem -run=^$ ./internal/proxy
```

Live multi-stream TCP throughput benchmark against a TCP echo/sink endpoint:

```bash
./bin/oproto client -c ./oproto-run/client.json -bench-target 127.0.0.1:5001 -bench-bytes 268435456 -bench-streams 4
```

---

## Go Library Usage

Import `github.com/obrdx/OProto/pkg/oproto` directly in Go applications to embed OProto Native TCP, Native UDP, QUIC, or Dual transports (`NewTCPClient`, `ServeTCPWithOptions`, `NewClient`, `NewServer`, `NewDualClient`, `ParseShareURI`, `SetTimeFunc`, `SetMemoryProfile`).

---

## License

Licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](../LICENSE).
