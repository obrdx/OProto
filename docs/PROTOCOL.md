# OProto v1 Protocol Specification

OProto is a high-performance, multiplexed, authenticated proxy transport protocol engineered for low-latency TCP and Full Cone NAT (NAT 1) UDP forwarding across lossy or UDP-restricted networks.

This document specifies the OProto v1 wire contract implemented by `github.com/obrdx/OProto/pkg/oproto`.

---

## 1. Design Goals

- **Zero Static Plaintext Peer Identifiers**: Native TCP handshakes authenticate peers using randomized per-connection salts and keyed BLAKE3 tags — no static handle or plaintext protocol banner appears on the wire.
- **0-Extra-RTT Perfect Forward Secrecy (PFS)**: Ephemeral X25519 key agreement is embedded inside encrypted `ClientHello` / `ServerHello` payloads so traffic keys achieve forward secrecy without adding a round trip.
- **High-Throughput Multiplexing & Zero-Copy Framing**: Bounded connection pooling (`max_links` 1–32, up to 256 flows per link), credit-based flow control (up to 64 MiB link window), dynamic record sizing (`4 KiB -> 65400 B`), and in-place AES-128-GCM sealing.
- **True Full Cone NAT (NAT 1) UDP**: Compact per-packet `PacketAddr` framing (`OPEN` flag `0x01`) preserves Endpoint-Independent Mapping (EIM) and Endpoint-Independent Filtering (EIF) across Native UDP, UDP-over-TCP (UoT), and QUIC.
- **Resilient UDP & Dual Transport Failover**: Native UDP path validation with fast QUIC-friendly MTU probing (`1260 B` / `1232 B` IPv6 fallback), 0 ms degraded UoT fallback with exponential backoff, dedicated UoT TCP carrier isolation, and QUIC-to-TCP `auto` failover.
- **Strict Destination Authorization**: Every stream and datagram packet is validated against provisioned peer/route/grant policies (`targets`, `deny_targets`, `allow_private`, `expires_at`, protocol flags).

---

## 2. Cryptographic Primitives

| Primitive | Usage |
| :--- | :--- |
| **BLAKE3 (`DeriveKey`)** | Context-separated key derivation for peer tags, handshake AEAD, directional record keys, and native UDP channel keys |
| **AES-128-GCM** | Handshake encryption, TCP length & payload record sealing, and native UDP datagram sealing |
| **X25519 (ECDH)** | Ephemeral per-link forward secrecy in native TCP `ClientHello` / `ServerHello` |
| **TLS 1.3 mTLS** | Mutual authentication for QUIC transport (`ALPN = "oproto/1"`, optional URI SAN `urn:oboard:oproto:node:<server_id>`) |

---

## 3. Native TCP Transport (`transport: "tcp"`)

### 3.1 PSK Credential Format

A PSK credential encodes **73 raw bytes** using unpadded Base64URL (`98` ASCII characters):

| Offset | Length | Field |
| :--- | :--- | :--- |
| `0` | 1 B | Version (`0x01`) |
| `1` | 8 B | `Handle` (peer lookup key; never sent in plaintext) |
| `9` | 16 B | `Key` (128-bit master PSK) |
| `25` | 16 B | `ClientID` |
| `41` | 16 B | `ServerID` |
| `57` | 8 B | `Route` (`uint64`, big-endian, non-zero) |
| `65` | 8 B | `Grant` (`uint64`, big-endian, non-zero) |

### 3.2 Stealth Handshake & Ephemeral X25519 PFS

1. **ClientHello (`104` bytes)**:
   - `client_salt` (`16 B`, CSPRNG)
   - `peer_tag` (`8 B`): `BLAKE3.DeriveKey("OProto v1 peer tag", Key || Handle || client_salt)[:8]`
   - `ciphertext` (`64 B` plaintext + `16 B` AES-128-GCM tag):
     - Plaintext header (`32 B`): version (`1`), mode (`helloChallenge = 1` or `earlyRequest`), flags, Unix timestamp (`uint64`, validated within `±30 s` using the configured logical clock), ephemeral `link_id` (`16 B`)
     - Ephemeral client X25519 public key (`32 B`)
2. **Active-Probing Defense**:
   - Pre-auth reads enforce a `5 s` deadline before allocating per-link stream buffers.
   - Unrecognized `peer_tag`, invalid GCM tag, or stale timestamp triggers a bounded silent drain (randomized jitter `400 ms – 3500 ms`, capped at `32` concurrent drain slots, returning 0 bytes before closing).
3. **ServerHello (`96` bytes)**:
   - `server_salt` (`16 B`, CSPRNG)
   - `ciphertext` (`64 B` plaintext + `16 B` AES-128-GCM tag): status (`helloAccept = 0` / `helloReject = 2`), timestamp, `link_id`, ephemeral server X25519 public key (`32 B`).
4. **Pipelined Challenge Completion (1.5 RTT)**:
   - Directional record roots and the `udpRoot` secret incorporate the X25519 shared secret plus transcript binding.
   - The client pipelines `FINISH` (`0x13`), `SETTINGS` (`0x01`), and the first `OPEN` (`0x03`) immediately upon receiving `ServerHello`.

### 3.3 Record Layer & Dynamic Sizing

Every encrypted TCP record consists of:

- **Sealed Length (`18 B`)**: `2 B` payload length (`uint16` big-endian) sealed with `length` AES-128-GCM (`16 B` tag).
- **Sealed Payload (`N + 16 B`)**: `1..65400 B` of OProto frames sealed with `payload` AES-128-GCM (`16 B` tag).

Total per-record overhead is `34 B` (`26 B` front headroom including the `8 B` frame header + `16 B` rear tag), enabling single-buffer in-place encryption.

- **Dynamic Record Sizing** (enabled by default): ramps record size from `4 KiB` up to `65400 B` under sustained writes and resets after `100 ms` idle.
- **Automatic Rekey (`0x0f`)**: Rotates directional length/payload keys after `1,048,576` records, `1 GiB`, or `30 minutes`.

---

## 4. Control & Data Framing

All inner frames share an `8`-byte big-endian header:

```text
+--------+--------+------------------+------------------+
|  Kind  | Flags  |     Flow ID      |   Body Length    |
|  (1B)  |  (1B)  |      (4B)        |      (2B)        |
+--------+--------+------------------+------------------+
```

| Kind | Name | Purpose |
| :--- | :--- | :--- |
| `0x01` | `SETTINGS` | Negotiate max streams, max datagram flows, credit windows, and capabilities (`0x8001` QUIC stream activation) |
| `0x03` | `OPEN` | Open a TCP stream (`type=1, mode=0`) or UDP datagram flow (`type=2, mode=3`, flag `0x01` = Full Cone `PacketAddr`) |
| `0x04` | `OPEN_OK` | Acknowledge flow open (carries negotiated datagram payload limit for UDP) |
| `0x05` | `OPEN_ERR` | Reject flow open (`code=7` generic, `code=8` downstream UDP unsupported) |
| `0x06` | `DATA` | Stream payload chunk (TCP transport) |
| `0x07` | `DATAGRAM` | UDP-over-TCP (UoT) packet payload or QUIC datagram fallback payload |
| `0x08` | `WINDOW_UPDATE` | Per-flow and link-level receive credit replenishment |
| `0x09` | `CLOSE` | Graceful half-close / EOF |
| `0x0a` | `RESET` | Immediate flow abort |
| `0x0d` / `0x0e` | `UDP_CHALLENGE` / `UDP_RESPONSE` | Attached Native UDP channel negotiation & key rotation |
| `0x0f` | `REKEY` | Directional TCP record key rotation |
| `0x10` / `0x11` | `PING` / `PONG` | Active link keepalive and zombie half-open link detection |
| `0x12` | `GOAWAY` | Graceful link drain (finish active flows, reject new opens) |
| `0x13` | `FINISH` | Transcript-bound handshake confirmation |
| `0x14` | `PADDING` | Bounded traffic-shaping padding frame (discarded by receiver) |

---

## 5. Address Encoding & Full Cone NAT (`PacketAddr`)

Canonical wire addresses (`ATYP + ADDR + PORT`):

| `ATYP` | Format | Wire Size |
| :--- | :--- | :--- |
| `0x01` | IPv4 (`4 B`) + Port (`2 B`) | `7 B` |
| `0x03` | Length (`1 B`) + lowercase ASCII DNS name + Port (`2 B`) | `3 + len(host) B` |
| `0x04` | IPv6 (`16 B`) + Port (`2 B`) | `19 B` |

When `OPEN` carries flag `0x01` (`PacketAddr`), every datagram on that flow is prefixed with its canonical wire address (destination on uplink, real external sender on downlink). A single unbound UDP socket on the server serves the entire session, preserving RFC 4787 / RFC 5780 **Full Cone NAT (NAT 1)** (`EIM` + `EIF`) while validating every uplink destination against the peer's destination policy.

---

## 6. Attached Native UDP & UoT Fallback

When `native_udp: true` is enabled on a TCP server, the TCP control link negotiates authenticated Native UDP channels (`16 B` header + `16 B` GCM tag + `8 B` inner frame = `40 B` overhead, 4096-packet sliding anti-replay window, periodic key rotation):

- **Fast MTU Probing**: Probes QUIC-ready `1260 B` payload (carrying 1200 B inner QUIC Initials + Full Cone `PacketAddr` header), falling back to `1232 B` on IPv6-constrained paths.
- **`udp: "auto"`**: Prefers Native UDP; on UDP blackout or oversize datagram, falls back to UoT seamlessly (`5 s -> 60 s` exponential backoff, `0 ms` stall on subsequent opens) and automatically recovers when UDP returns.
- **`udp: "native"`**: Strict fail-closed mode without UoT fallback.
- **`udp: "uot"`**: Direct UDP-over-TCP with zero UDP probing; with `max_links >= 2`, UoT is isolated onto a dedicated TCP carrier away from bulk TCP streams.
- **`quic_mode`**: `allow` (default), `reject_on_uot` (reject UDP/443 only while degraded to UoT so browsers fall back cleanly to HTTP/2 over TCP), or `reject` (always block UDP/443).

---

## 7. QUIC & Dual Auto Transport

- **QUIC (`transport: "quic"`)**: Mutually authenticated TLS 1.3 QUIC (`ALPN = "oproto/1"`) with PMTUD (`1350 B` / `MaxDatagramFrameSize = 1500`), lazy unidirectional stream fallback for oversized UDP packets up to `65507 B`, and optional `0x8001` stream activation byte for server-first protocols.
- **Dual Auto (`transport: "auto"`)**: Runs QUIC (UDP, mTLS) and Native TCP + UoT (TCP, PSK) on the same port. Clients prefer QUIC (`2 s` handshake timeout) and fail over automatically with exponential backoff to Native TCP + UoT whenever UDP is blocked or degraded.

---

## 8. Share URI Format (`oproto://`)

OProto defines two canonical URI methods:

1. **PSK Native TCP**:
   ```text
   oproto://op1-aes128gcm:<98-char-base64url-cred>@<host>:<port>/?mux=auto&udp=auto#Label
   ```
   Optional query parameters: `transport=tcp`, `mux=auto|on|off`, `udp=auto|native|uot|off`, `udp-port=<1..65535>`.

2. **mTLS QUIC Reference** (private keys never leave the host; referenced by 16-byte Base64URL profile ID):
   ```text
   oproto://op1-mtls:<22-char-profile-id>@<host>:<port>/?transport=quic&sid=<32-hex>&route=<16-hex>&grant=<16-hex>&udp=auto#Label
   ```

---

## 9. Target Authorization Policy

Server policies evaluate every flow (and every Full Cone packet destination) in strict order:

1. Protocol permission (`allow_tcp`, `allow_udp`) and optional expiry (`expires_at`, checked against logical clock).
2. `deny_targets` (first match rejects immediately).
3. `targets` allowlist (`host:port`, `cidr:port`, `cidr:start-end`, `domain:port`, `*.domain:port`, `*:*`, or portless forms).
4. Private-address guard: wildcard rules automatically reject loopback, RFC 1918, link-local, CGNAT (`100.64.0.0/10`), and unspecified addresses unless `allow_private: true` or explicitly matched.

---

## 10. Traffic Shaping

Optional `shaping` configuration supports:

- `dynamic_record` (default `true`, `min_record_size: 4096`, `max_record_size: 65400`)
- `padding_mode`: `off` (default), `random`, or `bucket` (bounded by `max_pad_bytes` and `max_overhead_percent`)
- `pacing_max_delay_ms` & `target_rate_kbps` for smooth burst pacing
