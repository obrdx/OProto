<div align="center">

# OProto

支持多路复用 TCP 与 Full Cone NAT UDP 的代理传输协议及独立 Go 核心。

[English](README.md) · **简体中文**

<p>
  <a href="https://github.com/obrdx/OProto/releases"><img src="https://img.shields.io/github/v/release/obrdx/OProto?include_prereleases&style=flat-square&logo=github&label=Release&color=2563eb" alt="Release"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/obrdx/OProto?style=flat-square&logo=go&logoColor=white&color=00ADD8" alt="Go">
  <img src="https://img.shields.io/badge/Protocol-v1-0ea5e9?style=flat-square" alt="Protocol v1">
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux%20%7C%20FreeBSD-1e293b?style=flat-square&logo=linux&logoColor=white" alt="Platform">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/obrdx/OProto?style=flat-square&logo=gnu&logoColor=white&label=License&color=16a34a" alt="License"></a>
</p>

<p>
  <a href="docs/PROTOCOL.md"><img src="https://img.shields.io/badge/%E5%8D%8F%E8%AE%AE%E8%A7%84%E8%8C%83-PROTOCOL.md-0ea5e9?style=flat-square&logo=readthedocs&logoColor=white" alt="协议规范"></a>
  <a href="docs/USAGE.md"><img src="https://img.shields.io/badge/%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E-USAGE.md-0ea5e9?style=flat-square&logo=readthedocs&logoColor=white" alt="使用说明"></a>
  <a href="https://github.com/obrdx/oboard"><img src="https://img.shields.io/badge/%E6%8E%A7%E5%88%B6%E9%9D%A2%E6%9D%BF-obrdx%2Foboard-6366f1?style=flat-square&logo=github&logoColor=white" alt="OBoard"></a>
  <a href="https://github.com/obrdx/oboard-agent"><img src="https://img.shields.io/badge/%E8%8A%82%E7%82%B9%E7%AB%AF-obrdx%2Foboard--agent-6366f1?style=flat-square&logo=github&logoColor=white" alt="oboard-agent"></a>
</p>

</div>

OProto 是 [OBoard](https://github.com/obrdx/oboard) 与 [oboard-agent](https://github.com/obrdx/oboard-agent)（`oboard-sb`）使用的代理传输协议，本仓库提供独立的 Go 协议库与单文件命令行核心（`oproto`）。支持原生 PSK TCP、附着原生 UDP、mTLS QUIC 以及 QUIC 到 TCP 的自动回退，兼顾高吞吐 TCP 与 Full Cone NAT UDP 转发。

## 核心特性

- **无静态明文标识与前向安全**：`ClientHello` 使用每次随机盐值与 BLAKE3 密钥标签完成身份校验，线上不暴露固定明文 ID；临时 X25519 密钥交换内嵌于握手载荷，不增加额外 RTT；非法探测连接会静默吞吐后关闭。
- **原生 UDP 与 UoT 自动切换**：TCP 传输可在同端口附着经认证的原生 UDP 通道，并自动探测适配 QUIC 的路径 MTU（`1260 B` / `1232 B`）。UDP 丢包、被封锁或超长包时自动回退至独立的 UDP-over-TCP（UoT）承载链路并在退避后自动恢复，支持 `quic_mode`（`allow` / `reject_on_uot` / `reject`）。
- **完整 Full Cone NAT（NAT 1）**：通过紧凑的 `PacketAddr` 帧（`OPEN` 标志 `0x01`）在原生 UDP、UoT 与 QUIC 上携带逐包地址，服务端以单个未绑定 UDP 套接字保持 EIM 与 EIF 行为。
- **高吞吐多路复用**：支持无锁连接池（`max_links` 1–32，单链 256 并发流，最高 64 MiB 链路流控窗口）、动态 AES-128-GCM 记录分片（`4 KiB` 至 `65400 B`）、原地加密、`writev` 批量写出以及可选的有界填充与平滑发包。
- **QUIC 双栈回退与目标访问控制**：支持 TLS 1.3 mTLS QUIC（含超大 UDP 单向流回退）与 `transport=auto` 双模自动故障转移；每个流与 UDP 包均按白名单、黑名单和私网保护策略校验，Unix 下服务端支持 `SIGHUP` 不中断热重载 `tcp_peers`。
- **裸核客户端与跨平台系统代理**：运行 `oproto client` 默认监听 `127.0.0.1:1080` 释放 SOCKS5（TCP + Full Cone UDP）与 HTTP 代理，自动配置系统代理（macOS、Windows、Linux GNOME/KDE）并在退出时还原原有设置；内置基础 `direct` / `block` / `bypass_private` 分流、`-check` 校验、`-test` 连通测速与 `/stats` 接口。

## 支持范围

| 分类 | 支持项 |
| :--- | :--- |
| **传输模式** | 原生 PSK TCP（+ 附着原生 UDP / UoT）· TLS 1.3 mTLS QUIC · `auto` 双模（优先 QUIC，异常回退 TCP + UoT） |
| **UDP 与 NAT** | Full Cone NAT（NAT 1）· `auto` / `native` / `uot` / `off` · `quic_mode`（`allow` / `reject_on_uot` / `reject`） |
| **本地与系统代理** | Mixed SOCKS5 + HTTP 或纯 SOCKS5 · macOS (`networksetup`)、Windows (WinINET + 控制台关闭钩子)、Linux/BSD (GNOME `gsettings` / KDE Plasma 5 & 6) 自动快照与还原 |
| **运行平台** | macOS (`amd64` / `arm64`) · Windows (`amd64` / `arm64`) · Linux (`amd64` / `arm64`) · FreeBSD (`amd64`) |

## 快速开始

生成 98 位 PSK 凭据、`oproto://` 分享链接及可直接运行的服务端/客户端配置（附加 `-mtls` 可同时生成 QUIC / `auto` 模式证书）：

```sh
oproto keygen -server <服务器IP>:9443 -out-dir ./oproto-run
```

启动服务端：

```sh
oproto server -c ./oproto-run/server.json
```

启动裸核客户端（默认在 `127.0.0.1:1080` 提供 SOCKS5 + HTTP 代理并设置系统代理，按 `Ctrl+C` 退出时自动恢复系统代理）：

```sh
oproto client -c ./oproto-run/client.json
```

常用命令：

```sh
oproto client -share-uri "oproto://op1-aes128gcm:<凭据>@<服务器IP>:9443/#Node"
oproto client -c ./oproto-run/client.json -proxy-mode socks5 -system-proxy-mode socks5
oproto client -c ./oproto-run/client.json -system-proxy=false
oproto client -c ./oproto-run/client.json -test
oproto sysproxy status
oproto sysproxy off
```

## 源码构建

需要 Go 1.26 及以上版本（无需 CGO）：

```sh
go build -o ./bin/oproto ./cmd/oproto
go test -race ./...
```

也可单独构建分角色程序（`cmd/oproto-client`、`cmd/oproto-server`、`cmd/oproto-keygen`），或运行 `make build-all`。

## 相关文档

- [docs/PROTOCOL.md](docs/PROTOCOL.md) — 线协议格式、握手、记录分片、Full Cone `PacketAddr` 与 Share URI 规范
- [docs/USAGE.md](docs/USAGE.md) — 完整命令行参数、JSON 配置说明、分流规则、压测与 Go 库接入指南（`github.com/obrdx/OProto/pkg/oproto`）

## 许可证

Copyright 2026 OBoard contributors.

`OProto` 遵循 [GNU GPL v3](LICENSE) 许可证发布。
