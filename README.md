# sing-box (tsubasa)

本仓库基于 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) `v1.14.2` 与 [AFK-in-RL/tsubasa](https://github.com/AFK-in-RL/tsubasa) `v312.25` 整合，为 `sing-box` 新增原生 `tsubasa` **出站（Outbound）** 与 **端点（Endpoint）** 支持。

- **协议版本**：Wire Protocol v2（需搭配 `tsubasa v312.25` 或同代 v2 服务端使用）。
- **内置加密**：强制全程加密（X25519 + Argon2id + ML-KEM-768 + AES-256-GCM），两端配置相同 `password` 即可，无需手动选择加密算法。
- **模式选择**：
  - **Outbound（`outbounds`）**：轻量代理出站，无需配置内网 IP，直接通过 `-streams` 可靠流转发 TCP 与 UDP（支持服务端远程 DNS 解析）。
  - **Endpoint（`endpoints`）**：完整 L3 VPN 端点（基于 gVisor netstack，需包含 `with_gvisor` 构建标签），支持内网 IP、入站路由、多客户端互访，并支持自动优先走 `-streams` 高速流模式。

## 快速开始（简单配置）

### 1. 服务端启动命令（Linux）

```bash
TSUBASA_PASSWORD='your-password' \
  ./tsubasa-tun \
  -mode server \
  -listen :15300 \
  -tun-addr 10.9.0.1/24 \
  -gateway \
  -streams \
  -fec \
  -obfs
```

> 若需同时接入多台客户端，请在命令后追加 `-multi`。

### 2. sing-box 客户端 Outbound 简单配置

```json
{
  "log": {
    "level": "info"
  },
  "inbounds": [
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 7890
    }
  ],
  "outbounds": [
    {
      "type": "tsubasa",
      "tag": "tsubasa-out",
      "server": "your-server-ip-or-domain",
      "server_port": 15300,
      "password": "your-password",
      "transport": "udp",
      "obfs": true,
      "obfs_prefix": "none",
      "fec": {
        "enabled": true
      }
    }
  ]
}
```

## 完整配置参考

### 1. 完整 Outbound 配置（`outbounds`）

> 注意：`look`（QUIC/TLS 伪装）与 `obfs` 互斥，二选一即可；`via`（中继链）与 `server`/`servers` 互斥。

```json
{
  "type": "tsubasa",
  "tag": "tsubasa-out",
  "server": "example.com",
  "server_port": 15300,
  "servers": [],
  "password": "your-password",
  "transport": "udp",
  "look": "quic",
  "look_name": "cloudflare.com",
  "obfs": false,
  "obfs_prefix": "none",
  "paths": 4,
  "also": [],
  "via": [],
  "via_password": "",
  "mtu": 1452,
  "window": "auto",
  "policy": "auto",
  "calibrate": true,
  "pmtu": true,
  "fec": {
    "enabled": true,
    "max_gen": 16,
    "min_redundancy": 0,
    "max_redundancy": 0,
    "residual_target": 0.001,
    "harq": true
  },
  "cc": false,
  "reorder": true,
  "reorder_hold": "40ms",
  "reorder_depth": 256,
  "keepalive": "15s",
  "hop": "15m",
  "rests": true,
  "no_tail_repair": false,
  "stream_window": 0,
  "conn_window": 0,
  "stream_send_buffer": 0,
  "network": ["tcp", "udp"]
}
```

### 2. 完整 Endpoint 配置（`endpoints`）

```json
{
  "type": "tsubasa",
  "tag": "tsubasa-ep",
  "server": "example.com",
  "server_port": 15300,
  "servers": [],
  "password": "your-password",
  "address": ["10.9.0.2/24"],
  "tun_mtu": 1380,
  "streams": true,
  "datagrams": false,
  "transport": "udp",
  "look": "quic",
  "look_name": "cloudflare.com",
  "obfs": false,
  "obfs_prefix": "none",
  "paths": 4,
  "also": [],
  "mtu": 1452,
  "window": "auto",
  "policy": "auto",
  "calibrate": true,
  "pmtu": true,
  "fec": {
    "enabled": true,
    "max_gen": 16,
    "min_redundancy": 0,
    "max_redundancy": 0,
    "residual_target": 0.001,
    "harq": true
  },
  "cc": false,
  "reorder": true,
  "reorder_hold": "40ms",
  "reorder_depth": 256,
  "keepalive": "15s",
  "hop": "15m",
  "rests": false,
  "udp_timeout": "5m",
  "network": ["tcp", "udp", "icmp"]
}
```

### 字段说明

| 字段 | 适用 | 说明 |
| :--- | :--- | :--- |
| `server` / `server_port` / `servers` | 通用 | 服务端地址与端口；`servers` 支持填写多个 `"host:port"` 做故障转移 |
| `password` | 通用 | 必填，PSK 密码，需与服务端一致 |
| `transport` | 通用 | `"udp"`（默认）、`"faketcp"` 或 `"auto"`；使用 `faketcp`/`auto` 时服务端需同步开启 |
| `look` / `look_name` | 通用 | 流量伪装：`"quic"`（UDP 下伪装 Chrome HTTP/3）或 `"tls"`（仅 `faketcp`）；`look_name` 为 SNI 域名。与 `obfs` 互斥 |
| `obfs` / `obfs_prefix` | 通用 | PSK 混淆开关及前缀（`"none"` / `"tls"`）。与 `look` 互斥 |
| `paths` / `also` | 通用 | 同会话多路径并发数（推荐 `2`～`4`）及额外路径地址（如服务端 IPv6 或转发端口） |
| `fec` | 通用 | 前向纠错配置（`enabled` / `max_gen` / `min_redundancy` / `residual_target` / `harq`），需两端同开 |
| `via` / `via_password` | 通用 | 经由 `tsubasa-middle` 中继链连接服务端时的首跳地址与密码 |
| `address` / `tun_mtu` | Endpoint | 隧道内网 CIDR（支持 IPv4/IPv6 双栈）与内层虚拟网卡 MTU（默认 `1380`） |
| `streams` / `datagrams` | Endpoint | `streams` 默认 `true`（优先走高速 TCP 流）；`datagrams` 默认 `false`（设为 `true` 时 UDP 走流上数据报，否则走 L3 IP 包） |

## 服务端启动脚本

### 1. 基础版（单端口 + `-obfs`，对应快速开始）

```bash
#!/usr/bin/env bash
set -euo pipefail

export TSUBASA_PASSWORD="your-password"

exec ./tsubasa-tun \
  -mode server \
  -listen :15300 \
  -tun-addr 10.9.0.1/24 \
  -gateway \
  -streams \
  -fec \
  -obfs \
  -multi
```

### 2. 完整版（端口范围 + 多客户端 + QUIC 探测回落 + 带宽限速）

适用于搭配多路径 `paths: 4`、`look: "quic"` 以及多台 Outbound / Endpoint 客户端同时接入的场景（新版服务端自动识别客户端的 `obfs` 或 `look` 伪装格式，无需额外指定 `-look`）：

```bash
#!/usr/bin/env bash
set -euo pipefail

export TSUBASA_PASSWORD="your-password"

exec ./tsubasa-tun \
  -mode server \
  -listen :15300-15307 \
  -tun-addr 10.9.0.1/24 \
  -gateway \
  -streams \
  -fec \
  -fec-gen 16 \
  -multi \
  -client-to-client \
  -look-site cloudflare.com:443 \
  -max-rate 100M
```

> 说明：
> - 若客户端启用 `transport: "auto"` 或 `"faketcp"`，请给服务端追加 `-transport auto` 或 `-transport faketcp`。
> - 若需每个客户端使用独立密码与固定内网 IP，可配置 `-peers /path/to/peers.toml`（可省略全局 `TSUBASA_PASSWORD`）。
> - `-max-rate` 按服务器实际带宽填写（如 `100M`、`500M`），用于限制流模式总出站速率以减少队列丢包。

## 从源码构建

```bash
git clone --recurse-submodules <your-repo-url>
cd sing-box
# 若本机 Go 版本为 1.26.x，先对齐子模块 go.mod 版本：
# sed -i 's/^go .*/go 1.26.2/' third_party/tsubasa/go.mod

TAGS="$(cat release/DEFAULT_BUILD_TAGS_OTHERS)"
LDFLAGS="$(cat release/LDFLAGS)"
CGO_ENABLED=0 go build -trimpath -tags "$TAGS" \
  -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.2-tsubasa' ${LDFLAGS} -s -w -buildid=" \
  ./cmd/sing-box
```

---

## Original sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

### Documentation

https://sing-box.sagernet.org

### License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```
