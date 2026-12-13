# TLS 可行性 spike 结果（2026-12-13）

对真实服务器 `vpn.example.com:4430` 实测，**未使用账号密码**。

## 结论

| 问题 | 结果 |
| --- | --- |
| 是否需要复刻 Chrome/uTLS 浏览器指纹？ | **不需要**。zju-connect 只用了两种 TLS：登录用的 Go 默认指纹，和 Sangfor 专用的“怪异 TLS”。 |
| 登录 HTTPS（`utls.HelloGolang`） | 服务器协商 **TLS 1.2**、`ECDHE-RSA-AES256-GCM-SHA384 (0xc030)`。Rust 用普通 TLS 客户端即可。**但 token 依赖 ServerHello 的 session id，rustls 不暴露该值，须用 OpenSSL（`SslRef::session().id()`）。** |
| VPN 隧道（`utls.HelloCustom`） | 服务器接受 **TLS 1.1 + RC4-SHA (0x0005)**，ClientHello 固定 91 字节：TLS 记录版本 1.0、ClientHello 版本 1.1、32 字节 random、session id = `"L3IP"` + 28 零、两个 cipher（`0x0005`,`0x00ff`）、空压缩、5 字节伪 heartbeat 扩展（`000f 0001 01`）。 |
| Rust 能否完成该握手？ | **能**。`core` 手写 TLS 1.1（RSA 密钥交换、RC4、HMAC-SHA1、MD5/SHA1 PRF），对真实服务器握手成功并校验了服务器 Finished。 |
| 登录 TLS 的 session id 能否在 Rust 取到？ | **能**。`core/src/bin/login_tls.rs` 用 `openssl` crate 对真实服务器握手：TLS 1.2、`ECDHE-RSA-AES256-GCM-SHA384`、session id 32 字节。连续 3 次运行均成功，session id 每次不同（服务端按连接生成）。 |

## 两个关键实现细节（已踩过）

1. **key block 顺序**是 `client_MAC(20) | server_MAC(20) | client_key(16) | server_key(16)`，不是先 key 后 MAC。
2. **记录层版本**：初始 ClientHello 用 `0x0301`；协商后所有记录（ClientKeyExchange、CCS、Finished、MAC 输入）用协商版本 `0x0302`。用错会收到 alert 70 (`protocol_version`)。

## 对移植的影响

- 隧道层不需要 uTLS 等价 crate，也不需要 BoringSSL/Chrome impersonation；`core/src/main.rs` 即为隧道 TLS 的起点。
- 登录层建议用 `openssl` crate（本机 OpenSSL 3.6.5，`pkg-config` 可用）：
  - 正常 TLS 1.2 握手；
  - `SslRef::session().id()` 取服务器 session id（token 的前 31 字节）；
  - 之后按 HTTP/1.1 发送 `/por/conf.csp` 与 `/por/rclist.csp`。
- 服务器证书校验在上游是关闭的（`InsecureSkipVerify`）；移植时保持同等行为，但不要在校验上“顺手加强”，否则可能与真实部署的证书不兼容。

## 已用真实账号验证（原版 Go 客户端）

一次 `-disable-zju-config -remote-dns-server auto` 登录成功：`login_auth.csp` → `login_psw.csp` →
`conf.csp` → `rclist.csp` → Client IP → 两条隧道 TLS 连接 → `KeepAlive using UDP: OK` →
SOCKS/HTTP 监听 → SIGTERM 干净退出。服务器版本 `M7.6.7R1`。说明账号、服务器和整条链路可用。

## Rust 登录链已验证（`core/src/bin/login_flow.rs`）

对真实服务器运行成功：

```
server version: M7.6.7R1
twfID: 16 chars, csrf: 10 chars, rnd_img: 0
password accepted, TWFID authorized (16 chars)
token ready (48 bytes)
login flow complete
LOGIN OK
```

覆盖：`login_auth.csp` → RSA(PKCS#1 v1.5) 加密 `password_csrf` → `login_psw.csp`
（`<Result>1</Result>` 判定成功）→ 同一连接上 `conf.csp` + `rclist.csp` →
OpenSSL session id 前 31 个 hex 字符 + `\0` + 16 字符 TWFID = 48 字节 token。

## Rust 隧道控制帧已验证（`core/src/bin/tunnel_flow.rs`）

对真实服务器运行成功：

```
login OK: token 48 bytes
RUST Client IP: <clientIP> (raw aabbccdd)
SendConn OK (server replied 0x02)
RecvConn OK (server replied 0x01)
TUNNEL SETUP OK
```

帧格式（均已实测）：

| 帧 | 首 4 字节 | 后续 | 成功判定 |
| --- | --- | --- | --- |
| requestIP | `00 00 00 00` | token(48) + 8×`00` + `ff ff ff ff` | reply[0]=`0x00`，IP = reply[4..8] |
| SendConn | `05 00 00 00` | token(48) + 8×`00` + ipReverse(4) | reply[0]=`0x02` |
| RecvConn | `06 00 00 00` | token(48) + 8×`00` + ipReverse(4) | reply[0]=`0x01` |

- `ipReverse` 是 IP 四字节倒序（本机实测 `01 02 03 04` → `04 03 02 01`）。
- **requestIP 的连接必须一直保持打开**，关闭后 send/recv 握手会失败（上游注释亦如此）。
- 服务器在 `0x05/0x06/0x07/0x09` 返回 RECONNECTLATER，`0x08` 返回 SHUTDOWN，移植时保留这三类错误语义。

代码已重构为 `src/lib.rs`：`login` / `FakeTls` / `request_ip` / `send_conn` / `recv_conn` 可复用，各 bin 只是薄封装。

## Rust SOCKS5 over TCP tunnel 已验证（`core/src/bin/socks5.rs`）

```
$ curl --socks5-hostname 127.0.0.1:11080 http://dev.example.internal/
HTTP 404, 146 bytes, 0.44s          # 内网 nginx 已通过隧道返回
$ curl -k --socks5-hostname 127.0.0.1:11080 https://dev.example.internal/
HTTPS 404, 146 bytes, 0.60s         # 隧道内 TLS 也通
```

实现方式不是 IP 栈，而是 **TCP 隧道模式**（简单得多）：

- 隧道 TLS 的 session id 用 `"TCPP"`（不是 `"L3IP"`）。
- 依次发送 ASCII 命令，每条读响应头到 `\r\n\r\n`，要求前缀 `<code> OK\r\n`：
  - `C01 HELLO\r\nCLIENT: WINDOWS/10.0\r\n\r\n`
  - `C02 AUTH SESSION\r\nID: <TWFID>\r\n\r\n`
  - `C03 CONNECT RESOURCE\r\nVER: 4\r\nDST: <IPv4> <port>\r\nTYPE: GENERAL\r\n\r\n`
- 之后该 TLS 连接就是到目标 IPv4 的原始 TCP 字节流。
- **DST 必须是 IPv4**，所以 SOCKS5 的域名请求要本地解析后再发 C03。
- 本服务器只允许内网目标：公网目标 C03 失败，SOCKS 返回 `0x05`；内网目标正常。

并发：`FakeTls::split()` 把客户端写向和服务端读向拆成两半（RC4/MAC/seq 本来就各管一方向），
SOCKS 连接用两个线程做双向拷贝，无需锁。

## TUN（utun + L3 转发）已实测通过

`core/src/bin/tun_flow.rs`：

- 用 `PF_SYSTEM` 套接字创建 utun：`socket(AF_SYSTEM, SOCK_DGRAM, 2)` +
  `ioctl CTLIOCGINFO("com.apple.net.utun_control")` + `connect(unit = N+1)` → `utunN`。
- 读写都要带 4 字节地址族头（`00 00 00 02` = AF_INET），读时剥掉。
- `ifconfig utunN inet <clientIP> <clientIP> mtu 1400 up`。
- L3：requestIP → SendConn/RecvConn；两个线程分别做
  `recvConn.read → utun.write` 与 `utun.read → sendConn.write`。
- 打印契约要求的 `Interface Name: utunN, index X`。
- 可选 `--route host`（`route -n add -host ... -interface utunN`）与
  `--test url`（`curl --interface utunN`）。

无 root 运行已验证错误路径：

```
login OK: token 48 bytes
L3 tunnel up (client ...)
TUN FAILED: utun creation needs root: run the binary with sudo
```

**root 实测结果（2026-12-13，断开 VPNMenu 后）**：

```
Interface Name: utun4, index 15
Starting DNS server at <clientIP>:53
resolved dev.example.internal -> <内网IP> via tunnel DNS
HTTP 404 in 0.371885s
TUN SPIKE OK
```

一次跑通了：utun 创建 + 地址配置、L3 双向包转发、本地 DNS（System
mDNSResponder 已占用 0.0.0.0:53，DNS 监听必须带 SO_REUSEADDR）、
隧道内 DNS 解析、自动 /32 路由、HTTP 通过 utun 到达内网服务。

## 本地 DNS（rclist.csp 解析 + L3 UDP 转发）已验证

`/por/rclist.csp` 的 `<Dns>` 元素带两个属性：

- `dnsserver="ip1;ip2"`：服务器下发的上游 DNS（本服务器实测是一个公网 IP）
- `data="...;...;..."`：24 条 DNS 规则

`core/src/bin/dns_probe.rs`（无需 root）验证了整条路径：

```
rclist: 20393 bytes, dns_servers=2, dns_rules=24
DNS response: 50 bytes, rcode=0, A records=1
  <内网IP>
```

`core/src/bin/dns_server.rs` 是本地转发器，`dig` 实测通过：

```
$ dig @127.0.0.1 -p 15353 dev.example.internal +short
<内网IP>
```

实现要点：

- 本地 UDP 查询 → 构造 IPv4/UDP 包（源地址 = client IP，dport 53）→ SendConn
- RecvConn 上按 `sport == 53 && dport == 临时端口` 匹配响应 → 回给本地客户端
- IPv4/UDP 头校验和都要算（UDP 校验和不能为 0）
- **TCP DNS 走 TCPP 失败**（C03 成功但随后连接被关），必须走 L3 UDP
- `tun_flow` 已把 DNS 监听接在 `<clientIP>:53`，与 utun 转发共用一条
  SendConn（`Arc<Mutex>`）和一条 RecvConn（按端口分流）

## 正式 CLI（easyconnect only）

`cli` 已实现 vpnmenu 生产参数与运行链路：

- 参数/用法与上游字节级一致：`-h` 的 stderr 4663 字节、缺参数时 4744 字节，
  与 Go 版完全相同（`app replay` 实测）。
- `app replay --build`：**9/10** 用例字节级通过。唯一差异是
  `connection-refused`：Go 的 net 错误文本和 Go 栈追踪无法也无必要复刻，
  不属于 vpnmenu 的契约。
- 运行链路：登录 → rclist 解析 → requestIP → Send/Recv →
  utun + `Interface Name` → `<clientIP>:53` DNS → `-add-route`
  （把 `<Rc host="a~b">` 范围转成 CIDR 注入）→ SOCKS5 → HTTP CONNECT →
  60 秒 keepalive → SIGTERM/SIGINT。

## VPNMenu 集成验收（2026-12-13）

部署到 `/Applications/VPNMenu.app` 后实测：

```
status: connected
ready:  39731 39758
utun5:  mtu 1400, inet <clientIP>
SOCKS5 server listening on 127.0.0.1:1090
HTTP server listening on 127.0.0.1:1091
Starting DNS server at <clientIP>:53
```

功能：

```
TUN   HTTP 404 in 0.10s
SOCKS HTTP 404 in 0.36s
HTTP  HTTP 404 in 0.36s   (CONNECT)
```

断开后：`/etc/resolv.conf` 还原到 原系统 DNS，VPN utun 消失，
无残留进程，状态 disconnected。

集成过程中修掉的问题：

1. **requestIP 连接被提前 drop**：TUN 初始化在 `if` 块里，块结束就把
   `_ip_conn` 关了，服务器销毁会话、utun 消失。改为常驻循环放在块内。
2. **DNS 发往自身导致隧道被杀**：发往 `<clientIP>` 的包会从 utun 出去。
   上游在 `processIPV4` 里 `shouldHijackUDPDns`：本地解析后把响应写回 utun。
   Rust 版已照做，不再转发给服务器。
3. **rclist 路由解析为空**：`<Rc host="...">` 多数是**单个 IP**（不是 `~` 范围），
   还有域名/URL。现在单 IP → `/32`，范围 → CIDR，域名/URL 跳过。
4. **端口冲突不重试**：若另一个会话占着 1090/1091/53，本次连接会半残
   （监听失败但进程继续）。测试前要确保没有旧会话。

## 未实现（当前取舍）

- aTrust 协议（按需求只做 easyconnect）。
- `-dns-hijack` 的真实系统 DNS 接管（vpnmenu 用 script 模式，不需要）。
- multi-line 自动选线（zc-tun.sh 默认传 `-disable-multi-line`）。
- 配置文件内容解析（vpnmenu 只用命令行参数；`-config` 只做存在性校验）。
- HTTP 代理只实现 CONNECT。
- 公网目标：需要像上游一样按规则区分 RVPN 与直连，不能全部塞进隧道。
- 公司 Sangfor 服务器是否对登录连接做 TLS 指纹校验（目前看只协商标准 cipher，风险低）。
