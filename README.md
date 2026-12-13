# zju-connect-rs

`zju-connect` 的 Rust 移植（**仅 easyconnect 协议**），供 VPNMenu 作为侧车进程使用。
不是原项目的官方分支，修改自 [Mythologyli/zju-connect](https://github.com/Mythologyli/zju-connect)（AGPL-3.0）。

## 为什么存在

VPNMenu 把 `zju-connect` 当子进程启动：读取它打印的 `Interface Name: utunN`、
等待它就绪、再由 `zc-tun.sh` 处理系统 DNS 与路由。本工程用 Rust 重写这条链路，
保持与上游相同的外部契约，便于长期维护和性能控制。

## 工程结构

```
core/                # zju-connect-core：协议与隧道实现（库 + 诊断 bin）
  src/lib.rs         # login / token / fake-TLS / L3 / TCPP / DNS / utun
  src/bin/           # dns_probe、dns_server、socks5、tun_flow、login_flow…
cli/                 # zju-connect-rs：vpnmenu 兼容的 CLI（bin 名仍为 zju-connect）
  src/main.rs
  src/bin/rclist_dump.rs
docs/
  COMPAT.md          # 与 VPNMenu 的外部契约（必读）
  SPIKE.md           # 对真实服务器的验证记录与踩坑
  RULES.md           # 移植时必须保持的行为规则
tests/upstream-cases # 原版 Go 二进制的离线行为录制（历史对照，见其 README）
```

## 构建

需要 Rust 与两个 macOS target：

```sh
rustup target add x86_64-apple-darwin aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin -p zju-connect-rs --bin zju-connect
cargo build --release --target aarch64-apple-darwin -p zju-connect-rs --bin zju-connect
```

产物：

```
target/x86_64-apple-darwin/release/zju-connect
target/aarch64-apple-darwin/release/zju-connect
```

OpenSSL 使用 `vendored`（静态编入），产物只依赖系统库。

## 安装到 VPNMenu

```sh
cp target/x86_64-apple-darwin/release/zju-connect  /path/to/vpnmenu/vendor/zju-connect-darwin-amd64
cp target/aarch64-apple-darwin/release/zju-connect /path/to/vpnmenu/vendor/zju-connect-darwin-arm64
cd /path/to/vpnmenu && ./tools/build.sh && ./tools/deploy.sh
```

`tools/build.sh` 会 `lipo` 两个架构、放进 App、ad-hoc 签名。

## 运行方式（由 zc-tun.sh 调用）

```sh
zju-connect -server <host> -port 4430 -username <user> \
  -disable-zju-config -remote-dns-server auto \
  -socks-bind 127.0.0.1:1090 -http-bind 127.0.0.1:1091 \
  -tun-mode -add-route -dns-hijack=false -disable-multi-line
```

密码只从环境变量 `ZJU_CONNECT_PASSWORD` 读取，不落盘。

## 已实现

- EasyConnect 登录、token、L3 隧道（TLS 1.1 + RC4 的 Sangfor 专用传输）
- utun 创建与 IP 包双向转发、`Interface Name:` 日志
- 本地 DNS（`<clientIP>:53`）+ 发往自身的 DNS 劫持（回注 utun）
- `-add-route`：rclist 资源单 IP/范围 → 路由
- SOCKS5（TCPP 隧道）与 HTTP CONNECT
- 会话 keepalive（60s）
- 与上游一致的参数、帮助文本与错误路径

## 未实现 / 取舍

- aTrust 协议（本项目只做 easyconnect）
- `-dns-hijack` 的系统 DNS 接管（VPNMenu 用 script 模式）
- multi-line 自动选线（zc-tun.sh 默认 `-disable-multi-line`）
- 配置文件内容解析（只校验 `-config` 文件存在）
- HTTP 代理只实现 CONNECT

## 许可

上游 zju-connect 为 AGPL-3.0；本移植是衍生作品，同样以 AGPL-3.0 分发（见 `LICENSE`）。
随 VPNMenu 分发时保留其 `THIRD-PARTY-NOTICES.md`。
