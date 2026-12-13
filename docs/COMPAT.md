# vpnmenu 兼容性契约（Rust 版 zju-connect）

本文档是 Rust 版本必须满足的**外部契约**。vpnmenu 不链接、不导入 zju-connect，
而是把它当子进程启动；所以兼容性由以下四层决定，缺一即静默失败：

1. 命令行参数与环境变量
2. 文件（pid / ready）
3. 日志字符串（脚本用正则解析）
4. 运行行为（TUN、SOCKS/HTTP、DNS、路由）

端口完成后，验收标准是 `runtime/vpn/zc-tun.sh`、`runtime/vpn/zc-vpn-on`、
`runtime/vpn/zc-vpn-off`、`tests/discover-tun-if.sh` 全部无需修改即可工作。

---

## 1. 进程模型

```
VPNMenu (Swift)
  └─ sudo -n zc-vpn-on          # 读 App stdin 的 key=value，校验后 nohup 启动下面
       └─ zc-tun.sh             # root 包装脚本，pidfile 里记录的是它的 PID
            └─ zju-connect      # 本契约的实现者（Rust 二进制替换的就是这一层）
```

- `zc-tun.sh` 把子进程的 **stdout 和 stderr 都重定向**到
  `~/Library/Logs/VPNMenu/zju-connect.log`。
- `zc-tun.sh` 用 `wait "$VPN_PID"` 阻塞等待，并在 `EXIT` trap 里做 DNS 还原、
  删除 ready/pid。**二进制必须能被 SIGTERM/SIGINT 结束，并能正常退出**；
  不要自行脱离、双 fork 或忽略这些信号。
- 单实例、pidfile、ready 文件全部由脚本负责。**二进制不得写
  `/var/run/zju-connect.*` 中的任何文件。**

## 2. 文件契约

| 文件 | 写入方 | 内容 / 读取方 |
| --- | --- | --- |
| `/var/run/zju-connect.pid` | `zc-tun.sh` | 包装脚本 PID；`ProcessFileProbe` 用它判断存活 |
| `/var/run/zju-connect.ready` | `zc-tun.sh` | `"<包装脚本 PID> <子进程 PID>\n"`；App 只取第一个字段与 pidfile 比对 |
| `/var/run/zju-connect.clean` | `zc-tun.sh` | cleanup 完整跑完的标记；`zc-vpn-off` 据此跳过兜底 DNS 还原 |
| `/var/run/zju-connect.dns.active` | `zc-tun.sh` | 当前设置的 VPN DNS 地址；App 用它修复残留 DNS |
| `/var/run/zju-connect.dns` | `zc-tun.sh` | 系统 DNS 快照（`service\tvalue` 每行） |

`ProcessFileProbe` 还会用 `ps -ww -p <pid> -o command=` 校验命令行中包含
`<Resources/vpn>/zc-tun.sh`，然后用 `kill(pid, 0)` 轮询存活。**二进制本身无需配合**。

## 3. 调用契约

`zc-tun.sh` 第 139–143 行是唯一的生产调用形式：

```sh
"$DIR/zju-connect" -server "$VPN_SERVER" -port "$VPN_PORT" -username "$VPN_ACCOUNT" \
  -disable-zju-config -remote-dns-server auto \
  [-custom-proxy-domain "$d"]... \
  -socks-bind "$SOCKS_BIND" -http-bind "$HTTP_BIND" \
  -tun-mode -add-route "$DNS_ARG" ${MULTI_ARG:+"$MULTI_ARG"}
```

其中：

| 参数 | 取值来源 | 说明 |
| --- | --- | --- |
| `-server` | `SERVER` | 必填 |
| `-port` | `PORT`，默认 `4430` | |
| `-username` | `ACCOUNT` | 必填；用户名只走参数 |
| `-disable-zju-config` | 固定 | 不读取浙大专有配置 |
| `-remote-dns-server auto` | 固定 | |
| `-custom-proxy-domain <d>` | `PROXY_DOMAIN` 可重复 | 强制走 RVPN 代理的域名 |
| `-socks-bind` | `SOCKS_BIND`，默认 `127.0.0.1:1090` | |
| `-http-bind` | `HTTP_BIND`，默认 `127.0.0.1:1091` | |
| `-tun-mode` | 固定 | 创建 utun |
| `-add-route` | 固定 | 按规则为 TUN 加路由 |
| `-dns-hijack` / `-dns-hijack=false` | `DNS_MODE=zju` 时为前者 | 默认 script 模式传 `false` |
| `-disable-multi-line` | `MULTI_LINE=script` 时传入 | 默认 script 模式不做线路测速 |

- **密码只通过环境变量 `ZJU_CONNECT_PASSWORD` 传入**（`zc-tun.sh` 第 81 行）。
  不要依赖 `-password` 参数；也不要从其他 `ZJU_CONNECT_*` 环境变量读取配置——
  koanf 会把未知前缀变量当配置项并可能直接退出（`zc-tun.sh` 第 76–77 行有注释）。
- 为了 `-h`/兼容性，Rust 版应覆盖上游 `init.go:newFlagSet` 的完整参数表；
  生产路径只用上表这些。完整列表见该函数（82–149 行）。
- 参数解析错误、`-h`、`-version` 的行为（`init.go:initialize`，535 行起）：
  - `-h`：pflag 打印用法，退出码 **0**；
  - `-version`：stdout 输出 `ZJU Connect <version>`，退出码 **0**；
  - 未知参数/解析失败：错误写 stderr，退出码 **1**。
  用 `app_record` 固化后再实现（见 §6）。

## 4. 日志契约（隐藏 ABI）

脚本与 App **只正则解析以下日志行**，其余内容不保证被读取，但排障依赖它们：

1. 启动：`Start ZJU Connect <version>`（`main.go:47`）。
2. utun 就绪（darwin）：`Interface Name: utunN, index <n>`
   （`stack/tun/stack_darwin.go:132`）。脚本的正则是
   `Interface Name: (utun[0-9]{1,3})([^0-9]|$)`，且只扫描**本次启动之后**写入的日志。
   Rust 版必须在 utun 已创建、地址已配置**之后**打印这一行。
3. 失败必须**进程退出**，而不是只打日志继续等：
   - utun 40 秒内未出现 → 脚本自己退出；
   - 认证失败/协议错误 → 二进制应以非零码退出，脚本立即感知
     （日志前缀为 Go `log` 默认的 `YYYY/MM/DD HH:MM:SS`，不必逐字复刻，
     但要让 `zc-tun.sh` 的 `kill -0` 检查看到进程已结束）。

`zc-tun.sh` 还会追加自己的日志：`modes: dns=... multi-line=...`、
`using tun interface ...`、`system DNS set to ...`。这些由脚本写，二进制不需要产生。

## 5. 运行行为契约

- `-tun-mode`：创建 utun，从服务端分配到的虚拟 IP 配置到接口上；
  接口地址就是内网 DNS 地址（脚本用 `ifconfig <if> | awk '/inet /{print $2}'` 读取）。
- `-add-route`：按服务端下发的规则为 TUN 接口加路由；宿主侧 `/32` 域名路由由脚本另加。
- `-socks-bind` / `-http-bind`：分别监听 SOCKS5 与 HTTP 代理，处理隧道内流量。
- `-remote-dns-server auto`：解析内网域名；`DNS_MODE=script` 时系统 DNS 由脚本接管，
  `DNS_MODE=zju` 时由二进制 `-dns-hijack` 接管**所有**网络服务。
- `-disable-multi-line`：不启用登录后的线路 ping 测速；未传时应保持上游行为。
- `-custom-proxy-domain`：命中域名的连接强制走 RVPN 代理。
- SIGTERM/SIGINT：关闭监听、撤销 TUN、尽快退出；脚本负责 DNS 与路由的宿主侧清理。

## 6. 验证方式（rust-anything）

```sh
# 离线契约（不需要真实账号/服务器）
rust-anything app record . -- /path/to/zju-connect      # 原始 Go 二进制
rust-anything app replay .                              # 原版必须 100% 通过
rust-anything app replay . --build "./rust/target/release/zju-connect"

# 单元级
rust-anything record <crate> --from-tests
rust-anything diff <crate> && rust-anything gate <crate>
```

必须在记录中覆盖的离线用例：

- `-h`、`-version`、未知参数、缺少必填参数的退出码与 stderr；
- `-config` 文件不存在 / TOML 语法错误；
- 非法 `-port`、非法 `-socks-bind`；
- `ZJU_CONNECT_PASSWORD` 缺失时连接阶段的报错（不发起真实连接）；
- `Interface Name:` 行的格式测试：用 `tests/discover-tun-if.sh` 跑 Rust 二进制
  在测试模式下打印的日志（或直接构造日志文件喂给脚本函数）。

真实连接只能人工验证：utun 出现、脚本写出 ready、内网 DNS、域名 `/32` 路由、
SOCKS/HTTP 代理可用、断开后 DNS 还原。

## 7. 已知风险

- **uTLS 指纹**：上游用 `refraction-networking/utls` 伪装 ClientHello。Rust 侧必须
  复刻同一指纹，否则会被 DPI 拒绝。这是整个移植的单点失败风险，先做 spike。
- **日志措辞**：除上述正则命中的行外不要求逐字一致；但改日志前先跑
  `tests/discover-tun-if.sh`。
- **版本字符串**：`Start ZJU Connect <version>` 中的 version 参与排障，保持可读即可。
- **架构与签名**：vpnmenu 的 `tools/build.sh` 会把两个架构 `lipo` 成 Universal 并
  `codesign --force --sign -`；Rust 产物沿用同一流程。
- **许可证**：zju-connect 为 AGPL-3.0，Rust 翻译是衍生作品；保留
  `THIRD-PARTY-NOTICES.md` 与许可证声明。
