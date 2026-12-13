# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- vpnmenu 兼容：`Interface Name: utunN, index N` 必须在 utun 已创建且地址已配置之后才打印；zc-tun.sh 用正则 `Interface Name: (utun[0-9]{1,3})([^0-9]|$)` 从本次启动后的日志里取网卡名。
- vpnmenu 兼容：二进制不得写 /var/run/zju-connect.{pid,ready,clean,dns.active,dns}；这些文件由 zc-tun.sh 独占。
- vpnmenu 兼容：密码只从环境变量 ZJU_CONNECT_PASSWORD 读取；不得把其他 ZJU_CONNECT_* 环境变量当作配置（上游 koanf 遇到未知键会直接退出）。
- vpnmenu 兼容：-h 退出码 0；-version 输出 `ZJU Connect <version>` 并退出 0；参数解析失败写 stderr 并退出 1。
- 失败必须让进程退出：认证失败或 utun 创建失败时以非零码退出，不能只打日志继续等待，否则 zc-tun.sh 会把状态误报为连接中。
- TLS 隧道：key block 顺序是 client_MAC(20)|server_MAC(20)|client_key(16)|server_key(16)；写成先 key 后 MAC 会被服务器以 alert 70 (protocol_version) 拒绝。
- TLS 隧道：初始 ClientHello 记录版本用 0x0301；协商后 ClientKeyExchange/CCS/Finished 的 record 版本和 MAC 输入版本都用协商版本 0x0302。
- 登录连接：token 的前 31 个字符取自 TLS ServerHello 的 session id；rustls 不暴露该值，用 openssl crate 的 SslRef::session().id()。不要改成 rustls。
- 服务器证书校验上游是 InsecureSkipVerify；保持同等行为，不要顺手加强证书校验，否则可能与真实部署不兼容。
- EasyConnect 登录：成功判定是响应含 <Result>1</Result>；<NextAuth>-1</NextAuth> 或缺失表示无需二次认证。密码先拼 _<CSRF_RAND_CODE>（若有），再用服务器下发的 RSA 模数/指数做 PKCS#1 v1.5 加密并 hex。
- 登录 token = hex(ServerHello.session_id) 的前 31 个字符 + 一个 NUL 字节 + 16 字符 TWFID，共 48 字节；session id 必须用 OpenSSL 取，rustls 不暴露。
- TCP 隧道（TCPP）：隧道 TLS 的 session id 用 TCPP；依次发 C01 HELLO / C02 AUTH SESSION(ID: TWFID) / C03 CONNECT RESOURCE(VER: 4, DST: IPv4 port, TYPE: GENERAL)，每条读到 \r\n\r\n，要求前缀 '<code> OK\r\n'。之后是原始 TCP 流。
- TCP 隧道只接受 IPv4 目标；域名必须先本地解析。本服务器拒绝公网目标（SOCKS 返回 0x05），只有内网目标可用；移植时公网流量应按规则直连，不能全塞进隧道。
- SOCKS5 双向拷贝用 FakeTls::split()：client RC4/MAC 只用于写，server RC4/MAC 只用于读，两个线程各持一半，无需锁。
- macOS utun：socket(AF_SYSTEM, SOCK_DGRAM, 2) + ioctl CTLIOCGINFO(com.apple.net.utun_control) + connect(unit=N+1) 得到 utunN；读写都带 4 字节地址族头（IPv4 为 00 00 00 02），读时剥掉。需要 root。
- TUN 模式：utun 的 IP 必须配置成 requestIP 返回的 client IP（ifconfig utunN inet A A mtu 1400 up）；同一账号的另一个会话可能已占用该地址，测试前要先断开现有 VPN。
- vpnmenu 兼容：TUN 建立后必须在 utun 地址可用之后打印 `Interface Name: utunN, index X`。
- TUN 模式还缺本地 DNS：上游在 <clientIP>:53 启动 DNS 并把服务器下发的 remote DNS 作为上游；zc-tun.sh 会把系统 DNS 指向这个地址，所以这一层不能省。
- 服务器配置来自 /por/rclist.csp 的 <Dns> 元素：dnsserver 属性给上游 DNS（分号分隔），data 属性给 DNS 规则。不要用 conf.csp 取 DNS。
- 本地 DNS 必须监听 <clientIP>:53（zc-tun.sh 会把系统 DNS 指向它）。转发方式：构造 IPv4+UDP 包从 L3 SendConn 发往上游 DNS:53，在 RecvConn 上按 sport==53 且 dport==临时端口匹配；IPv4 与 UDP 校验和都要正确。
- DNS 不要走 TCPP：C03 成功后连接会被服务器关闭；必须走 L3 UDP。
- TUN 转发、DNS 与 utun 共用连接：SendConn 用 Arc<Mutex<FakeTlsWriter>>；RecvConn 单线程读取，按 UDP sport==53 分给 DNS，其余写给 utun。
- TUN 链路已实测通过（utun4、DNS on <clientIP>:53、隧道 DNS、HTTP 200/404 经 utun）。后续改动破坏其中任一环都要重跑 SPIKE.md 里的 root 测试。
- macOS 的 mDNSResponder 已占用 0.0.0.0:53；在 <clientIP>:53 监听 DNS 必须 SO_REUSEADDR，否则 EADDRINUSE。
- DNS 发往自身：macOS 上发往 utun 自己地址（clientIP）的包会从 utun 出去，而不是本地投递。必须像上游 shouldHijackUDPDns 一样拦截 dst==clientIP && dport==53，经 L3 解析后把响应包写回 utun（内核再投递给本地 socket），绝不能转发给服务器，否则服务器会关 SendConn。
- requestIP 连接必须活到进程结束：TUN 常驻循环要放在持有 _ip_conn 的作用域内；提前 drop 会让服务器销毁会话，utun 随之消失而进程还在。
- rclist 的 <Rc host> 条目多数是单个 IP，也有域名和 URL：单 IP 转 /32，a~b 转 CIDR，域名/URL 跳过；不要只处理 ~ 范围。
- SOCKS/HTTP/DNS 监听只在启动时尝试一次，失败不重试；若旧会话占用 1090/1091/53，新会话会半残。测试前先确保没有旧会话。
