# 性能对比（2026-12-13）

同机、同账号、同一内网目标、干净网络（无其它 VPN 会话），
每个客户端顺序发 20 次 SOCKS5 请求到同一个 146 字节的 404 页面。
测的是**连接建立延迟**，不是吞吐。

## SOCKS 连接延迟

| 实现 | 平均 | 最大 |
| --- | --- | --- |
| Go 原版（非 TUN，gVisor 复用 L3） | 34 ms | 40 ms |
| Rust 旧版（TCPP，每条连接建 TLS 隧道） | 153 ms | 209 ms |
| Rust + `TCP_NODELAY`（TCPP 回退路径） | 89 ms | 118 ms |
| Rust TUN 模式，直连（生产路径） | 39–42 ms | 64 ms |
| **Go TUN 模式（生产路径）** | **32 ms** | 41 ms |

- 生产（TUN）模式下，SOCKS/HTTP 不再使用 TCPP：直接把目标交给操作系统，
  由路由表送进 utun，每次连接只需一次 TCP 往返。公网目标则自然直连，
  顺带获得正确的分流行为。
- 非 TUN 模式保留 TCPP，并开启 `TCP_NODELAY`（Go 的 `net.Dial` 默认开启，
  Rust 的 `TcpStream` 默认开启 Nagle，这是 153→89 ms 的主要来源）。

## 资源占用

| 指标 | Rust | Go |
| --- | --- | --- |
| RSS（非 TUN 空闲） | 10.9 MB | 19.5 MB |
| RSS（TUN，空闲） | 10.8–11.8 MB | 19.6–19.7 MB |
| 线程数（非 TUN / TUN） | 3 / 6 | 9 / 10 |
| 启动到 SOCKS 监听 | < 1 s | ~3 s |
| 二进制（x86_64 / arm64） | 6.47 / 5.92 MB | 15.15 / 14.04 MB |
| 空闲 CPU | 0% | 0% |

## 说明

- Go TUN 数字由原版二进制以 `-tun-mode -add-route` 在 root 下运行后采集
  （RSS 19704 KB、10 线程、SOCKS 20 次 avg 32 ms），与 Rust 的 TUN 测量条件一致。
- TUN vs TUN：Go 的 SOCKS 建连比 Rust 快约 7–10 ms（32 vs 39–42 ms）。

## 这 ~10 ms 差在哪

不是 zju-connect 在业务层做了什么特殊优化，也不是“Go 语言自带加速”。拆开看：

1. **运行时模型（语言层）**：Go 用 goroutine + netpoller，每条连接/每个包的
   唤醒是用户态调度；Rust 版用阻塞 I/O + OS 线程，每次唤醒都是线程切换。
   这条路径是 I/O 密集的，Go 的结构性开销更低。
2. **库级 I/O**：sing-tun 的 utun 写入用 writev（分散聚合），Rust 版是
   拼一个 Vec 再一次 write；单次差距很小，但每个包都有。
3. **我们的实现选择（代码层）**：每连接 2 个 OS 线程（handler + 反向拷贝）、
   每条连接新建线程、每包一次 Vec 拷贝。换成线程池或 kqueue 事件循环可以收敛。
4. **已排除**：`TCP_NODELAY`。给 accept 的客户端 socket 也加上后只从
   42 → 39 ms，属于噪声；Nagle 不是主因。

两者都要经过 VPN 服务器约 2 个 RTT，连接建立的绝对成本主要由网络决定；
剩下 7–10 ms 是用户态转发的实现差异。要追平需要批量 utun 读写 + 线程池/事件循环，
收益只有几毫秒，暂不做。
- 延迟测试用 404 页面，只反映握手/建连成本；吞吐需要更大的内网载荷才能比较。
