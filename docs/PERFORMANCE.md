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
| Rust TUN 模式，直连（生产路径） | 42 ms | 64 ms |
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
- TUN vs TUN：Go 的 SOCKS 建连比 Rust 快约 10 ms（32 vs 42 ms）。
  两者都是内核路由 + utun 转发，差距来自每连接的用户态转发开销，
  属于可接受范围；若要继续追，需要优化 utun 批量读写或去掉每连接线程。
- 延迟测试用 404 页面，只反映握手/建连成本；吞吐需要更大的内网载荷才能比较。
