# Upstream app-cases（历史对照）

这些用例是用原版 Go 二进制（`zju-connect`，录制时位于 `/tmp/zju-connect-orig`）
通过 `rust-anything app record` 录制的离线行为：

- `help`、`version`、`no-args`、`unknown-flag`、`bad-port-text`
- `missing-config`、`easyconnect-missing-password`、`auth-info-easyconnect`
- `connection-refused`（Go 的错误文本 + 栈追踪，Rust 版不复刻）

`inputs.jsonl` 是录制输入。

注意：它们绑定原 zju-connect 仓库的源码指纹，**不能在本工程直接 replay**。
保留在这里是为了记录 CLI 契约（退出码、帮助文本、错误信息）的来源。
Rust 版对其中 9 个用例做到了字节级一致（见 `docs/SPIKE.md`）。
