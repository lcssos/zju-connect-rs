# App replay

Build: `/path/to/zju-connect/rust/zju-connect/target/debug/zju-connect`

Passed: 9/10

Fallback rate: not reported by this build

## Distinct differences

| Cases | Id | Where | Kind |
| ---: | --- | --- | --- |
| 1 | `4892d381` | `stdout` | text |
| 1 | `99123aed` | `stderr` | lines missing |

## Failing cases

### connection-refused

Arguments: `-server 127.0.0.1 -port 1 -username demo`

at stdout, line 10, column 41, char 557: expected "…nt setup error: ⟨G⟩et \"https://127.…", got "…nt setup error: ⟨d⟩ial 127.0.0.1:1:…"

stdout:

```diff
  ⋮
  2026/12/13 [..] Exec func on initial  set dns server success
  2026/12/13 [..] VPN protocol: easyconnect
  2026/12/13 [..] Request: https://127.0.0.1:1/por/login_auth.csp?apiversion=1
- 2026/12/13 [..] VPN client setup error: Get "https://127.0.0.1:1/por/login_auth.csp?apiversion=1": dial tcp 127.0.0.1:1: connect: connection refused
+ 2026/12/13 [..] VPN client setup error: dial 127.0.0.1:1: Connection refused (os error 61)
```

at stderr (lines missing), line 1, length 769 expected, 0 got

stderr:

```diff
- goroutine 1 [running]:
- runtime/debug.Stack()
- 	/opt/local/lib/go-1.27/src/runtime/debug/stack.go:26 +0x5e
- runtime/debug.PrintStack()
- 	/opt/local/lib/go-1.27/src/runtime/debug/stack.go:18 +0x13
- github.com/mythologyli/zju-connect/client/easyconnect.(*Client).loginAuthAndPsw([..], {0x0, 0x0})
- 	[REPO]/client/easyconnect/request.go:74 +0x1fa
- github.com/mythologyli/zju-connect/client/easyconnect.(*Client).requestTwfID([..], {0x0?, [..]?})
- 	[REPO]/client/easyconnect/request.go:38 +0x25
- github.com/mythologyli/zju-connect/client/easyconnect.(*Client).ensureSession(...)
- 	[REPO]/client/easyconnect/client.go:289
- github.com/mythologyli/zju-connect/client/easyconnect.(*Client).Setup([..]
- 	[REPO]/client/easyconnect/client.go:200 +0x55
- main.main()
- 	[REPO]/main.go:119 +0x33d2
```
