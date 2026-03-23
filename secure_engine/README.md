# Secure Engine

`secure_engine/` 是仓库里的 C 侧 Secure World runtime simulator。
这里承载 trusted-side policy、confirmation、measurement、artifact lifecycle 和窄 secure inference slice。

## 构建与测试

```bash
make
make mock-ta
make test
make valgrind
make clean
```

## 目录说明

| 路径 | 作用 |
|---|---|
| `src/runtime/` | runtime loop、socket protocol、server |
| `src/handlers/` | policy、confirmation、evidence、inference、storage handlers |
| `src/evidence/` | measurement log、component registry、session manager |
| `src/inference/` | risk encoder、risk head、shared-memory registry |
| `src/artifacts/` | protected artifact parsing 和 transaction helpers |
| `src/storage/` | sealed state、runtime state、witness coordination |
| `src/platform/` | crypto、sandbox、securec shim、CA bridge |
| `tests/` | C unit tests |
| `vendor/` | `cJSON` 和许可证 |

## 构建产物

| 产物 | 说明 |
|---|---|
| `build/mock_ta` | runtime simulator 主程序 |
| `build/libpolicy_core.so` | native policy path 使用的共享库 |
| `build/libca_client.so` | CA-TA bridge helper |

## Measurement points

runtime 会把下面这些对象纳入可观察状态：

- runtime binary
- `rules.json`
- `risk_encoder.json`
- `risk_head.bin`
- artifact provision / revoke
- component load / unload
- shared buffer register / bind / consume / zeroize / release

这些变化会体现在：

- `/api/attestation`
- `/api/measurement-log`
- `/api/components`

## Runtime 目录

| 路径 | 说明 |
|---|---|
| `secure_storage/` | root key、attestation key、rules、provisioned artifacts |
| `verifier/` | public key、runtime witness |
| `build/` | 编译产物 |

`make setup-ta` 会准备 `secure_storage/` 和 `verifier/`。这两个目录默认不提交到 Git。

## 这部分代码负责什么

- trusted-side classify / redact
- confirmation session 和 token issuance
- runtime measurement 和 component view
- sealed state 与 runtime witness
- prompt-bound secure inference
- shared buffer lifecycle

## 这部分代码不承诺什么

- 硬件隔离
- secure monitor 或 secure kernel
- 通用 Secure World 模型托管环境
- 设备级 remote attestation
