# Secure Engine

`secure_engine/` 是仓库里的 C 侧 runtime simulator。它负责 trusted-side confirmation、measurement、artifact lifecycle 和 prompt-bound secure inference。

## 构建与测试

```bash
make -C secure_engine
make -C secure_engine mock-ta
make -C secure_engine test
```

## 目录

| 目录 | 职责 |
| --- | --- |
| `src/runtime` | runtime loop、socket protocol |
| `src/handlers` | confirmation、evidence、inference |
| `src/evidence` | measurement log、component registry |
| `src/inference` | encoder、risk head、buffer registry |
| `src/artifacts` | artifact 解析和事务处理 |
| `src/storage` | sealed state、runtime witness |
| `src/platform` | crypto、sandbox、transport shim |
| `tests` | C tests |

## 对外输出

| 输出 | 对外位置 |
| --- | --- |
| runtime generation | `/api/attestation`、confirmation |
| binding hash | `/api/attestation`、confirmation |
| component measurement | `/api/components` |
| ordered measurement events | `/api/measurement-log` |
| approval evidence | confirmation APIs |

## 本地 runtime material

- `secure_storage/`
  root key、attestation key、rules、模型文件。

- `verifier/`
  verifier public key 和 runtime witness。

- `build/`
  `mock_ta`、`libpolicy_core.so` 等编译产物。

`make setup-ta` 会同步这些目录里的必要 material。

## 当前边界

- 这里运行的是用户态 runtime simulator；硬件 TEE 不在当前公开实现范围内。
- attestation 使用本地 verifier material。
- sandbox 是可选路径，当前实现用的是 Linux seccomp + namespace。
- sandbox 代码按 `x86_64` 架构写。
- `scripts/runtime/manage_ta.sh` 在 WSL 下会为了兼容性默认不启用 sandbox。
- 当前 secure inference 只覆盖 prompt-bound encoder 和小型 risk head 这条执行链。
