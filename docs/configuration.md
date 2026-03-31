# 配置参考

这个仓库的配置层很薄，重点是区分公开基线、本地调试基线和验证脚本注入的临时配置。

## 配置来源

| 来源 | 作用 |
| --- | --- |
| 代码默认值 | 没有 `.env` 时的兜底配置 |
| `backend/.env.example` | 公开基线 |
| `backend/.env.local.example` | 本地调试基线 |
| validation overlay | `make validate-*` 注入的临时配置 |

`backend/.env.example` 和 validation overlay 的职责不同：

- `.env.example` 用来描述公开主线的默认姿态。
- validation overlay 用来给 proof-path automation 提供 helper surface、token 和隔离运行环境。

## helper surface 相关变量

| 变量 | 默认值 |
| --- | --- |
| `ENABLE_CONFIRMATION_HELPER_SURFACES` | `false` |
| `CONFIRMATION_HELPER_LOCALHOST_ONLY` | `true` |
| `CONFIRMATION_API_AUTH_TOKEN` | 空字符串 |

validation 脚本会优先读取 `CONFIRMATION_API_AUTH_TOKEN`。如果没有设置，就为本次运行生成一个随机 token。

手动访问 helper endpoints 时，至少要设置：

```bash
export ENABLE_CONFIRMATION_HELPER_SURFACES=true
export CONFIRMATION_HELPER_LOCALHOST_ONLY=true
export CONFIRMATION_API_AUTH_TOKEN="local-proof-token"
```

## 高信号变量

| 变量 | 公开主线常见值 |
| --- | --- |
| `POLICY_ENGINE` | `tee` |
| `ENDPOINT_TRUST_LEVEL` | `public_cloud` |
| `REQUIRE_TRUSTED_CONFIRMATION` | `true` |
| `ENABLE_SECURE_INFERENCE_CLASSIFIER` | `true` |
| `TA_SOCKET_PATH` | `/tmp/tagw_ta.sock` |
| `TA_VERIFIER_DIR` | `secure_engine/verifier` |
| `TA_REQUIRE_ATTESTATION_VERIFICATION` | `true` |
| `OLLAMA_MODEL` | `qwen3.5:9b` |

这些变量直接决定公开主线会不会走进 trusted confirmation path，以及 attestation 和 secure inference 是否可用。

## 运行目录

- `secure_engine/build/`：`mock_ta`、`libpolicy_core.so` 等编译产物
- `secure_engine/secure_storage/`：sealed state、attestation key、rules、模型文件
- `secure_engine/verifier/`：verifier public key 和 runtime witness
- `artifacts/secure_inference/`：导出的 encoder 和 risk head
- `logs/`：运行和验证日志

`make setup-ta` 会同步或重建 runtime material。

## WSL 和 Ollama

backend 跑在 WSL、Ollama 跑在 Windows 是当前常见形态。`scripts/runtime/run_backend.sh` 在 `OLLAMA_BASE_URL` 未设置时，会先尝试 `host.docker.internal`，再尝试默认网关。
