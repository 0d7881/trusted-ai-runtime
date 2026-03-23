# Configuration

## 运行拓扑

最常见的组合是：

- WSL2 内运行 backend 和 `mock_ta`
- Windows 侧运行 Ollama
- backend 通过 `OLLAMA_BASE_URL` 连接到模型服务

如果 WSL 内的 `http://localhost:11434` 无法访问 Windows Ollama，优先使用 `http://host.docker.internal:11434`。

## 常用环境变量

| 变量 | 默认值 | 作用 |
|---|---|---|
| `POLICY_ENGINE` | `tee` | 选择 tee 或 native policy path |
| `ENDPOINT_TRUST_LEVEL` | `public_cloud` | 决定 route 和 redaction / approval 策略 |
| `REQUIRE_TRUSTED_CONFIRMATION` | `true` | 高风险动作是否强制 challenge / approve |
| `ENABLE_SECURE_INFERENCE_CLASSIFIER` | `true` | 是否启用 trusted-side encoder + risk head |
| `TA_SOCKET_PATH` | `/tmp/tagw_ta.sock` | backend 到 `mock_ta` 的 Unix socket |
| `TA_VERIFIER_DIR` | `secure_engine/verifier` | quote 验证和 runtime witness 目录 |
| `TA_REQUIRE_ATTESTATION_VERIFICATION` | `true` | 是否要求本地验证通过后再信任 attestation |
| `CONFIRMATION_API_AUTH_TOKEN` | `trusted-ai-runtime-local` | confirmation 和 validation helper 的鉴权头 |
| `OLLAMA_BASE_URL` | 自动探测 | Ollama 地址 |
| `OLLAMA_MODEL` | `qwen3.5:9b` | 默认模型名 |

## 推荐 profile

### 本地检查 profile

```bash
export POLICY_ENGINE="tee"
export ENDPOINT_TRUST_LEVEL="local"
export REQUIRE_TRUSTED_CONFIRMATION="false"
export ENABLE_SECURE_INFERENCE_CLASSIFIER="true"
```

### 默认高风险动作授权 profile

```bash
export POLICY_ENGINE="tee"
export ENDPOINT_TRUST_LEVEL="public_cloud"
export REQUIRE_TRUSTED_CONFIRMATION="true"
export ENABLE_SECURE_INFERENCE_CLASSIFIER="true"
export TA_SOCKET_PATH="/tmp/tagw_ta.sock"
export TA_VERIFIER_DIR="secure_engine/verifier"
export TA_REQUIRE_ATTESTATION_VERIFICATION="true"
export CONFIRMATION_API_AUTH_TOKEN="trusted-ai-runtime-local"
```

## Runtime 目录

| 路径 | 作用 |
|---|---|
| `secure_engine/build/` | C 构建产物 |
| `secure_engine/secure_storage/` | root key、attestation key、rules、provisioned artifacts |
| `secure_engine/verifier/` | verifier public key、runtime witness |
| `artifacts/secure_inference/` | encoder / head 的导出结果 |
| `logs/` | audit outputs |

## `make setup-ta` 会准备什么

```bash
make setup-ta
```

这条命令会：

- 生成或复用 `root_key`
- 生成或复用 `attest_private.pem`
- 同步 `verifier/attest_public.pem`
- 重置 `runtime_state.sealed`
- 重置 `runtime_state_witness.jsonl`
- 拷贝 `rules.json`
- 把 `artifacts/secure_inference/` 下的 encoder / head provision 到 `secure_storage/models/`

`make check` 和 `make check-security` 都会先执行这一步。

## 常见配置点

### 自定义 verifier 目录

```bash
export TA_VERIFIER_DIR="/path/to/verifier"
```

backend 会默认从 `$TA_VERIFIER_DIR/attest_public.pem` 读取验证公钥。

### 直接覆盖 attestation 公钥路径

```bash
export TA_ATTESTATION_PUBLIC_KEY_PATH="/path/to/attest_public.pem"
```

只有在 verifier 目录布局与默认约定不同的时候才需要这项配置。

### 旧 `.venv` shebang 路径失效

如果仓库路径改过，而 `.venv/bin/pytest`、`.venv/bin/uvicorn` 还引用旧绝对路径，优先使用：

```bash
.venv/bin/python3 -m pytest
.venv/bin/python3 -m uvicorn backend.app.main:app
```

仓库里的 `make` targets 已经按这个方式调用 Python 入口。
