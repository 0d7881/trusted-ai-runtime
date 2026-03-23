# Getting Started

## 运行环境

- WSL2 Ubuntu 或等价的 Linux 环境
- Python 3.12+
- `gcc`、`make`、`jq`
- 可选：Windows 侧 Ollama，默认模型常用 `qwen3.5:9b`

## 1. 安装依赖

```bash
make install
```

这一步会创建仓库 `.venv`，并安装 backend、测试和验证所需依赖。

## 2. 跑基础质量门

```bash
make check
```

这条命令会自动执行 `make setup-ta`，然后运行：

- `secure_engine` C tests
- Python tests
- `ruff check`
- `ruff format --check`
- code-size gate

## 3. 启动默认 runtime

终端 A：

```bash
make build-ta
make setup-ta
./secure_engine/build/mock_ta /tmp/tagw_ta.sock \
  --storage secure_engine/secure_storage \
  --verifier secure_engine/verifier
```

终端 B：

```bash
export POLICY_ENGINE="tee"
export ENDPOINT_TRUST_LEVEL="public_cloud"
export REQUIRE_TRUSTED_CONFIRMATION="true"
export ENABLE_SECURE_INFERENCE_CLASSIFIER="true"
export TA_SOCKET_PATH="/tmp/tagw_ta.sock"
export TA_VERIFIER_DIR="secure_engine/verifier"
export TA_REQUIRE_ATTESTATION_VERIFICATION="true"
export CONFIRMATION_API_AUTH_TOKEN="trusted-ai-runtime-local"

bash scripts/runtime/run_backend.sh
```

## 4. 运行默认验证

终端 C：

```bash
make validate-control-plane
```

这条命令会验证默认高风险动作授权主链，包括：

- `/api/attestation`
- `/api/measurement-log`
- `/api/components`
- challenge / approve 主流程
- 默认 action example 的 state-bound approval

## 5. 看一眼证据面

```bash
curl -s http://127.0.0.1:8000/api/attestation \
  -H "X-Confirmation-Auth: trusted-ai-runtime-local" | jq
```

建议优先确认这些字段：

- `attestation_state`
- `secure_runtime.ready`
- `secure_runtime.binding_hash`
- `secure_runtime.encoder_measurement`
- `secure_runtime.head_measurement`

## 下一步

- 需要理解系统结构：看 [Architecture](architecture.md)
- 需要调整环境变量：看 [Configuration](configuration.md)
- 需要完整复验主链：看 [Validation](validation.md)
- 需要从样例理解 challenge / approve：看 [示例：高风险动作授权](examples/high-risk-action-approval.md)
