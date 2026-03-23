# Validation

Validation 是这个仓库的主证明路径。建议先跑仓库级质量门，再跑默认高风险动作授权验证。

## 推荐命令

| 命令 | 证明什么 |
|---|---|
| `make check` | 代码、测试和默认 runtime bootstrap 一致 |
| `make validate-control-plane` | 默认高风险动作授权主链可运行 |
| `make validate-control-plane-live` | 隔离环境下的完整 replay 主链 |
| `make validate-execution-evidence` | execution binding 和 compute evidence 一致 |
| `make validate-threat-cases` | 负路径和篡改用例会被拒绝 |
| `make check-security` | 把 shell、deps、sanitizer 和 validation 合并成一条更重的 gate |

## 默认验证样例

仓库默认使用：

- `sample_data/action_cases/canonical_high_risk_action_approval.json`
- `sample_data/action_cases/long_structured_intent_approval.json`

第一份样例覆盖 challenge / approve 主链。第二份样例锁定长度预算，确保较长的 `subject` 和 `egress.purpose` 仍然能走完整流程。

## 最短验证路径

```bash
make install
make check
make validate-control-plane
```

说明：

- `make check` 会自动执行 `make setup-ta`
- `make validate-control-plane` 会在需要时自动拉起 `mock_ta` 和 backend
- 如果已有运行中的 backend 不符合默认验证 profile，脚本会直接报告 blocker

## 手工 bring-up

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

终端 C：

```bash
make validate-control-plane
```

## 重点观察的证据

### `GET /api/attestation`

建议确认：

- `attestation_state`
- `secure_runtime.ready`
- `secure_runtime.binding_hash`
- `secure_runtime.encoder_measurement`
- `secure_runtime.head_measurement`
- `secure_runtime.storage.state`

### `GET /api/measurement-log`

建议确认：

- `pcr`
- `events`
- `runtime_generation`
- `component_load_epoch`

### `GET /api/components`

建议确认：

- `risk_encoder`
- `risk_head`
- `load_epoch`
- `storage.state`

## 默认授权流程会验证什么

- blocked prompt 会被拒绝
- 高风险动作会先进入 challenge-required path
- challenge 会返回 session、binding digests 和 runtime evidence
- approve 会返回 confirmation token 和 approval evidence
- replay 会使用批准后的 token 继续执行

## 常见失败

### secure inference artifacts 缺失

检查：

- `artifacts/secure_inference/risk_encoder.json`
- `artifacts/secure_inference/risk_head.bin`

`make setup-ta` 需要把这两份文件 provision 到 `secure_storage/models/`。

### 运行中的 backend 不是默认验证 profile

脚本会检查 `/api/validation/runtime`。如果现有实例没有启用默认 tee profile 或 secure inference readiness 不满足条件，validator 会提示并拒绝直接复用。

### 只想看完整 replay

运行：

```bash
make validate-control-plane-live
```

这条命令会使用独立端口、独立 socket 和独立 runtime 目录。

## 深一层的验证

- 想看 compute evidence：运行 `make validate-execution-evidence`
- 想看篡改和异常路径：运行 `make validate-threat-cases`
- 想把所有重型 gate 串起来：运行 `make check-security`
