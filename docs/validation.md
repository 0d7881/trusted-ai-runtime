# 验证路径

validation 命令组是这个仓库的验证主线。公开文档里提到的命令，应该都能对上当前代码和当前证据面。

## 命令关系

```text
make check
   │
   └── make check-proof-path
            ├── contracts
            ├── proof-path tests
            ├── canonical control plane live replay
            ├── long structured intent dry-run
            ├── execution evidence
            └── shared-buffer lineage

make check-security
   ├── make check
   ├── check-shell-scripts
   ├── check-python-deps
   ├── secure_engine sanitize
   ├── valgrind-fresh（如果本机已安装）
   ├── make validate-threat-cases
   ├── make validate-control-plane
   └── make validate-execution-evidence
```

## 命令说明

| 命令 | 覆盖面 |
| --- | --- |
| `make check` | 默认质量门 |
| `make check-proof-path` | contracts、proof-path tests、live replay、long structured dry-run、execution evidence、shared-buffer lineage |
| `make validate-control-plane` | 标准高风险批准流，默认 dry-run |
| `make validate-control-plane-live` | 隔离环境里的完整 replay |
| `make validate-execution-evidence` | execution evidence 对齐 |
| `make validate-threat-cases` | 负路径和篡改路径 |
| `make check-security` | `make check` 之外再跑 shell、依赖、sanitize、threat cases 和额外 validation |

`make check` 会覆盖 C build and test、Ruff、`mypy`、`lint-imports`、proof-path gate、pytest、code-size gate。

`make validate-threat-cases` 不在 `make check` 里。它属于 `make check-security` 的扩展验证。

## 验证 runtime 配置

validation 脚本会把运行时拉到这组配置上：

- `POLICY_ENGINE=tee`
- `ENDPOINT_TRUST_LEVEL=public_cloud`
- `REQUIRE_TRUSTED_CONFIRMATION=true`
- `ENABLE_SECURE_INFERENCE_CLASSIFIER=true`
- `ENABLE_CONFIRMATION_HELPER_SURFACES=true`
- `CONFIRMATION_HELPER_LOCALHOST_ONLY=true`
- `CONFIRMATION_API_AUTH_TOKEN=<显式值或随机值>`

`backend/.env.example` 故意不打开 helper surfaces。helper 配置由 validation overlay 接管。

## 最小验证路径

```bash
make install
cp backend/.env.example .env
set -a
. ./.env
set +a
make check
make validate-control-plane
```

如果你想固定 helper token，先导出：

```bash
export CONFIRMATION_API_AUTH_TOKEN="local-proof-token"
make validate-control-plane
```

## 标准案例

当前公开 case 只有两条：

- `sample_data/action_cases/canonical_high_risk_action_approval.json`
  主案例，覆盖 challenge、approve、replay。

- `sample_data/action_cases/long_structured_intent_approval.json`
  边界案例，锁定 `subject` 和 `egress.purpose` 的预算。

这两条 case 都固定了 trusted-side `intent_adjudication`，包括 `reason_codes` 和 `consistency_verdict`。

## 证据检查

| surface | 重点字段 |
| --- | --- |
| `/api/validation/runtime` | `canonical_validation_ready` |
| `/api/attestation` | attestation_state、binding hash |
| `/api/measurement-log` | runtime_generation、buffer_epoch |
| `/api/components` | measurement、load epoch |

## 手动启动

先起 runtime：

```bash
make build-ta
make setup-ta
./secure_engine/build/mock_ta /tmp/tagw_ta.sock \
  --storage secure_engine/secure_storage \
  --verifier secure_engine/verifier
```

再起 backend：

```bash
export POLICY_ENGINE="tee"
export ENDPOINT_TRUST_LEVEL="public_cloud"
export REQUIRE_TRUSTED_CONFIRMATION="true"
export ENABLE_SECURE_INFERENCE_CLASSIFIER="true"
export ENABLE_CONFIRMATION_HELPER_SURFACES="true"
export CONFIRMATION_HELPER_LOCALHOST_ONLY="true"
export CONFIRMATION_API_AUTH_TOKEN="local-proof-token"
bash scripts/runtime/run_backend.sh
```

## 常见阻塞

### secure inference artifacts 缺失

```bash
./.venv/bin/python3 ai_engine/data/prepare_risk_dataset.py
./.venv/bin/python3 ai_engine/training/train_risk_encoder_head.py
./.venv/bin/python3 ai_engine/export/export_secure_inference_artifacts.py
```

当前公开数据集规模是 `96` 条 train、`32` 条 eval。

### runtime profile 漂移

如果 `/api/validation/runtime` 返回 blocker，先重新加载 `backend/.env.example`，或者直接让 validation 脚本自带运行时。

### 只看完整回放

```bash
make validate-control-plane-live
```
