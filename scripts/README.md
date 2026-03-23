# Scripts

日常使用优先走 `Makefile`。这个目录保留底层脚本，适合需要单独 bring-up、隔离验证或跑实验时使用。

## 常用入口

| 入口 | 对应脚本 | 用途 |
|---|---|---|
| `make setup-ta` | `scripts/runtime/setup_ta.sh` | 初始化 `secure_storage/` 和 `verifier/` |
| `make start-ta` / `make stop-ta` / `make status` | `scripts/runtime/manage_ta.sh`、`scripts/runtime/status.sh` | 管理 runtime 进程 |
| `make validate-control-plane` | `scripts/validation/validate_control_plane.sh` | 默认高风险动作授权 dry-run |
| `make validate-control-plane-live` | `scripts/validation/run_isolated_validation.sh` | 在隔离端口和目录下跑完整 replay |
| `make check-security` | 多个 validation scripts | 更完整的仓库级安全检查 |

## `runtime/`

| 脚本 | 作用 |
|---|---|
| `run_backend.sh` | 用仓库 `.venv` 启动 FastAPI backend |
| `setup_ta.sh` | 生成或同步 TA storage、attestation material、provisioned artifacts |
| `manage_ta.sh` | 以后台进程方式启动、停止或查看 `mock_ta` |
| `status.sh` | 汇总 backend、mock TA、attestation 和 secure inference 状态 |
| `env_helpers.sh` | runtime 脚本共享的环境变量和路径辅助函数 |

## `validation/`

| 脚本 | 作用 |
|---|---|
| `validate_control_plane.sh` | challenge / approve / replay 主链验证 |
| `validate_execution_evidence.sh` | execution binding 和 compute evidence |
| `validate_shared_buffer_lineage.sh` | shared buffer 生命周期 |
| `validate_threat_cases.sh` | negative cases 和篡改路径 |
| `run_isolated_validation.sh` | 分配独立端口、socket、storage、verifier 和 Ollama stub |
| `run_proof_path_gate.sh` | proof-path 套件入口 |

## `experiments/` 与 `benchmarks/`

- `experiments/`：攻击面、负路径和快速实验脚本
- `benchmarks/`：secure inference slice 的 benchmark 入口

这些脚本服务开发、验证和局部实验。对外证明路径仍以 [Validation](../docs/validation.md) 和对应 `make` targets 为准。
