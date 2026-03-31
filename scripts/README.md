# 脚本入口

先用 `Makefile`。`scripts/` 下面保留的是更低一级的运行和验证入口。

## 常用入口

| 命令 | 用途 |
| --- | --- |
| `make setup-ta` | 初始化 runtime material |
| `make start-ta` / `make stop-ta` | 管理 `mock_ta` |
| `make status` | 看 TA 状态 |
| `bash scripts/runtime/run_backend.sh` | 启动 backend |
| `make validate-control-plane` | 标准控制面验证 |
| `make validate-control-plane-live` | isolated replay |
| `make check-proof-path` | proof-path gate |

## 目录

| 目录 | 内容 |
| --- | --- |
| `scripts/runtime` | TA 管理、backend 启动辅助 |
| `scripts/validation` | 验证脚本和 isolated wrapper |
| `scripts/experiments` | 一次性实验脚本 |
| `scripts/benchmarks` | secure inference benchmark |

## 使用约束

- `scripts/validation/lib/` 只放 validation 的共享 helper。稳定入口仍然是 `Makefile` 和顶层 validation 脚本。
- validation 脚本会只对当前验证用的 runtime 打开 helper surfaces。
- helper 请求会被限制在 loopback。
- helper token 统一使用 `CONFIRMATION_API_AUTH_TOKEN`。未设置时，validation 脚本会为本次运行生成一个随机 token。
- `run_isolated_validation.sh` 会分配独立端口、独立 socket 和独立 runtime 目录。
- `run_backend.sh` 默认优先使用仓库内 `.venv`，并且能在 WSL 下查找 Windows 侧的 Ollama。
