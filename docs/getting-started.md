# 快速开始

这页只做一件事：从干净工作树走到一条能复验的控制面验证路径。

## 前提

- Linux 或 WSL2。仓库脚本按 Linux shell 组织。
- Python 3.12+
- `gcc`、`make`、`jq`
- Ollama。常见模型名是 `qwen3.5:9b`，可以跑在 Windows 侧。

## 1. 安装依赖

```bash
make install
```

这会创建仓库内的 `.venv`，并安装 backend、测试和验证依赖。

## 2. 加载公开基线

```bash
cp backend/.env.example .env
set -a
. ./.env
set +a
```

这份基线会打开公开主线需要的控制面配置，同时保持 helper surfaces 关闭。

## 3. 先跑默认质量门

```bash
make check
```

当前 `make check` 会依次执行：

1. `make setup-ta`
2. `make -C secure_engine all`
3. `make -C secure_engine test`
4. `ruff check`
5. `ruff format --check`
6. `mypy`
7. `lint-imports`
8. `make check-proof-path`
9. `pytest`
10. `make check-code-size`

## 4. 跑标准控制面验证

```bash
make validate-control-plane
```

这条命令会复用现有的标准验证 runtime；如果当前环境不满足条件，它会自动拉起一套验证 runtime。验证脚本的 overlay 会做这些事：

- 打开 helper surfaces
- 限制 helper 请求必须来自 loopback
- 注入 `CONFIRMATION_API_AUTH_TOKEN`
- 根据命令选择 live Ollama 或本地 stub

如果环境里没有设置 `CONFIRMATION_API_AUTH_TOKEN`，脚本会为本次运行生成一个随机 token。

想看完整隔离回放，用这条：

```bash
make validate-control-plane-live
```

它会使用独立端口、独立 socket、独立 verifier 目录和本地 Ollama stub。

## 5. 看证据面

验证跑起来以后，先看这三个公开 surface：

```bash
curl -s http://127.0.0.1:8000/api/attestation | jq
curl -s http://127.0.0.1:8000/api/components | jq
curl -s http://127.0.0.1:8000/api/measurement-log | jq
```

`/api/validation/runtime` 是 helper surface，不属于默认公开基线。手动查询时要先打开 helper 开关，并带上 shared token：

```bash
curl -s http://127.0.0.1:8000/api/validation/runtime \
  -H "X-Confirmation-Auth: ${CONFIRMATION_API_AUTH_TOKEN}" | jq
```

## 6. 手动拉起运行时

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
bash scripts/runtime/run_backend.sh
```

如果你要手动访问 helper endpoints，需要在启动 backend 之前显式设置：

```bash
export ENABLE_CONFIRMATION_HELPER_SURFACES=true
export CONFIRMATION_HELPER_LOCALHOST_ONLY=true
export CONFIRMATION_API_AUTH_TOKEN="local-proof-token"
```

接着看 [验证路径](validation.md) 和 [架构说明](architecture.md)。手动调参数时再回来看 [配置参考](configuration.md)。
