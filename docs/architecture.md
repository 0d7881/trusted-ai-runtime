# 架构说明

这个仓库的公开主线只有一条：高风险请求进入受信确认路径，批准动作和 runtime 状态绑定，再把同一组 binding 带入回放。

## 分层图

```text
┌──────────────────────────────────────────────────────────────────────┐
│                          调用方 / HTTP 客户端                        │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                  FastAPI (`backend/app/api`)                         │
│  `/api/chat` │ `/api/confirmation/*` │ `/api/attestation` 等        │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│            服务层 (`backend/app/service`)                            │
│  policy evaluation │ confirmation orchestration │ runtime status     │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│             策略层 (`backend/app/policy`)                            │
│  classifier │ redactor │ output guard │ TEE client │ protocol helper │
└───────────────────────────────┬──────────────────────────────────────┘
                                │ AF_UNIX
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                 `mock_ta` (`secure_engine/`)                         │
│  confirmation │ measurement │ component registry │ sealed state      │
│  prompt encoder │ risk head │ attestation report │ session manager   │
└───────────────┬───────────────────────────────────────┬──────────────┘
                │                                       │
                │ 证据                                 │ 允许过边界的 prompt
                ▼                                       ▼
┌──────────────────────────────┐          ┌──────────────────────────────┐
│ `/api/attestation`           │          │ Ollama                        │
│ `/api/components`            │          │ 生成输出                      │
│ `/api/measurement-log`       │          └──────────────┬───────────────┘
│ challenge / approve payload  │                         │
└───────────────┬──────────────┘                         ▼
                └──────────────────────▶┌───────────────────────────────┐
                                        │ output governance + audit log │
                                        └───────────────────────────────┘
```

## 代码分工

| 目录 | 职责 |
| --- | --- |
| `backend/app/api` | HTTP surface、schema 校验、helper gate |
| `backend/app/service` | 请求编排和 confirmation 流程 |
| `backend/app/policy` | Python 策略逻辑、TEE client、协议辅助 |
| `secure_engine` | C 侧 runtime simulator |
| `ai_engine` | 数据准备、训练、导出、benchmark |
| `scripts/validation` | 验证脚本和 isolated replay |

## 请求路径

```text
prompt + action_intent
        │
        ▼
/api/chat
        │ 输入校验 + 规则分类
        ▼
service / policy
        │ bounded prompt observation
        ▼
mock_ta
        │ 生成 intent_binding / decision_binding
        │ 生成 execution_binding / runtime_binding_hash
        ▼
/api/confirmation/challenge
        │ 返回 session、digest、evidence
        ▼
/api/confirmation/approve
        │ 发放 confirmation token
        ▼
replay
        │ 重新检查 token 和 runtime state
        ▼
Ollama
        │
        ▼
output governance
        │
        ▼
audit log + response
```

`mock_ta` 会输出 `intent_adjudication`。里面包含 `consistency_verdict`。这一步只基于有限模式匹配。

## 证据面

| 证据面 | 主要内容 |
| --- | --- |
| `/api/attestation` | attestation state、binding hash |
| `/api/components` | measurement、load epoch |
| `/api/measurement-log` | ordered event trail |
| challenge / approve payload | digest、binding、generation |
| `logs/audit.jsonl` | 请求和回放日志 |

## helper surface

`/api/validation/runtime` 和 confirmation helper endpoints 属于本地验证面。默认 backend 配置不会打开它们。validation 脚本会在 loopback 上启用它们，并为本次运行提供 shared token。

## 部署形态

常见用法是 backend 和 `mock_ta` 跑在 WSL2，Ollama 跑在 Windows。`scripts/runtime/run_backend.sh` 会在 WSL 下优先尝试 `host.docker.internal`，再回退到默认网关。
