# Trusted AI Runtime

`Trusted AI Runtime` 是一个面向高风险 AI 动作的 user-space Secure World runtime simulator。
它把动作授权、状态绑定和证据输出做成一条可运行的 control plane，并在 trusted side 保留一条窄而真实的 secure inference slice。

## 这仓库提供什么

- 高风险动作在进入较弱信任域前先经过 trusted approval
- approval token 绑定 `session_id`、`display_hash`、`runtime_binding_hash`、`action_intent_digest`、`egress_intent_digest`
- protected artifacts、component lifecycle、measurement chain 都有可查询的证据面
- prompt-bound secure inference 和 shared-buffer lifecycle 可以进入同一套 runtime evidence

## 总体架构

```mermaid
flowchart LR
    User[User or client] --> API[FastAPI API and orchestration]
    API --> Policy[Policy and intent normalization]
    Policy -->|AF_UNIX IPC| TA[mock_ta Secure World runtime]
    TA --> Evidence[Attestation and measurement surfaces]
    TA -->|approved or redacted prompt| Model[Ollama]
    Model --> Guard[Output governance and audit]
    Guard --> User
```

## 核心能力

- State-bound approval：批准结果和 live runtime state 绑定，旧 token 不能直接复用到新状态
- Intent binding：`action_intent` 和 `egress intent` 会参与 digest 和 trusted-side adjudication
- Boundary control：敏感输入可被拒绝、最小化后转发，或进入 challenge / approve / replay 流程
- Evidence surfaces：`/api/attestation`、`/api/measurement-log`、`/api/components`、confirmation APIs、`logs/audit.jsonl`
- Narrow secure inference：trusted side 可以执行 prompt encoder + risk head，并把 artifact measurement 暴露给 approval path

## 仓库结构

| 路径 | 作用 |
|---|---|
| `backend/` | FastAPI API、policy orchestration、runtime status 聚合 |
| `secure_engine/` | C 侧 Secure World runtime simulator、storage、measurement、confirmation |
| `ai_engine/` | risk encoder / head 的训练、导出和 benchmark 工具 |
| `scripts/` | runtime bring-up、validation、experiments、benchmarks |
| `sample_data/` | 默认验证样例和离线训练数据 |
| `docs/` | 使用说明、架构、安全模型、验证路径和示例 |

## 快速开始

```bash
make install
make check
make validate-control-plane
```

- `make check` 会自动执行 `make setup-ta`，clean checkout 可以直接进入默认质量门
- `make validate-control-plane` 会在需要时自动拉起 `mock_ta` 和 backend，并验证默认高风险动作授权主链
- 更完整的运行步骤见 [Getting Started](docs/getting-started.md)

## 主要验证入口

| 命令 | 说明 |
|---|---|
| `make check` | C tests、Python tests、ruff、code-size gate |
| `make validate-control-plane` | 默认高风险动作授权 dry-run |
| `make validate-control-plane-live` | 隔离端口和 runtime 目录下的完整 replay |
| `make validate-execution-evidence` | prompt / raw-vector execution evidence |
| `make validate-threat-cases` | 负路径和篡改用例 |
| `make check-security` | 在 `make check` 基础上继续跑 shell / deps / sanitizer / validation |

## 项目边界

### 范围内

- 高风险 AI 动作授权
- trusted-side action / egress intent binding
- runtime measurement、component lifecycle 和 approval evidence
- user-space secure inference slice

### 不覆盖

- 硬件 TEE、secure monitor、world switch
- 完整 secure kernel
- 通用 Secure World 模型托管平台
- 泛化能力很强的 AI 风险模型

## 文档地图

- [文档导航](docs/README.md)
- [Getting Started](docs/getting-started.md)
- [Architecture](docs/architecture.md)
- [Security Model](docs/security-model.md)
- [Configuration](docs/configuration.md)
- [Validation](docs/validation.md)
- [示例：高风险动作授权](docs/examples/high-risk-action-approval.md)
- [Secure Engine](secure_engine/README.md)
- [Scripts](scripts/README.md)

## License

Apache-2.0
