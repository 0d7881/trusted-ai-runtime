# Architecture

## 系统概览

Trusted AI Runtime 由四个部分组成：

- `backend/`：FastAPI API、policy orchestration、runtime status 聚合
- `secure_engine/`：C 侧 Secure World runtime simulator
- `ai_engine/`：risk encoder / head 的训练与导出工具
- `scripts/validation/`：把运行中的系统拉回可复验状态的验证入口

## 组件关系

```mermaid
flowchart LR
    User[Client] --> API[FastAPI API]
    API --> Orchestrator[Policy orchestration]
    Orchestrator -->|AF_UNIX IPC| TA[mock_ta]
    TA --> Attest[Attestation and measurement]
    TA --> Confirm[Confirmation and evidence]
    TA -->|approved or redacted prompt| Ollama[Ollama]
    Ollama --> Guard[Output governance]
    Guard --> Audit[Audit chain]
    Guard --> User
```

## 部署拓扑

仓库的常见运行形态是：

- WSL2 内运行 `backend`、`mock_ta` 和 validation scripts
- Windows 侧运行 Ollama
- backend 通过 HTTP 调用 Ollama
- backend 和 `mock_ta` 之间通过 Unix socket 通信

这套拓扑足够验证 runtime state、approval binding 和 protected artifact evidence。

## 核心组件

| 组件 | 职责 | 关键产物 |
|---|---|---|
| FastAPI API | 接收请求、解析输入、组织 challenge / approve / replay | route、API response、audit metadata |
| Policy orchestration | 组合 classify、redact、intent normalization、output guard | `decision_binding`、request route |
| `mock_ta` | trusted-side classify、confirmation、attestation、measurement、secure inference | `runtime_binding_hash`、session、artifacts、component state |
| Ollama | 不可信模型执行环境 | completion |
| Validation scripts | 拉起隔离环境并验证主链 | dry-run / live replay receipts |

## 请求流程

```mermaid
sequenceDiagram
    participant Client
    participant API as FastAPI API
    participant TA as mock_ta
    participant Model as Ollama

    Client->>API: POST /api/chat
    API->>TA: classify + normalize action_intent
    TA-->>API: route and runtime evidence
    alt challenge required
        API-->>Client: 428 + challenge details
        Client->>API: POST /api/confirmation/challenge
        API->>TA: open confirmation session
        TA-->>API: session, digests, runtime binding
        Client->>API: POST /api/confirmation/approve
        API->>TA: verify and issue confirmation token
        TA-->>API: token + approval evidence
        Client->>API: POST /api/chat with token
    end
    API->>Model: approved or redacted prompt
    Model-->>API: completion
    API-->>Client: response + audit metadata
```

## Runtime 保证

### 1. 批准绑定 live runtime state

- approval path 会返回 `runtime_binding_hash`
- replay 会验证 state、display 和 digest 是否一致

### 2. 动作语义进入 trusted side

- `action_intent` 和 `egress intent` 会参与 digest
- trusted side 会输出 `intent_adjudication`

### 3. Protected artifacts 可见

- `risk_encoder` 和 `risk_head` 会被测量并进入 component view
- approval path 可以带回相关 measurement 和 load epoch

### 4. Buffer 生命周期显式建模

- shared-memory path 有 register / bind / consume / zeroize / release 语义
- 对应事件会进入 measurement log

### 5. 审计链只保存必要证据

- 审计链记录 route、hash 和关键 metadata
- 可选 secure-side HMAC 负责补强完整性

## 证据面

| 接口 | 说明 |
|---|---|
| `GET /api/attestation` | runtime readiness、binding hash、artifact measurement、storage state |
| `GET /api/measurement-log` | measurement chain 和事件列表 |
| `GET /api/components` | protected components 的状态和 load epoch |
| `POST /api/confirmation/challenge` | session、digests、runtime evidence |
| `POST /api/confirmation/approve` | confirmation token 和 approval evidence |
| `logs/audit.jsonl` | append-only audit trail |

## 与真实 TEE 的关系

| 这里的实现 | 对应概念 | 说明 |
|---|---|---|
| `mock_ta` | secure-side runtime | user-space simulator |
| Unix socket IPC | CA-TA boundary | 用宿主 OS 提供 transport |
| `secure_storage/` + `verifier/` | storage + witness | rollback-evident local model |
| local quote verification | attestation proof | 本地 verifier，不是设备级 remote attestation |

## 模块阅读顺序

- 第一次读仓库：先看 [README](../README.md)
- 想知道怎么跑：看 [Getting Started](getting-started.md)
- 想判断安全边界：看 [Security Model](security-model.md)
- 想复验主链：看 [Validation](validation.md)
