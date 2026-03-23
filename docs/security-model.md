# Security Model

## 保护目标

| 目标 | 说明 |
|---|---|
| 高风险动作授权 | 高风险动作进入较弱信任域前需要经过 trusted approval |
| Confirmation material | `session_id`、`capability`、`action_digest`、`display_hash`、binding digests |
| Runtime state | measurement、generation、component state、storage witness |
| Protected artifacts | `risk_encoder.json`、`risk_head.bin` |
| Shared buffers | register / bind / consume / zeroize / release 生命周期 |
| Audit evidence | append-only audit chain 和可选 secure-side HMAC |

## 攻击者模型

| 角色 | 能力 | 关注点 |
|---|---|---|
| 恶意用户 | 构造 prompt、绕过确认、伪造输入 | 越权执行、外泄敏感上下文 |
| 不可信模型 | 返回不安全输出 | 泄漏、误导、重发敏感内容 |
| 本地攻击者 | 观察 socket、文件、进程 | replay、替换 artifacts、篡改 runtime state |
| 重放攻击者 | 复用旧 approval material | 把一次批准挪到另一条请求或旧状态上 |

## 信任边界

### TB1: User -> Runtime API

- 输入可能包含 prompt injection、敏感信息、显式 `action_intent`
- API 负责解析、限长、鉴权和 route orchestration

### TB2: Normal World -> Secure World Runtime

- `mock_ta` 处理 classify、redact、attest、confirmation、artifact lifecycle、secure inference
- 这是 approval binding 和 runtime evidence 的核心边界

### TB3: Runtime -> Untrusted Model

- 只有允许过边界的 prompt 才会发送给模型
- `public_cloud` 路径下会优先走 minimization 和 trusted approval

### TB4: Model Output -> Runtime Governance

- 模型输出返回后仍要经过 output guard
- 审计链记录 route、hash 和 evidence metadata

## 主要防线

| 风险 | 防线 | 可观察证据 |
|---|---|---|
| Prompt injection | Secure World classifier 先于模型调用 | `/api/attestation`、validation negative cases |
| 敏感上下文直出边界 | route decision + redaction | `/api/chat` route、audit metadata |
| 跳过 trusted approval | challenge / approve / replay | confirmation APIs、`428` path |
| Token replay | `action_digest`、`display_hash`、runtime binding、intent digests | challenge / approve 响应 |
| Artifact downgrade | artifact measurement + component state | `/api/attestation`、`/api/components` |
| Buffer residue | shared-memory lifecycle + zeroize | measurement log、shared-buffer validation |
| 输出重发敏感值 | output guard | API 输出与 audit metadata |
| 审计篡改 | hash chain + secure-side HMAC | `logs/audit.jsonl` |

## 仓库已经证明的能力

- 高风险动作可以绑定 live runtime state 再被批准
- `action_intent` 和 `egress intent` 已经进入 trusted-side evidence
- protected artifacts 会进入 measurement 和 component view
- prompt-bound secure inference 可以和 approval evidence 对齐
- rollback-evident runtime state 依赖 sealed state + verifier witness

## 剩余风险

- 没有硬件隔离，也没有 secure monitor / secure kernel
- local quote verification 仍是本地 verifier 模型，不是设备级 remote attestation
- secure inference 仍是窄 risk-head slice，不是通用模型执行环境
- output guard 不是语义级泄漏分析器
- 离线训练样本很小，benchmark 结果只说明切片可运行

## 演进方向

- 把 action / egress intent 继续做深成 trusted-side first-class object
- 强化 measurement-bound storage semantics
- 细化 protected artifact lifecycle
- 把 shared-buffer 和 compute evidence 的关联做得更强
