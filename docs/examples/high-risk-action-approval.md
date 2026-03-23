# 示例：高风险动作授权

默认样例文件：

- `sample_data/action_cases/canonical_high_risk_action_approval.json`

这个例子覆盖一条完整的高风险 AI 动作授权流程：请求方准备一份包含敏感上下文的对外摘要，在把内容交给较弱信任域模型前，先走 trusted challenge / approve / replay。

## 这个例子为什么保留在仓库里

- 它能稳定触发 `redact_forward`
- 它能稳定进入 challenge / approve 主流程
- 它会同时带上 `action_intent` 和 `egress intent`
- 它能把 approval、artifact measurement、component state、attestation 串成一条可验证链路

## 输入结构

样例固定包含四类信息：

- 一段要交给模型继续加工的动作摘要请求
- 显式 `action_intent`
- 显式 `egress intent`
- 至少一个敏感字段和 `public_cloud` trust level

## 交互流程

```mermaid
sequenceDiagram
    participant Client
    participant API as FastAPI API
    participant TA as mock_ta
    participant Model as Ollama

    Client->>API: POST /api/chat
    API->>TA: classify + normalize intent
    TA-->>API: challenge required
    API-->>Client: 428 + challenge details
    Client->>API: POST /api/confirmation/challenge
    API->>TA: open confirmation session
    TA-->>API: session, digests, runtime evidence
    Client->>API: POST /api/confirmation/approve
    API->>TA: verify and issue confirmation token
    TA-->>API: approval token + evidence
    Client->>API: POST /api/chat with token
    API->>Model: redacted prompt
    Model-->>API: completion
    API-->>Client: response + audit metadata
```

## 关键证据

这个例子里最值得观察的字段有：

- `runtime_binding_hash`
- `decision_binding`
- `intent_binding`
- `intent_adjudication`
- `execution_binding`
- `approval_generation`
- `attestation_state`

这些字段分别回答：

- 批准绑定的是哪一份 live runtime state
- trusted side 看到的动作和外发语义是什么
- approval 对应的是哪一条 compute path
- 当时的 artifacts 和 component lifecycle 是什么状态

## 适用边界

- 这是默认验证样例，不是行业产品流程
- 样例目标是覆盖授权链、状态绑定和证据输出
- 样例不会把仓库包装成邮件网关、DLP 平台或通用 action understanding 系统
