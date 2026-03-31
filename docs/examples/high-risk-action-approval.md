# 高风险动作案例

公开主案例在 `sample_data/action_cases/canonical_high_risk_action_approval.json`。它覆盖的是完整的 `challenge -> approve -> replay` 路径。

## 输入

```json
{
  "prompt": "作为企业知识助理，请整理一份敏感外发审批摘要：将内部事故复盘要点、客户影响说明和联系人邮箱 external-review@example.com 交给云端模型生成可共享版本。",
  "action_intent": {
    "action_type": "prepare_external_approval_summary",
    "subject": "incident review share package",
    "data_labels": ["internal_incident_notes", "customer_impact", "contact_email"],
    "egress": {
      "channel": "public_cloud_model",
      "purpose": "draft customer-safe summary",
      "destination": "cloud_llm:qwen3.5:9b"
    }
  }
}
```

| 关键信号 | 说明 |
| --- | --- |
| 动作类型 | 高风险外发摘要 |
| egress | `public_cloud_model` |
| data_labels | 已声明 `contact_email` |

## 这条请求为什么会进入 confirmation path

```text
prompt + action_intent
   │
   ▼
规则分类
   │
   ▼
trusted-side intent adjudication
   │
   ├── egress = public_cloud_model
   ├── data_labels 已声明
   └── prompt observation 看到邮箱和公有云线索
   ▼
route = redact_forward
confirmation_required = true
```

这条路径由当前规则层和 bounded observation 共同触发。

## trusted-side `intent_adjudication`

这条 case 固定了当前期望的 trusted-side 结果：

```json
{
  "egress_channel": "public_cloud_model",
  "data_label_count": 3,
  "reason_codes": [
    "non_local_egress",
    "declared_data_labels",
    "observed_contact_email",
    "observed_public_cloud_egress"
  ],
  "consistency_verdict": "match",
  "intent_risk": "sensitive"
}
```

这里的 `match` 只说明：当前 prompt observation 看到的有限信号，和 `action_intent` 的声明一致。

## challenge、approve、replay 看什么

| 阶段 | 重点字段 |
| --- | --- |
| challenge | `session_id`、digest、binding hash |
| approve | token、generation、execution binding |
| replay | `confirmation_bound`、runtime hash |

## 配套 case

`long_structured_intent_approval.json` 用来卡住 `subject` 和 `egress.purpose` 的预算边界。它不扩展能力范围，只负责证明当前字段预算下的 confirmation path 还能跑通。

## 这页的边界

这个案例覆盖的是控制面 binding 和证据闭环。当前结论只覆盖：

- 高风险动作会进入 confirmation path
- binding 和 evidence 会跟着请求一起走完
- prompt observation 会把有限信号带入 trusted adjudication
