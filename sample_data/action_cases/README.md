## Action Cases

这个目录保存仓库共享的高风险 AI 动作样例。

当前原则只有两条：

- 文档、验证脚本、confirmation/API 相关测试尽量复用同一份 case
- case 必须忠实反映当前 runtime 真值，不夸大尚未实现的交易语义识别

`canonical_high_risk_action_approval.json` 的定位是：

- 它是当前默认的 canonical validation case
- 它证明 trusted approval artifact 可以落到中性的高风险 AI 动作
- 它证明结构化 `action_intent` / `egress intent` 已进入 trusted-side challenge / approve / replay 主链
- 它证明 trusted side 会对显式 intent 产出稳定的 `intent_adjudication`
- 它不意味着仓库已经有通用 action-semantics 模型

`long_structured_intent_approval.json` 的定位是：

- 它不是新的公开业务场景
- 它只锁住长度契约：
  - 预算内长 `action_intent.subject` / `egress.purpose` 不会在 trusted challenge 路径上晚失败
  - 超预算输入应在 API 边界被拒绝，而不是把 TA challenge 打崩

当前 case 之所以会进入保护路径，是因为它同时包含：

- AI 助手准备高风险动作摘要的语义
- 显式的结构化 `action_intent` / `egress intent`
- 当前规则已经支持的敏感字段，例如邮箱地址
