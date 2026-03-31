# 动作案例

这个目录放的是公开验证路径使用的标准 JSON case。

| case | 用途 |
| --- | --- |
| `canonical_high_risk_action_approval` | 主案例，覆盖完整批准路径 |
| `long_structured_intent_approval` | 边界案例，覆盖字段预算 |

## 这些 case 固定了什么

- `action_intent`
- `egress`
- trusted-side `intent_adjudication`
- `consistency_verdict`
- `execution_binding` 的期望形状

## 使用边界

- 不代表真实业务分布
- 不代表模型泛化能力
- 不代表仓库已经覆盖更大的产品范围
