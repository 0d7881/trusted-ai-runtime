# 安全边界

这个仓库当前保护的是一组很具体的对象：批准动作、runtime state、protected artifacts，以及把这些对象串起来的回放证据。

## 保护对象

- confirmation material：定义这次批准到底绑定了什么。
- `runtime_binding_hash`：阻止旧 token 跨 runtime state 复用。
- protected artifacts：把 encoder 和 risk head 的版本信息带进证据面。
- measurement log：保留 runtime event 的顺序轨迹。
- audit log：保留请求和回放日志。

## 信任边界

```text
┌──────────────────────────────────────────────────────────────────────┐
│                              调用方                                  │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                           FastAPI API                                │
│                   输入校验 │ helper gate │ 路由入口                  │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                              `mock_ta`                               │
│       trusted confirmation │ measurement │ protected inference        │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                               Ollama                                 │
│                        非 trusted model execution                    │
└───────────────────────────────┬──────────────────────────────────────┘
                                │
                                ▼
┌──────────────────────────────────────────────────────────────────────┐
│                    output governance + audit log                     │
└──────────────────────────────────────────────────────────────────────┘
```

这几个边界上的职责是固定的：

- API 层负责 schema 校验、输入预算和 helper-surface gate。
- `mock_ta` 负责 trusted confirmation、runtime state、measurement、artifact lifecycle，以及 prompt-bound encoder 和 risk head。
- Ollama 是较弱信任域。只有通过 policy 和 confirmation 的 prompt 才能发过去。
- 输出返回以后还要过一层 output governance，之后才会回给调用方并写入日志。

## `action_intent` 一致性检查

结构化 `action_intent` 已经进入 trusted approval path。系统还会在 trusted adjudication 之前跑一轮 bounded prompt observation。当前这一步只检查几类高置信信号：

- 邮箱
- 手机号
- 公有云模型相关词
- 外部收件人相关词
- 外部系统相关词

trusted side 会输出 `consistency_verdict`，取值是 `match`、`mismatch` 或 `indeterminate`。

- `match`：观察结果和声明一致。
- `mismatch`：观察结果和声明冲突，请求会保持在 confirmation-required path 上。
- `indeterminate`：没有观察到足够信号。

这一步只覆盖有限模式匹配。

## 当前控制

| 风险 | 当前控制 |
| --- | --- |
| 回放旧批准 | `runtime_binding_hash`、digest、generation |
| 替换 protected artifacts | measurement、attestation、event log |
| 共享计算路径晚期失败 | execution_binding、validation |
| helper endpoint 误用 | 默认关闭、loopback、shared token |
| 输出回流敏感信息 | output governance、redaction |

## helper surface

`/api/validation/runtime`、`/api/confirmation/challenge`、`/api/confirmation/approve` 这些 helper surface 在默认 backend 配置里是关闭的。validation 脚本会临时打开它们，并且同时启用：

- `ENABLE_CONFIRMATION_HELPER_SURFACES=true`
- `CONFIRMATION_HELPER_LOCALHOST_ONLY=true`
- `CONFIRMATION_API_AUTH_TOKEN=<token>`

## 当前限制

- trusted side 运行在用户态 simulator 中。
- attestation 使用本地 verifier material，evidence type 是 `ed25519-local-quote`。
- sandbox 是可选的 Linux seccomp + namespace 路径，代码按 `x86_64` 架构写，WSL 下默认不启用。
- classifier、redaction、output governance 仍然是规则层。
- prompt observation 也是规则层。
- secure inference 是窄路径，模型结构是 prompt-bound encoder 加小型 MLP risk head。
- 公开数据集是 curated dataset，当前规模是 `96` 条 train、`32` 条 eval。
- 审计日志是本地 JSONL hash 链，当前目标是单机验证、回放和排查。
