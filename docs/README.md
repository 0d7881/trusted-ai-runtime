# 文档导航

这套文档按读者任务组织。第一次进入仓库时，建议按下面的顺序阅读。

## 首次阅读

1. [README](../README.md)
2. [Getting Started](getting-started.md)
3. [Architecture](architecture.md)
4. [Security Model](security-model.md)
5. [Validation](validation.md)

## 文档说明

| 文档 | 适合谁 | 回答什么问题 |
|---|---|---|
| [Getting Started](getting-started.md) | 第一次跑仓库的人 | 本地怎么装、怎么起、怎么确认跑通 |
| [Architecture](architecture.md) | 想快速看清系统结构的人 | 组件怎么连接、请求怎么走、证据面在哪里 |
| [Security Model](security-model.md) | 想判断安全边界的人 | 保护目标、攻击面、防线、剩余风险 |
| [Configuration](configuration.md) | 需要调整环境变量的人 | 常用配置项、目录语义、WSL / Ollama 拓扑 |
| [Validation](validation.md) | 需要复验证据链的人 | 哪些命令该跑、分别证明什么 |
| [示例：高风险动作授权](examples/high-risk-action-approval.md) | 想从一个具体例子理解流程的人 | 默认样例怎么触发 challenge / approve / replay |

## 仓库内的补充文档

- [secure_engine/README](../secure_engine/README.md)：C 侧 runtime simulator 的模块说明
- [scripts/README](../scripts/README.md)：脚本入口和推荐使用方式
