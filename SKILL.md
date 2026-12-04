---
name: ai-action-gate
description: AI 动作分级授权与审批闸门参考实现：L0–L3 分级、双人审批、哈希链审计、默认拒绝，可直接作为库引入。
---

# AI Action Gate · 动作闸门

当用户要给 AI 智能体的动作加分级授权与审批闸门时使用。纯标准库 Python 包，提供动作分级、审批流、哈希链审计与合规报表指标。

## 用法

```bash
import action_gate  # 作为库引入
python3 -m unittest discover -s tests -v  # 跑自测
```

## 输出说明

gate 决策对象（allow/deny/需审批）与审计记录；模块结构见 README「模块结构」一节。
