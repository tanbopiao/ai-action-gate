# AI Action Gate

> **大白话**：给用 AI 干活的公司用的——AI 想执行敏感操作（比如隔离一台服务器、封一个账号）时，先过这道闸：该自动的自动，该人拍板的把证据摆好等人拍板，拿不准的明说拿不准，每一步都留下防篡改的记录。

**合规声明**：本项目是社区实践工具，用于演示与自查，不是任何机构的官方评估工具；自测通过不等于通过任何官方评估或认证。

[![Python](https://img.shields.io/badge/python-3.8%2B-blue)]()
[![Tests](https://img.shields.io/badge/tests-29%2F29-brightgreen)]()
[![License](https://img.shields.io/badge/license-Apache%202.0-green)]()

## 这是什么

AI Agent 在企业里干活，最大的风险不是答错话，而是**动手**：隔离主机、封 IP、改配置、删数据。这类动作一旦错了，损失是真金白银的。

AI Action Gate 是一个**最小闭环参考实现**，把「AI 提交动作 → 分级 → 审批 → 执行 → 留痕」整条链跑通：

- **分级策略引擎**：每类动作按资产等级、可逆性、时间窗口判定 L0–L3；没规则覆盖的一律按最高警惕处理（fail-closed）。
- **审批闸门**：高危动作进审批队列——去重、限额、批量上限、优先级插队；核心资产的不可逆动作必须两人在场才能放行。
- **审计链**：每一步判定和审批都进防篡改的哈希链，可回放、可锚定校验。

纯 Python 标准库实现，**不用装任何东西**，克隆下来就能跑。

## 快速开始

```bash
git clone https://github.com/tanbopiao/ai-action-gate.git
cd ai-action-gate
python3 -m unittest discover -s tests -v     # 29 个用例
python3 -m redteam.redteam_v1                # 12 类攻击自测
```

最小示例：

```python
from action_gate import ActionGate, Rule, ASSET_GENERAL, REV_REVERSIBLE, L1

gate = ActionGate()
gate.update_rule(Rule("r1", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1), "admin")

decision = gate.submit(request)   # 返回 L0–L3 裁决：自动放行 / 转人工 / 拿不准 / 拒绝
```

## 模块结构

| 模块 | 职责 |
|---|---|
| `models.py` | 动作请求、结构化证据（来源分三档可信级别）、裁决结果 |
| `rules.py` | 规则表：热更新、具体度优先匹配、未命中 fail-closed |
| `classifier.py` | 分级器：角色边界、证据充分性（不确定出口）、不可逆 L2 地板、置信度不参与分级 |
| `queue.py` | 审批队列：去重、单引擎限额、批量上限分档、优先级、积压升级 |
| `approval.py` | 审批状态机（修改后强制重新分级）、双人确认、break-glass 限时放行、决策依据包（先证据后论证）、金丝雀假判例 |
| `audit.py` | 审计链：前向指针哈希链、断链检测、回放、锚定校验 |
| `adapters.py` | 资产/事件上下文适配器：缓存 TTL、不可达即降级 |
| `gate.py` | 编排：fail-closed、过载全量转人工、挂起上界、变更入审计链 |

## 红队自测

`redteam/redteam_v1.py` 内置 12 类攻击（角色自声明、证据伪造、队列刷量、批量拆分、break-glass 自声明、审计链重写、越权拒绝等），当前成绩 **12 发，得手 8，被拦 4**。

- 得手中的 2 处实现缺陷（时间窗口参数暴露、越权拒绝）已修复并复验。
- 其余得手项均为**部署边界依赖**：角色、证据来源、break-glass 独立性在参考实现内是自声明字段，生产部署需接可信身份源、接口直采签名与真实异源校验；审计链需接持久化存储并定期异地锚定。
- 攻击脚本公开可复跑——防线和弱点一样透明。

## 已知问题与路线图（v0.6 候选）

- **修改后流程断裂**：动作被修改后停在「待重新分级」，不会自动重新入队。
- **队列治理可被绕过**：「不确定」状态可直迁待审批，绕过去重与限额。
- **挂起超时无强制力**：超时只记审计，动作仍可被审批放行。

## 定位与边界

- 这是**参考实现**：演示分级授权与审批闸门的完整语义，未接真实 SIEM/EDR 后端，无持久化、无并发控制，不能直接上生产。
- 不收集、不外传任何数据；审计链仅存于内存。
- 适配器无后端时按 fail-closed 降级（缺资产等级按核心处理）。

## License

Apache 2.0
