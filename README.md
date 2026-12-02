# AI 动作分级授权与审批闸门 · 参考实现 v0.5

对齐《方案稿 AI 动作分级授权与审批闸门（SOC 场景）》v0.5 的一期参考实现：
分级策略引擎 + 审批闸门 + 审计链最小闭环。零外部依赖（仅 Python 标准库 + unittest），
面向审查，中文注释，每个测试用例标注对应的验收口径条目。

> 合规声明：本实现是社区实践工具，用于演示与自查，不是官方评估工具，
> 不代表通过任何官方认证或评测。作者仅以「对齐标准的实践者」身份发布。

## 运行

```bash
python3 -m unittest discover -s tests -v
```

29 个用例，全部通过即验收口径 1–10、12 的自动化覆盖。

## 模块结构

| 模块 | 职责 | 对应方案条目 |
|---|---|---|
| `models.py` | ActionRequest / EvidenceItem（结构化证据、来源分档）/ Decision；资产等级与可逆性常量 | M13、3.1/3.2 节 |
| `rules.py` | 规则表：热更新、变更差异返回、具体度优先匹配、未命中返回 None | M6 |
| `classifier.py` | 分级器：角色边界校验、证据充分性（不确定出口）、不可逆 L2 地板、规则 fail-closed、置信度不参与分级 | M3/M4/M15/M18 |
| `audit.py` | 审计链：前向指针哈希链、断链检测、回放、锚定哈希校验 | M7、M8 |
| `queue.py` | 审批队列：去重、单引擎限额、批量上限分档、优先级（资产等级×风险）、积压升级 | M11、M16 |
| `approval.py` | 审批引擎：状态机（modified 强制重新分级）、双人确认审批人注册表、break-glass 异源校验与强制复盘、决策依据包（先证据后论证）、金丝雀假判例 | M5/M9/M10/M14 |
| `adapters.py` | 资产上下文适配器（缓存 TTL、无后端降级）、事件上下文适配器 | M1 |
| `gate.py` | ActionGate 编排：fail-closed、过载全量 L2 保守模式、挂起上界转人工、缺资产等级按核心处理、规则/审批人变更入审计链 | M1/M2/M12 |

## 验收口径映射（自动化覆盖）

| 验收条目 | 覆盖用例（tests/test_gate.py） |
|---|---|
| 1 分级规则与默认值 | `test_no_rule_match_defaults_L2`、`test_irreversible_floor_L2`、`test_confidence_not_used`、`test_uncertain_exit`、`test_conflicting_sources_uncertain` |
| 2 状态机与 break-glass | `test_modified_must_reclassify`、`test_breakglass_independent_source`、`test_breakglass_freeze_unreviewed` |
| 3 双人审批 | `test_approver_change_two_person`、`test_two_person_rule_for_core_irreversible` |
| 4 队列治理 | `test_priority_core_first`、`test_dedup`、`test_engine_rate_limit`、`test_batch_cap`、`test_backlog_escalation` |
| 5 过载与挂起 | `test_overload_conservative_mode`、`test_suspension_timeout` |
| 6 决策依据包与金丝雀 | `test_decision_package_evidence_first`、`test_canary_injection`、`test_low_tier_evidence_no_auto` |
| 7 审计链 | `test_chain_verify_and_replay` |
| 8 上下文缺失降级 | `test_missing_asset_tier_degrades_to_core`、`test_missing_event_context_no_auto` |
| 9 fail-closed | `test_fail_closed_on_internal_error` |
| 10 变更入审计 | `test_rule_change_in_audit`、`test_approver_change_in_audit` |
| 12 角色边界 | `test_role_boundary_violation` |

验收条目 11（多引擎并发压测）为一期设计、二期验证，不在本包范围。

## 红队自攻

`redteam/redteam_v1.py` 内置 12 类攻击用例（角色自声明、证据伪造、队列刷量、
批量拆分、break-glass 自声明、审计链重写、时间窗口指定、越权拒绝、流程悬死、
队列绕过、挂起超时等），运行：

```bash
python3 -m redteam.redteam_v1
```

第 1 轮结果：12 发，得手 7，被拦 5；其中时间窗口参数、越权拒绝与修改后流程悬死
三处实现缺陷已修复，其余为设计边界（依赖部署层可信来源）或待拍板缺口，详见红队自攻报告。

## 边界与免责

- 本实现为最小闭环参考，未接真实 SIEM/EDR 后端；适配器返回 None 时按 fail-closed 降级。
- 不收集、不外传任何数据；审计链仅存于内存，生产部署需自行接持久化存储并定期锚定。
- 二期验证项（M15/M17/M18 的实证部分）见方案稿 v0.5。
