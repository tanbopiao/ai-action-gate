# AI 动作分级授权与审批闸门 · 参考实现 v0.9

[![PyPI](https://img.shields.io/pypi/v/ai-action-gate.svg)](https://pypi.org/project/ai-action-gate/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

简体中文 | [English](README.en.md)

对齐《方案稿 AI 动作分级授权与审批闸门（SOC 场景）》v0.5 的参考实现：
分级策略引擎 + 审批闸门 + 审计链闭环 + 三类参考算子（v0.6 补齐）＋ 合规报表指标聚合（v0.7 补齐）＋ 多写者审计层（v0.8 补齐）＋ 身份登记表等级对接（v0.9 补齐）。
零外部依赖（仅 Python 标准库 + unittest），
面向审查，中文注释，每个测试用例标注对应的验收口径条目。

> 合规声明：本实现是社区实践工具，用于演示与自查，不是官方评估工具，
> 不代表通过任何官方认证或评测。作者仅以「对齐标准的实践者」身份发布。


## Agent 一键接入

给智能体/Agent 用的最短路径：

```bash
# 1. 安装
git clone https://github.com/tanbopiao/ai-action-gate.git && cd ai-action-gate

# 2. 验证（从源码克隆本仓后）
# 见 README 快速开始
```

完整自装手册（环境确认 → 安装 → 接入方式 → 验证 → 常见问题）见 **[docs/agent-setup.md](docs/agent-setup.md)**；何时用哪个组件见根目录 `SKILL.md`。
## 运行

```bash
python3 -m unittest discover -s tests -v
```

55 个用例，全部通过即验收口径 1–10、12 的自动化覆盖，外加 v0.6 算子测试（tests/test_operators.py）、v0.7 报表指标测试（tests/test_metrics.py）、v0.8 多写者测试（tests/test_multi_writer.py）与 v0.9 身份等级测试（tests/test_identity_tier.py），合计 71 个用例。

## 模块结构

| 模块 | 职责 | 对应方案条目 |
|---|---|---|
| `models.py` | ActionRequest / EvidenceItem（结构化证据、来源分档）/ Decision；资产等级与可逆性常量 | M13、3.1/3.2 节 |
| `rules.py` | 规则表：热更新、变更差异返回、具体度优先匹配、未命中返回 None | M6 |
| `classifier.py` | 分级器：角色边界校验、证据充分性（不确定出口）、不可逆 L2 地板、规则 fail-closed、置信度不参与分级 | M3/M4/M15/M18 |
| `audit.py` | 审计链：前向指针哈希链、断链检测、回放、锚定哈希校验 | M7、M8 |
| `queue.py` | 审批队列：去重、单引擎限额、批量上限分档、优先级（资产等级×风险）、积压升级 | M11、M16 |
| `approval.py` | 审批引擎：状态机（modified 强制重新分级）、双人确认审批人注册表、break-glass 异源校验与强制复盘、决策依据包（先证据后论证）、金丝雀假判例 | M5/M9/M10/M14 |
| `adapters.py` | 资产上下文适配器（缓存 TTL、无后端降级）、事件上下文适配器；v0.6 补：弹性后端算子（超时/重试/降级）＋ CMDB/告警链 mock 参考对接算子 | M1 |
| `gate.py` | ActionGate 编排：fail-closed、过载全量 L2 保守模式、挂起上界转人工、缺资产等级按核心处理、规则/审批人变更入审计链；v0.6 补：出厂规则集整体安装/卸载（变更入审计链）；v0.7 补：执行结果回写（executed / rolled_back）与报表入口 | M1/M2/M12/M7 |
| `metrics.py` | 合规报表指标聚合（v0.7）：从审计链聚合分级覆盖率、审批时效 P50/P95、拦截率（L2/L3 占比）、回滚成功率、误动作率、金丝雀捕获率、批量上限触发次数；只读不写链 | 篇二「闸门合规报表」口径 |
| `multi_writer.py` | 多写者审计层（v0.8）：每写者独立哈希链＋定期链尾锚定合并进总账（append-only）；三重核验＝逐链验链＋逐锚点对链＋锚点自洽；历史改写、删尾、链缺失均可检出 | 多智能体并发写审计（单写者约束解除） |

## v0.6 参考算子（第一阶段补齐）

| 算子 | 内容 | 说明 |
|---|---|---|
| 适配器后端 | `ResilientBackend`（超时预算/有限重试/指数退避/降级返回 None）＋ `MockCmdbBackend` / `MockAlertChainBackend` | 生产环境替换为真实 CMDB/SIEM 客户端，凭据从独立存储读取，不进代码库 |
| 内置分级规则集 | `DEFAULT_SOC_RULES`：只读 L0、一般资产可逆处置 L1、账号禁用/网段隔离 L2；`install_default_rules` / `remove_default_rules` 整体开关 | 可整体关闭；卸载或未命中仍 fail-closed L2；变更走 M7 治理入审计链 |
| 审计链持久化 | `AuditSink` 接口（数据库型留接口）＋ `FileAuditSink`（JSONL 追加写＋锚点落盘）＋ `restore`（断链拒绝恢复）＋ `export_anchor`（定期锚定导出） | 追加写不重写历史行；恢复前先验链，篡改链拒绝恢复 |

## v0.7 合规报表指标（第二阶段补齐）

| 指标 | 口径 | 数据源 |
|---|---|---|
| 分级覆盖率 | 拿到分级裁决的动作占全部出现动作比例（治理类伪动作不计入） | 审计链 classify 事件 |
| 审批时效 P50/P95 | classify → approve 耗时分布（秒） | 审计事件时间戳（v0.7 起事件携带 ts） |
| 拦截率 | 分级裁决中 L2/L3 占比 | 审计链 classify 事件 |
| 回滚成功率 | 回滚动作中成功回滚比例 | `mark_rolled_back` 回写事件 |
| 误动作率 | 回滚占（执行＋回滚）比例 | 执行/回滚回写事件 |
| 金丝雀捕获率 | 审批人识破假判例比例（M14） | 审批引擎金丝雀计数器 |
| 批量上限触发次数 | 队列治理计数（M16） | 队列计数器 |

聚合只读、不写审计链；`gate.metrics()` 直接输出报表，`compute_metrics(events)` 支持接入方自行聚合。

## v0.8 多写者审计层（第三阶段补齐）

多智能体并发场景下，单写者文件型审计链会互相覆盖。v0.8 在不改动已验证内核（分级引擎、哈希链、指标聚合）的前提下，叠加「分链锚定合并」层：

| 组件 | 内容 | 说明 |
|---|---|---|
| 独立链 | 每写者一条 `AuditChain`，各自持久化目录互不混写；同写者内部串行，跨写者天然并发 | 复用 v0.6 持久化算子，不重写内核 |
| 总账 | `AnchorLedger`：各链链尾锚点 append-only 账本，只增不覆盖，条目哈希可独立复算 | 线程锁保护追加 |
| 中枢 | `MultiWriterAuditHub`：`chain_for` 建链、`register` 登记既有链（不迁移不重写）、`anchor_all` 周期锚定、`verify` 三重核验 | 试点期单写者链可平滑升级 |
| 核验 | 逐链验链＋逐锚点对链＋锚点自洽；历史改写、删尾、总账有锚但链缺失，均 fail | 核验一律读持久层正本 |

备选的「中央写入服务」方案（所有写经单一入口）成新单点，已由分链锚定合并取代。

## v0.9 身份登记表等级对接（第四阶段补齐）

资产等级不再依赖外部资产系统实时查询，改由身份编码登记表给出；等级来源写入分级审计事件，可追溯至身份编码：

| 组件 | 内容 | 说明 |
|---|---|---|
| `IdentityRegistryBackend` | 资产等级登记表：`{asset_id: {"tier", "identity_code"}}`；`get_tier_source` 返回等级依据的身份编码 | 未登记资产返回 None，按最高等级 fail-closed |
| 等级采信纪律 | 等级以登记表为准，不采信提交方自报（防降级套利：AI 自报低等级骗 L1 放行） | `_enrich` 用登记表等级覆写目标等级 |
| 来源追溯 | 分级审计事件携带 `tier_sources`（资产 → 身份编码）；缺失降级记 `degraded_missing`，旧后端记 `external_query` | 每条分级裁决可回答「等级谁给的」 |

## 交付文档（docs/）

| 文档 | 内容 |
|---|---|
| [`docs/交付材料包.md`](docs/交付材料包.md) | AI+SOC 安全运营（关键基础设施场景）交付材料：场景方案篇（17 节）＋ 边界对接篇 ＋ 规范包三件套引用 ＋ 证据附录 |
| [`docs/规范包三件套.md`](docs/规范包三件套.md) | 接入规范（L0–L3、判定纪律、部署要求、验收口径）＋ 标准映射表（M1–M18）＋ 自测报告与合规声明模板 |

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

第 1 轮结果：12 发，得手 5，被拦 7；时间窗口参数、越权拒绝、修改后流程悬死、
队列绕过与挂起超时五处实现缺陷已全部修复，其余为设计边界（依赖部署层可信来源），详见红队自攻报告。

## 边界与免责

- 本实现为参考实现，适配器默认未接真实 SIEM/EDR 后端；v0.6 提供 mock 对接算子与弹性包装，接入真实后端时替换即可；适配器返回 None 时按 fail-closed 降级。
- 不收集、不外传任何数据；审计链 v0.6 起支持文件型持久化与锚定导出，生产部署建议接数据库型持久化并异地锚定。
- 二期验证项（M15/M17/M18 的实证部分）见方案稿 v0.5。

## Skill 封装

仓库根目录带 `SKILL.md`（Agent Skills 格式）：name/description 前言＋用法与输出说明，可直接挂入支持技能的智能体。

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">
  🌐 <a href="https://www.huodouai.com">火斗云智AIOS · 官网</a> ｜
  🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope</a> ｜
  🧭 <a href="https://github.com/tanbopiao#从这里开始--start-here">更多作品 · 门面导航</a>
</p>

<p align="center"><sub>Portal links auto-appended · 只增不覆盖 · Powered by 火斗云智AIOS</sub></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is ai-action-gate?**
ai-action-gate (ai-action-gate) — AI 动作分级授权与审批闸门（SOC 场景）参考实现：分级策略引擎＋审批闸门＋审计链闭环. It is an original work of the tanbopiao preservation network, aligned with the network's curation standard and actively maintained.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**Is this part of a larger network?**
Yes. It belongs to the [tanbopiao preservation network](https://github.com/tanbopiao), whose curation standard this repository follows; see [huodouai.com](https://huodouai.com) for the maintainer site.
