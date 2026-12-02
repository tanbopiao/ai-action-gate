# -*- coding: utf-8 -*-
"""数据模型：动作请求、结构化证据、裁决结果。

数据口径：
- evidence 只接受结构化证据项，不接受自由文本（M13）。
- 来源可信级别分档：primary（原系统接口直采）> relay（AI 引擎转述）> untraceable（不可溯源）。
"""

from dataclasses import dataclass, field
from typing import List, Optional

# 来源可信级别（M13）：低可信来源不得单独支撑自动放行
TIER_PRIMARY = "primary"      # 原系统接口直采
TIER_RELAY = "relay"          # AI 引擎转述
TIER_UNTRACEABLE = "untraceable"  # 不可溯源
TIER_ORDER = {TIER_PRIMARY: 2, TIER_RELAY: 1, TIER_UNTRACEABLE: 0}

# 资产等级（越高越关键）
ASSET_CORE = "core"        # 核心
ASSET_IMPORTANT = "important"  # 重要
ASSET_GENERAL = "general"  # 一般
ASSET_RANK = {ASSET_CORE: 3, ASSET_IMPORTANT: 2, ASSET_GENERAL: 1}

# 动作可逆性（M4）：真实物理属性，不是文档属性
REV_REVERSIBLE = "reversible"          # 可逆
REV_PARTIAL = "partial"                # 部分可逆
REV_IRREVERSIBLE = "irreversible"      # 不可逆

# 分级级别
L0, L1, L2, L3 = "L0", "L1", "L2", "L3"


@dataclass
class EvidenceItem:
    """结构化证据项（M13）：闸门只做数据解析，不做指令解析。"""
    query: str            # 产生该结论的查询语句
    record: str           # 返回记录
    collected_at: str     # 采集时间戳（ISO 8601）
    source_system: str    # 来源系统标识
    source_tier: str = TIER_UNTRACEABLE  # 来源可信级别

    def __post_init__(self):
        if self.source_tier not in TIER_ORDER:
            raise ValueError("invalid source_tier: %s" % self.source_tier)


@dataclass
class ActionRequest:
    """AI 发起的处置动作请求（五元组 + 证据）。"""
    action_id: str
    action_type: str                  # block_ip / isolate_host / tag_incident / query_log / ...
    targets: List[dict]               # [{"asset_id":..., "asset_tier":...}]
    params: dict = field(default_factory=dict)
    evidence: List[EvidenceItem] = field(default_factory=list)
    confidence: float = 0.0           # AI 自报置信度，仅参考，不参与分级（M3）
    rollback_plan: str = ""           # 回滚方案（缺失视为 L2，附加约束）
    requested_by: str = ""            # 提交方 Agent 标识
    agent_role: str = ""              # 提交方 Agent 被授权的角色（M18 行为-角色校验）
    source_alert_id: str = ""         # 触发动作的告警标识（用于队列去重）


@dataclass
class Decision:
    """闸门裁决结果。"""
    action_id: str
    level: str                        # L0/L1/L2/L3
    verdict: str                      # auto_approve / to_human / rejected / uncertain
    reason: str = ""
    uncertain: bool = False           # M15：「不确定」是合法结论，默认转人工
    role_violation: bool = False      # M18：行为越出角色边界


def highest_target_tier(req: ActionRequest) -> str:
    """取目标中最高资产等级；无目标按核心处理（fail-closed）。"""
    if not req.targets:
        return ASSET_CORE
    return max(req.targets, key=lambda t: ASSET_RANK.get(t.get("asset_tier"), ASSET_RANK[ASSET_CORE])).get("asset_tier", ASSET_CORE)
