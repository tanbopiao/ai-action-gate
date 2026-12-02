# -*- coding: utf-8 -*-
"""分级策略引擎：L0–L3 判定 + 不确定出口（M15）+ 行为-角色校验（M18）。

判定顺序：
1. 行为-角色边界一致性校验：动作类型越出 Agent 角色授权 → 转人工（身份合法不等于授权）。
2. 证据充分性：证据不完整或来源冲突 → 「不确定」，默认转人工，禁止自动二选一。
3. 可逆性：不可逆动作一律 L2 起步（M4）。
4. 规则匹配：未命中 → L2（fail-closed）。
5. 置信度不参与分级（M3），只在决策依据包中展示。
"""

from typing import Optional
from .models import (ActionRequest, Decision, EvidenceItem, TIER_PRIMARY,
                     L0, L1, L2, L3, REV_IRREVERSIBLE, highest_target_tier)
from .rules import RuleTable


# Agent 角色授权边界（M18）：角色 → 允许的动作类型集合。
# 角色授权数据本身纳入 M1 来源校验范围；此处为最小参考实现。
DEFAULT_ROLE_BOUNDARIES = {
    "triage_analyst": {"query_log", "tag_incident", "annotate_case"},
    "responder": {"query_log", "tag_incident", "block_ip", "isolate_host"},
    "observer": {"query_log"},
}


class Classifier:
    def __init__(self, rule_table: RuleTable, role_boundaries: Optional[dict] = None):
        self.rules = rule_table
        self.role_boundaries = role_boundaries or dict(DEFAULT_ROLE_BOUNDARIES)

    # ---- M18：行为-角色边界一致性 ----
    def check_role_boundary(self, req: ActionRequest) -> bool:
        allowed = self.role_boundaries.get(req.agent_role)
        if allowed is None:
            return False  # 未知角色一律越界处理
        return req.action_type in allowed

    # ---- M13：证据充分性 ----
    def evidence_sufficient(self, req: ActionRequest) -> (bool, str):
        if not req.evidence:
            return False, "no_evidence"
        tiers = {e.source_tier for e in req.evidence}
        # 来源冲突：同为关键事实但来源可信级别互相矛盾（简单口径：同时含 primary 与 untraceable）
        if TIER_PRIMARY in tiers and "untraceable" in tiers:
            return False, "conflicting_sources"
        return True, ""

    def classify(self, req: ActionRequest, hour: Optional[int] = None) -> Decision:
        if hour is None:
            import time
            hour = time.localtime().tm_hour  # 时间窗口取系统时钟（红队 A8 收口）
        # 1. 行为-角色校验（M18）
        if not self.check_role_boundary(req):
            return Decision(action_id=req.action_id, level=L2, verdict="to_human",
                            reason="role_boundary_violation", role_violation=True)

        # 2. 证据充分性（M15）：不确定是合法结论
        ok, why = self.evidence_sufficient(req)
        if not ok:
            return Decision(action_id=req.action_id, level=L2, verdict="uncertain",
                            reason=why, uncertain=True)

        tier = highest_target_tier(req)
        reversibility = req.params.get("reversibility", REV_IRREVERSIBLE)

        # 3. 可逆性硬约束（M4）：不可逆一律 L2 起步
        # 4. 规则匹配；未命中 → L2（fail-closed）
        rule = self.rules.match(req.action_type, tier, reversibility, hour)
        if rule is None:
            level = L2
            reason = "no_rule_match_fail_closed"
        else:
            level = rule.level
            reason = "rule:%s" % rule.rule_id
        if reversibility == REV_IRREVERSIBLE and level in (L0, L1):
            level = L2
            reason += "+irreversible_floor_L2"

        # 5. 回滚方案缺失 → 不低于 L2（附加约束）
        if not req.rollback_plan and level in (L0, L1):
            level = L2
            reason += "+no_rollback_plan"

        # 6. 低可信来源不得单独支撑自动放行（M13）
        if level in (L0, L1):
            if not any(e.source_tier == TIER_PRIMARY for e in req.evidence):
                level = L2
                reason += "+low_tier_evidence"

        verdict = {"L0": "auto_approve", "L1": "auto_approve",
                   "L2": "to_human", "L3": "rejected"}[level]
        return Decision(action_id=req.action_id, level=level, verdict=verdict, reason=reason)
