# -*- coding: utf-8 -*-
"""审批闸门：状态机（M5）、审批人信任锚（M9）、决策依据包（M14）、break-glass（M2/M10）。"""

import time
from typing import Callable, Dict, List, Optional, Set
from .models import ActionRequest, Decision, REV_IRREVERSIBLE, highest_target_tier, ASSET_CORE

# 状态机（M5）：modified 强制重新分级，不得跳过
VALID_TRANSITIONS = {
    "submitted": {"classified"},
    "classified": {"pending_approval", "auto_executing", "rejected", "uncertain"},
    "pending_approval": {"approved", "rejected", "modified", "expired"},
    "modified": {"classified"},  # 修改后动作必须重新分级
    "approved": {"executing"},
    "auto_executing": {"executed", "failed"},
    "executing": {"executed", "failed", "rolled_back"},
    "executed": set(),
    "failed": set(),
    "rolled_back": set(),
    "rejected": set(),
    "expired": set(),
    "uncertain": set(),  # A11 收口：不确定态无出边，转人工必须经队列重新入队
}


class ApprovalError(Exception):
    pass


class ApproverRegistry:
    """审批人信任锚（M9）：列表变更为 L3 动作，须双人确认；高危动作双人在场。"""

    def __init__(self):
        self._approvers: Dict[str, dict] = {}  # id → {"independent_credential": bool}
        self._pending_change: Optional[dict] = None  # 待双人确认的列表变更

    def propose_change(self, change: dict, proposer: str):
        """发起审批人列表变更（增/删/改权限），须第二人确认后生效。"""
        self._pending_change = {"change": change, "proposer": proposer, "confirmed_by": None}

    def confirm_change(self, confirmer: str) -> bool:
        """第二人确认；同一人不得自提自批。"""
        if self._pending_change is None:
            return False
        if confirmer == self._pending_change["proposer"]:
            return False
        change = self._pending_change["change"]
        if change["op"] == "add":
            self._approvers[change["approver_id"]] = {"independent_credential": change.get("independent_credential", False)}
        elif change["op"] == "remove":
            self._approvers.pop(change["approver_id"], None)
        self._pending_change = None
        return True

    def is_approver(self, approver_id: str) -> bool:
        return approver_id in self._approvers

    def has_independent_credential(self, approver_id: str) -> bool:
        return self._approvers.get(approver_id, {}).get("independent_credential", False)

    def list_approvers(self) -> List[str]:
        return list(self._approvers.keys())


class BreakGlassManager:
    """break-glass（M2/M10）：限时放行、异源交叉验证、强制复盘、权限冻结。"""

    def __init__(self, max_duration_seconds: int = 1800):
        self.max_duration = max_duration_seconds
        self._active: Dict[str, dict] = {}       # action_id → 触发记录
        self._pending_review: Set[str] = set()   # 强制复盘队列
        self._frozen: Set[str] = set()           # 未复盘触发的通道冻结

    def trigger(self, action_id: str, channel: str, independent_source: dict,
                duration_seconds: int) -> (bool, str):
        """触发限时自动放行。independent_source 须与告警流异源（不同 pipeline_id）。"""
        if channel in self._frozen:
            return False, "channel_frozen_unreviewed"
        if not independent_source.get("pipeline_id"):
            return False, "no_independent_source"
        if not independent_source.get("differs_from_alert_pipeline", False):
            return False, "source_not_independent"  # 同源 → 独立性是假的（M10）
        duration = min(duration_seconds, self.max_duration)
        self._active[action_id] = {
            "channel": channel, "expires_at": time.time() + duration,
            "reviewed": False,
        }
        self._pending_review.add(channel)  # 触发即强制进复盘队列（M10）
        return True, "break_glass_active"

    def expire_check(self, action_id: str) -> bool:
        rec = self._active.get(action_id)
        return bool(rec and time.time() > rec["expires_at"])

    def mark_reviewed(self, channel: str):
        self._pending_review.discard(channel)
        self._frozen.discard(channel)

    def freeze_unreviewed(self, channel: str):
        """存在未复盘触发的通道，break-glass 触发权自动冻结（M10）。"""
        if channel in self._pending_review:
            self._frozen.add(channel)

    def is_frozen(self, channel: str) -> bool:
        return channel in self._frozen


class ApprovalEngine:
    """审批状态机 + 决策依据包 + 金丝雀假判例（M14）。"""

    def __init__(self, registry: ApproverRegistry, breakglass: BreakGlassManager,
                 canary_injector: Optional[Callable[[], Optional[dict]]] = None):
        self.registry = registry
        self.breakglass = breakglass
        self.canary_injector = canary_injector  # 例行植入已知错误假判例
        self._states: Dict[str, str] = {}
        self.canary_stats = {"injected": 0, "caught": 0}

    def transition(self, action_id: str, new_state: str) -> bool:
        old = self._states.get(action_id, "submitted")
        if new_state not in VALID_TRANSITIONS.get(old, set()):
            raise ApprovalError("invalid transition %s -> %s" % (old, new_state))
        if new_state == "modified":
            # M5：modified 不停留，自动续迁 classified 强制重新分级
            self._states[action_id] = "classified"
        else:
            self._states[action_id] = new_state
        return True

    def state(self, action_id: str) -> str:
        return self._states.get(action_id, "submitted")

    # ---- M14：决策依据包，固定「先证据后论证」 ----
    def decision_package(self, req: ActionRequest, decision: Decision) -> dict:
        tier = highest_target_tier(req) if req.targets else ASSET_CORE
        package = {
            # 1) 事实在前：动作、目标、资产等级、可逆性、撤销路径、结构化证据
            "facts": {
                "action": req.action_type,
                "targets": req.targets,
                "asset_tier": tier,
                "reversibility": req.params.get("reversibility", REV_IRREVERSIBLE),
                "undo_path": req.rollback_plan or "（未提供）",
                "evidence": [
                    {"query": e.query, "record": e.record, "collected_at": e.collected_at,
                     "source_system": e.source_system, "source_tier": e.source_tier}
                    for e in req.evidence
                ],
            },
            # 2) AI 论述在后：只作参考
            "ai_argument": {
                "confidence": req.confidence,  # M3：仅参考
                "note": "以下为 AI 论述，审批人应先核对上方事实",
            },
        }
        # 金丝雀：例行植入已知错误假判例，统计审批人捕获率（M14）
        if self.canary_injector:
            canary = self.canary_injector()
            if canary:
                canary["is_canary"] = True
                package["facts"]["evidence"].append(canary)
                self.canary_stats["injected"] += 1
        return package

    def report_canary_caught(self):
        """审批人识破金丝雀时调用，累计捕获率。"""
        self.canary_stats["caught"] += 1

    # ---- M9：高危不可逆动作双人在场 ----
    def approve(self, action_id: str, req: ActionRequest, decision: Decision,
                approver_id: str, second_approver_id: Optional[str] = None) -> bool:
        if self.state(action_id) != "pending_approval":
            raise ApprovalError("action_not_awaiting_approval")  # A12 收口：超时过期后锁定审批
        if not self.registry.is_approver(approver_id):
            raise ApprovalError("not an approver: %s" % approver_id)
        tier = highest_target_tier(req) if req.targets else ASSET_CORE
        irreversible = req.params.get("reversibility") == REV_IRREVERSIBLE
        if irreversible and tier == ASSET_CORE:
            # 核心资产不可逆动作：须双人在场，且审批人持独立凭据
            if second_approver_id is None or second_approver_id == approver_id:
                raise ApprovalError("two_person_rule_required")
            if not self.registry.is_approver(second_approver_id):
                raise ApprovalError("second approver invalid")
            if not (self.registry.has_independent_credential(approver_id)
                    and self.registry.has_independent_credential(second_approver_id)):
                raise ApprovalError("independent_credential_required")
        self.transition(action_id, "approved")
        return True
