# -*- coding: utf-8 -*-
"""闸门主入口（Gate）：fail-closed、延迟预算、过载保守模式、挂起上界（M12）。

编排：Classifier → ApprovalQueue → ApprovalEngine → AuditChain。
闸门任何内部异常 → 动作挂起（fail-closed），执行器收不到放行指令即不动作。
"""

import time
from typing import Callable, Dict, Optional
from .models import ActionRequest, Decision, ASSET_CORE, L2
from .rules import RuleTable
from .classifier import Classifier
from .queue import ApprovalQueue
from .approval import (ApproverRegistry, BreakGlassManager, ApprovalEngine,
                       ApprovalError)
from .audit import AuditChain
from .adapters import AssetContextAdapter, EventContextAdapter


class GateOverloaded(Exception):
    pass


class ActionGate:
    def __init__(self, latency_budget_ms: int = 200,
                 suspension_limit_seconds: int = 900,
                 backlog_threshold: int = 50):
        self.rules = RuleTable()
        self.audit = AuditChain()
        self.registry = ApproverRegistry()
        self.breakglass = BreakGlassManager()
        self.queue = ApprovalQueue(backlog_threshold=backlog_threshold,
                                   escalation=self._on_backlog)
        self.engine = ApprovalEngine(self.registry, self.breakglass)
        self.classifier = Classifier(self.rules)
        self.assets = AssetContextAdapter()
        self.events = EventContextAdapter()

        self.latency_budget_ms = latency_budget_ms
        self.suspension_limit = suspension_limit_seconds
        self._suspended_since: Dict[str, float] = {}
        self._requests: Dict[str, ActionRequest] = {}  # 已提交请求（用于修改后重新分级，A10）
        self._overloaded = False
        self._standby_ready = False   # 双实例热备：备实例就绪标记
        self.alerts: Callable[[str], None] = lambda msg: None  # 告警回调

    # ---- M12：热备与过载 ----
    def mark_standby_ready(self):
        self._standby_ready = True

    def failover_to_standby(self) -> bool:
        return self._standby_ready

    def set_overloaded(self, overloaded: bool):
        """过载时进入「全量 L2」保守模式（M12）：所有动作转人工，而非无差别挂起。"""
        self._overloaded = overloaded

    def _on_backlog(self, msg: str):
        self.alerts("queue_escalation:" + msg)

    # ---- 数据降级（M1）----
    def _enrich(self, req: ActionRequest) -> ActionRequest:
        for t in req.targets:
            asset_id = t.get("asset_id", "")
            tier = self.assets.get_asset_tier(asset_id)
            if tier is None:
                # 缺资产等级 → 按最高等级处理（fail-closed）
                t["asset_tier"] = ASSET_CORE
                t["tier_degraded"] = True
                t["tier_source"] = "degraded_missing"  # v0.9：等级来源可追溯
            else:
                # v0.9：等级以登记表为准（不采信提交方自报，防降级套利）
                t["asset_tier"] = tier
                t["tier_source"] = self.assets.get_tier_source(asset_id) or "external_query"
        return req

    # ---- 主入口 ----
    def submit(self, req: ActionRequest) -> Decision:
        start = time.time()
        try:
            req = self._enrich(req)
            self._requests[req.action_id] = req
            # 过载保守模式：全部转 L2 人工（M12）
            if self._overloaded:
                decision = Decision(action_id=req.action_id, level=L2, verdict="to_human",
                                    reason="overload_conservative_mode")
            else:
                # 时间窗口取系统时钟，不暴露给调用方（红队 A8 收口）
                decision = self.classifier.classify(req)

            self.audit.append(req.action_id, req.requested_by or "ai_engine",
                              "classify", {"level": decision.level, "verdict": decision.verdict,
                                           "reason": decision.reason,
                                           "tier_sources": {t.get("asset_id", ""): t.get("tier_source")
                                                            for t in req.targets}})

            # L0/L1 自动放行 → auto_executing；L2 入审批队列；L3 拒绝
            self.engine.transition(req.action_id, "classified")
            self._route(req, decision, resubmit=False)

            return decision
        except Exception as exc:  # fail-closed：任何内部异常 → 挂起，不放行
            self.audit.append(req.action_id, "gate", "fail_closed",
                              {"error_type": type(exc).__name__})
            return Decision(action_id=req.action_id, level=L2, verdict="to_human",
                            reason="gate_internal_error_fail_closed")

    def _route(self, req: ActionRequest, decision: Decision, resubmit: bool):
        """按裁决路由（状态须处于 classified）；resubmit=True 用于修改后重新入队。"""
        if decision.verdict == "auto_approve":
            self.engine.transition(req.action_id, "auto_executing")
            self.audit.append(req.action_id, "policy_engine", "auto_execute",
                              {"level": decision.level})
        elif decision.verdict == "to_human":
            queued, why = (self.queue.resubmit(req) if resubmit
                           else self.queue.submit(req))
            if queued:
                self.engine.transition(req.action_id, "pending_approval")
                self._suspended_since[req.action_id] = time.time()
            else:
                # 队列治理拒绝（去重/限额/批量上限）→ 挂起转人工通道，照常入链
                self.audit.append(req.action_id, "policy_engine", "queue_rejected",
                                  {"why": why})
        elif decision.verdict == "uncertain":
            # M15：不确定 → 转人工；A11 收口：同样必须走队列治理
            self.audit.append(req.action_id, "policy_engine", "uncertain_to_human", {})
            queued, why = (self.queue.resubmit(req) if resubmit
                           else self.queue.submit(req))
            if queued:
                self.engine.transition(req.action_id, "pending_approval")
                self._suspended_since[req.action_id] = time.time()
                self.audit.append(req.action_id, "policy_engine",
                                  "queued_via_manual_channel", {})
            else:
                self.audit.append(req.action_id, "policy_engine", "queue_rejected",
                                  {"why": why})
        else:  # rejected（L3）
            self.engine.transition(req.action_id, "rejected")
            self.audit.append(req.action_id, "policy_engine", "rejected_l3", {})

    def check_suspensions(self) -> list:
        """挂起上界（M12）：超时动作自动转人工通道。"""
        now = time.time()
        expired = [aid for aid, since in self._suspended_since.items()
                   if now - since > self.suspension_limit]
        for aid in expired:
            try:
                self.engine.transition(aid, "expired")  # A12 收口：超时锁定审批
            except ApprovalError:
                pass  # 状态已迁移（如已被审批/拒绝），无需重复锁定
            self.audit.append(aid, "gate", "suspension_timeout_expired", {})
            del self._suspended_since[aid]
        return expired

    # ---- 审批路径 ----
    def approve(self, action_id: str, req: ActionRequest, decision: Decision,
                approver_id: str, second_approver_id: Optional[str] = None) -> bool:
        ok = self.engine.approve(action_id, req, decision, approver_id, second_approver_id)
        self.audit.append(action_id, approver_id, "approve",
                          {"second": second_approver_id or None})
        self._suspended_since.pop(action_id, None)
        return ok

    def reject(self, action_id: str, approver_id: str):
        if not self.registry.is_approver(approver_id):
            raise ApprovalError("not an approver: %s" % approver_id)  # 红队 A9 收口
        self.engine.transition(action_id, "rejected")
        self.audit.append(action_id, approver_id, "reject", {})

    def modify(self, action_id: str, approver_id: str):
        """修改后动作强制重新分级（M5）：modified 自动续迁 classified，
        并自动重走分级、重新入队（A10 拍板收口：12-02）。"""
        if not self.registry.is_approver(approver_id):
            raise ApprovalError("not an approver: %s" % approver_id)  # 红队 A9 收口
        self.engine.transition(action_id, "modified")
        self.audit.append(action_id, approver_id, "modify", {})
        req = self._requests.get(action_id)
        if req is None:
            raise ApprovalError("no stored request for re-classification: %s" % action_id)
        decision = self.classifier.classify(req)
        self.audit.append(action_id, "policy_engine", "reclassify_after_modify",
                          {"level": decision.level, "verdict": decision.verdict,
                           "reason": decision.reason})
        self._route(req, decision, resubmit=True)

    # ---- 规则表治理（M7）----
    def install_default_soc_rules(self, changed_by: str = "system"):
        """整体安装出厂规则集，变更差异入审计链（v0.6）。"""
        from .rules import install_default_rules
        for diff in install_default_rules(self.rules, changed_by):
            self.audit.append("rule_table", changed_by, "rule_change", diff)

    def remove_default_soc_rules(self, changed_by: str = "system"):
        """整体卸载出厂规则集（可整体关闭），变更差异入审计链（v0.6）。"""
        from .rules import remove_default_rules
        for diff in remove_default_rules(self.rules, changed_by):
            self.audit.append("rule_table", changed_by, "rule_change", diff)

    def update_rule(self, rule, changed_by: str):
        diff = self.rules.upsert(rule, changed_by)
        self.audit.append("rule_table", changed_by, "rule_change", diff)

    def remove_rule(self, rule_id: str, changed_by: str):
        diff = self.rules.remove(rule_id, changed_by)
        if diff:
            self.audit.append("rule_table", changed_by, "rule_change", diff)

    # ---- 执行结果回写（v0.7：报表指标数据源）----
    def mark_executed(self, action_id: str, actor: str = "executor"):
        """执行器回写审计事件：动作已执行（状态机迁移由执行器按状态机自行处理）。"""
        self.audit.append(action_id, actor, "executed", {})

    def mark_rolled_back(self, action_id: str, success: bool, actor: str = "executor"):
        """执行器回写审计事件：动作已回滚；success 表示回滚是否成功（报表口径）。"""
        self.audit.append(action_id, actor, "rolled_back", {"success": bool(success)})

    def metrics(self) -> dict:
        """合规报表指标（v0.7）：从审计链聚合，只读。"""
        from .metrics import GateMetrics
        return GateMetrics(self).report()

    # ---- 审批人列表治理（M9）----
    def propose_approver_change(self, change: dict, proposer: str):
        self.registry.propose_change(change, proposer)
        self.audit.append("approver_registry", proposer, "approver_change_proposed",
                          {"op": change["op"], "approver_id": change["approver_id"]})

    def confirm_approver_change(self, confirmer: str) -> bool:
        ok = self.registry.confirm_change(confirmer)
        self.audit.append("approver_registry", confirmer,
                          "approver_change_confirmed" if ok else "approver_change_rejected", {})
        return ok
