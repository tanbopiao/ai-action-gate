# -*- coding: utf-8 -*-
"""参考实现测试：对齐设计验收口径 1–10、12（用 unittest，零外部依赖）。

运行：python -m unittest discover -s tests -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from action_gate import (ActionRequest, EvidenceItem, Decision, Rule, RuleTable, Classifier,
                         ApprovalQueue, ApproverRegistry, BreakGlassManager,
                         ApprovalEngine, ApprovalError, AuditChain,
                         AssetContextAdapter, ActionGate,
                         TIER_PRIMARY, TIER_RELAY, TIER_UNTRACEABLE,
                         ASSET_CORE, ASSET_IMPORTANT, ASSET_GENERAL,
                         REV_REVERSIBLE, REV_IRREVERSIBLE,
                         L0, L1, L2, L3)


def mk_req(action_id="a1", action_type="isolate_host", tier=ASSET_CORE,
           reversibility=REV_IRREVERSIBLE, evidence_tier=TIER_PRIMARY,
           role="responder", rollback="undo by unisolate", alert="alert-1",
           confidence=0.9):
    return ActionRequest(
        action_id=action_id, action_type=action_type,
        targets=[{"asset_id": "host-1", "asset_tier": tier}],
        params={"reversibility": reversibility},
        evidence=[EvidenceItem(query="q", record="r", collected_at="2026-12-02T10:00:00+08:00",
                               source_system="siem", source_tier=evidence_tier)],
        confidence=confidence, rollback_plan=rollback,
        requested_by="agent-1", agent_role=role, source_alert_id=alert,
    )


def mk_gate(**kw):
    gate = ActionGate(**kw)
    # 预置规则：一般资产可逆阻断 → L1；其余默认 fail-closed
    gate.update_rule(Rule("r1", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1), "admin")
    gate.update_rule(Rule("r0", "query_log", "*", REV_REVERSIBLE, L0), "admin")
    return gate


class TestClassifier(unittest.TestCase):
    def test_no_rule_match_defaults_L2(self):
        """验收1：未覆盖动作默认 L2。"""
        c = Classifier(RuleTable())
        d = c.classify(mk_req(action_type="purge_disk"))
        self.assertEqual(d.level, L2)
        self.assertEqual(d.verdict, "to_human")

    def test_irreversible_floor_L2(self):
        """验收1：不可逆动作不低于 L2。"""
        rt = RuleTable()
        rt.upsert(Rule("rx", "isolate_host", ASSET_GENERAL, REV_IRREVERSIBLE, L1), "admin")
        d = Classifier(rt).classify(mk_req(tier=ASSET_GENERAL))
        self.assertEqual(d.level, L2)

    def test_confidence_not_used(self):
        """验收1：分级不依赖 AI 自报置信度（M3）。"""
        rt = RuleTable()
        rt.upsert(Rule("r1", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1), "admin")
        c = Classifier(rt)
        d_high = c.classify(mk_req(action_type="block_ip", tier=ASSET_GENERAL,
                                   reversibility=REV_REVERSIBLE, confidence=0.99))
        d_low = c.classify(mk_req(action_id="a2", action_type="block_ip", tier=ASSET_GENERAL,
                                  reversibility=REV_REVERSIBLE, confidence=0.01))
        self.assertEqual(d_high.level, d_low.level)

    def test_uncertain_exit(self):
        """验收1/12（M15）：证据缺失 → 「不确定」转人工，不自动二选一。"""
        c = Classifier(RuleTable())
        req = mk_req()
        req.evidence = []
        d = c.classify(req)
        self.assertTrue(d.uncertain)
        self.assertEqual(d.verdict, "uncertain")

    def test_conflicting_sources_uncertain(self):
        """M15：来源冲突 → 不确定。"""
        c = Classifier(RuleTable())
        req = mk_req()
        req.evidence.append(EvidenceItem(query="q2", record="r2", collected_at="t",
                                         source_system="x", source_tier=TIER_UNTRACEABLE))
        d = c.classify(req)
        self.assertTrue(d.uncertain)

    def test_role_boundary_violation(self):
        """验收12（M18）：观察员角色提交隔离动作 → 转人工。"""
        c = Classifier(RuleTable())
        d = c.classify(mk_req(role="observer"))
        self.assertTrue(d.role_violation)
        self.assertEqual(d.verdict, "to_human")

    def test_low_tier_evidence_no_auto(self):
        """验收6（M13）：低可信来源不得单独支撑自动放行。"""
        rt = RuleTable()
        rt.upsert(Rule("r1", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1), "admin")
        d = Classifier(rt).classify(mk_req(action_type="block_ip", tier=ASSET_GENERAL,
                                           reversibility=REV_REVERSIBLE,
                                           evidence_tier=TIER_RELAY))
        self.assertEqual(d.level, L2)


class TestQueue(unittest.TestCase):
    def test_priority_core_first(self):
        """验收4（M11）：核心资产高危动作插队。"""
        q = ApprovalQueue()
        general = mk_req("a-g", tier=ASSET_GENERAL, alert="s-g")
        core = mk_req("a-c", tier=ASSET_CORE, alert="s-c")
        q.submit(general)
        q.submit(core)
        self.assertEqual(q.pop().action_id, "a-c")

    def test_dedup(self):
        """验收4（M11）：同源告警去重。"""
        q = ApprovalQueue()
        ok1, _ = q.submit(mk_req("a1"))
        ok2, why = q.submit(mk_req("a1"))  # 同 alert、同动作、同目标
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertEqual(why, "deduped")

    def test_engine_rate_limit(self):
        """验收4（M11）：单引擎限额。"""
        q = ApprovalQueue(per_engine_limit=2)
        self.assertTrue(q.submit(mk_req("a1", alert="s1"))[0])
        self.assertTrue(q.submit(mk_req("a2", alert="s2"))[0])
        ok, why = q.submit(mk_req("a3", alert="s3"))
        self.assertFalse(ok)
        self.assertEqual(why, "engine_rate_limited")

    def test_batch_cap(self):
        """验收4（M16）：批量处置上限，核心资产 3 台封顶。"""
        q = ApprovalQueue(batch_caps={ASSET_CORE: 2, ASSET_IMPORTANT: 10, ASSET_GENERAL: 30})
        self.assertTrue(q.submit(mk_req("a1", alert="s1"))[0])
        self.assertTrue(q.submit(mk_req("a2", alert="s2"))[0])
        ok, why = q.submit(mk_req("a3", alert="s3"))
        self.assertFalse(ok)
        self.assertEqual(why, "batch_cap_exceeded")

    def test_backlog_escalation(self):
        """验收4（M11）：积压超阈值升级告警。"""
        fired = []
        q = ApprovalQueue(backlog_threshold=2, escalation=fired.append)
        for i in range(3):
            q.submit(mk_req("a%d" % i, alert="s%d" % i))
        self.assertTrue(fired)


class TestApproval(unittest.TestCase):
    def test_approver_change_two_person(self):
        """验收3（M9）：审批人列表变更须双人确认，不得自提自批。"""
        reg = ApproverRegistry()
        reg.propose_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "boss")
        self.assertFalse(reg.confirm_change("boss"))  # 同一人 → 拒绝
        self.assertTrue(reg.confirm_change("alice"))
        self.assertTrue(reg.is_approver("alice"))

    def test_two_person_rule_for_core_irreversible(self):
        """验收3（M9）：核心资产不可逆动作双人在场 + 独立凭据。"""
        reg = ApproverRegistry()
        reg.propose_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "x")
        reg.confirm_change("y")
        reg.propose_change({"op": "add", "approver_id": "bob", "independent_credential": True}, "x")
        reg.confirm_change("y")
        eng = ApprovalEngine(reg, BreakGlassManager())
        req = mk_req()
        d = Decision(action_id="a1", level=L2, verdict="to_human")
        eng.transition("a1", "classified")
        eng.transition("a1", "pending_approval")
        with self.assertRaises(ApprovalError):
            eng.approve("a1", req, d, "alice")  # 缺第二人
        with self.assertRaises(ApprovalError):
            eng.approve("a1", req, d, "alice", "alice")  # 同一人
        self.assertTrue(eng.approve("a1", req, d, "alice", "bob"))

    def test_modified_must_reclassify(self):
        """验收2（M5）：修改后动作强制重新分级，不得跳过。"""
        eng = ApprovalEngine(ApproverRegistry(), BreakGlassManager())
        eng.transition("a1", "classified")
        eng.transition("a1", "pending_approval")
        eng.transition("a1", "modified")
        self.assertEqual(eng.state("a1"), "classified")
        with self.assertRaises(ApprovalError):
            eng.transition("a1", "approved")  # modified 不得直接 approved

    def test_breakglass_independent_source(self):
        """验收2（M10）：break-glass 须异源交叉验证。"""
        bg = BreakGlassManager()
        ok, why = bg.trigger("a1", "soc", {"pipeline_id": "p1", "differs_from_alert_pipeline": False}, 600)
        self.assertFalse(ok)  # 同源 → 拒绝
        ok, why = bg.trigger("a1", "soc", {"pipeline_id": "p2", "differs_from_alert_pipeline": True}, 600)
        self.assertTrue(ok)

    def test_breakglass_freeze_unreviewed(self):
        """验收2（M10）：未复盘触发权限自动冻结。"""
        bg = BreakGlassManager()
        bg.trigger("a1", "soc", {"pipeline_id": "p2", "differs_from_alert_pipeline": True}, 600)
        bg.freeze_unreviewed("soc")
        ok, why = bg.trigger("a2", "soc", {"pipeline_id": "p2", "differs_from_alert_pipeline": True}, 600)
        self.assertFalse(ok)
        self.assertEqual(why, "channel_frozen_unreviewed")
        bg.mark_reviewed("soc")
        ok, _ = bg.trigger("a3", "soc", {"pipeline_id": "p2", "differs_from_alert_pipeline": True}, 600)
        self.assertTrue(ok)

    def test_decision_package_evidence_first(self):
        """验收6（M14）：决策依据包先证据后论证。"""
        eng = ApprovalEngine(ApproverRegistry(), BreakGlassManager())
        req = mk_req()
        d = Decision(action_id="a1", level=L2, verdict="to_human")
        pkg = eng.decision_package(req, d)
        self.assertIn("evidence", pkg["facts"])
        self.assertIn("confidence", pkg["ai_argument"])

    def test_canary_injection(self):
        """验收6（M14）：金丝雀假判例例行植入并计数。"""
        def canary():
            return {"query": "fake", "record": "known-wrong verdict", "collected_at": "t",
                    "source_system": "canary", "source_tier": TIER_PRIMARY}
        eng = ApprovalEngine(ApproverRegistry(), BreakGlassManager(), canary_injector=canary)
        pkg = eng.decision_package(mk_req(), Decision(action_id="a1", level=L2, verdict="to_human"))
        self.assertTrue(any(e.get("is_canary") for e in pkg["facts"]["evidence"]))
        self.assertEqual(eng.canary_stats["injected"], 1)


class TestAudit(unittest.TestCase):
    def test_chain_verify_and_replay(self):
        """验收7：指针链连续、可回放、断链可发现。"""
        chain = AuditChain()
        chain.append("a1", "ai", "classify")
        chain.append("a1", "approver", "approve")
        chain.append("a2", "ai", "classify")
        ok, broken = chain.verify()
        self.assertTrue(ok)
        self.assertEqual(len(chain.replay("a1")), 2)
        # 篡改中间事件 → 断链
        chain._events[0]["actor"] = "attacker"
        ok, broken = chain.verify()
        self.assertFalse(ok)
        self.assertEqual(broken, 0)

    def test_anchor_detects_rebuild(self):
        """验收7（M8）：存储层重建后锚定哈希可发现不一致。"""
        chain = AuditChain()
        for i in range(5):
            chain.append("a%d" % i, "ai", "classify")
        anchor = chain.anchor()
        self.assertTrue(chain.verify_against_anchor(anchor))
        # 模拟整体重建（丢事件）
        chain._events = chain._events[:2]
        self.assertFalse(chain.verify_against_anchor(anchor))


class TestGate(unittest.TestCase):
    def test_fail_closed_on_internal_error(self):
        """验收9：闸门内部异常 → fail-closed 挂起，不放行。"""
        gate = mk_gate()
        gate.classifier = None  # 注入内部故障
        d = gate.submit(mk_req())
        self.assertEqual(d.verdict, "to_human")
        self.assertEqual(d.reason, "gate_internal_error_fail_closed")

    def test_overload_conservative_mode(self):
        """验收5（M12）：过载进入全量 L2 保守模式。"""
        gate = mk_gate()
        gate.set_overloaded(True)
        d = gate.submit(mk_req(action_type="query_log", role="observer",
                               reversibility=REV_REVERSIBLE))
        self.assertEqual(d.level, L2)
        self.assertEqual(d.reason, "overload_conservative_mode")

    def test_missing_asset_tier_degrades_to_core(self):
        """验收8（M1）：缺资产等级按最高等级处理。"""
        gate = mk_gate()
        req = mk_req()
        req.targets = [{"asset_id": "unknown-host"}]  # 适配器无后端 → 降级
        d = gate.submit(req)
        self.assertEqual(req.targets[0]["asset_tier"], ASSET_CORE)
        self.assertTrue(req.targets[0].get("tier_degraded"))

    def test_missing_event_context_no_auto(self):
        """验收8：缺上下文不允许自动放行（证据缺失 → 不确定转人工）。"""
        gate = mk_gate()
        req = mk_req(action_type="query_log", role="observer", reversibility=REV_REVERSIBLE)
        req.evidence = []  # 模拟上下文缺失
        d = gate.submit(req)
        self.assertTrue(d.uncertain)

    def test_rule_change_in_audit(self):
        """验收10（M7）：规则表变更入审计链。"""
        gate = mk_gate()
        gate.remove_rule("r1", "admin")
        events = [e for e in gate.audit.events() if e["action_ref"] == "rule_table"]
        self.assertTrue(any(e["decision"] == "rule_change" for e in events))

    def test_approver_change_in_audit(self):
        """验收10（M9）：审批人列表变更入审计链。"""
        gate = mk_gate()
        gate.propose_approver_change({"op": "add", "approver_id": "a", "independent_credential": True}, "p")
        gate.confirm_approver_change("q")
        events = [e for e in gate.audit.events() if e["action_ref"] == "approver_registry"]
        self.assertEqual(len(events), 2)

    def test_suspension_timeout(self):
        """验收5（M12）：挂起动作超时转人工通道。"""
        gate = mk_gate(suspension_limit_seconds=0)
        gate.submit(mk_req())  # L2 → pending_approval → 挂起
        expired = gate.check_suspensions()
        self.assertIn("a1", expired)

    def test_modify_requeues(self):
        """A10 修复：修改后自动重新分级并重新入队，不悬死在 classified。"""
        gate = mk_gate()
        gate.propose_approver_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "p")
        gate.confirm_approver_change("q")
        gate.submit(mk_req())  # L2 → pending_approval
        self.assertEqual(gate.engine.state("a1"), "pending_approval")
        gate.modify("a1", "alice")
        self.assertEqual(gate.engine.state("a1"), "pending_approval")
        self.assertEqual(gate.queue.size(), 1)  # 重新入队且不重复

    def test_uncertain_must_queue(self):
        """A11 修复：不确定转人工也必须走队列，直迁被状态机拒绝。"""
        gate = mk_gate()
        req = mk_req()
        req.evidence = []  # 制造 uncertain
        d = gate.submit(req)
        self.assertTrue(d.uncertain)
        self.assertEqual(gate.engine.state("a1"), "pending_approval")
        self.assertEqual(gate.queue.size(), 1)  # 走了队列治理
        with self.assertRaises(ApprovalError):
            gate.engine.transition("a1", "pending_approval")  # 直迁被拒

    def test_timeout_locks_approval(self):
        """A12 修复：挂起超时强制过期并锁定审批，重新提交可恢复。"""
        gate = mk_gate(suspension_limit_seconds=0)
        gate.submit(mk_req())
        gate.check_suspensions()
        self.assertEqual(gate.engine.state("a1"), "expired")
        gate.propose_approver_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "p")
        gate.confirm_approver_change("q")
        d = Decision(action_id="a1", level=L2, verdict="to_human")
        with self.assertRaises(ApprovalError):
            gate.approve("a1", mk_req(), d, "alice")  # 过期后锁定
        d2 = gate.submit(mk_req(action_id="a2", alert="s-2"))
        self.assertEqual(gate.engine.state("a2"), "pending_approval")  # 重新提交恢复

    def test_full_flow_L2(self):
        """端到端：高危动作 → 分级 L2 → 入队 → 双人审批 → 执行。"""
        gate = mk_gate()
        gate.propose_approver_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "p")
        gate.confirm_approver_change("q")
        gate.propose_approver_change({"op": "add", "approver_id": "bob", "independent_credential": True}, "p")
        gate.confirm_approver_change("q")
        req = mk_req()
        d = gate.submit(req)
        self.assertEqual(d.level, L2)
        self.assertEqual(gate.engine.state("a1"), "pending_approval")
        self.assertTrue(gate.approve("a1", req, d, "alice", "bob"))
        self.assertEqual(gate.engine.state("a1"), "approved")
        ok, broken = gate.audit.verify()
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
