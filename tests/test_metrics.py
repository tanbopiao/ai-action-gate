# -*- coding: utf-8 -*-
"""v0.7 合规报表指标测试：审计链聚合、执行结果回写、报表口径。

运行：python -m unittest discover -s tests -v
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from action_gate import (ActionRequest, EvidenceItem, ActionGate,
                         compute_metrics, MockCmdbBackend,
                         ASSET_GENERAL, REV_REVERSIBLE, L1, L2)


def mk_req(action_id="a1", action_type="isolate_host", tier=ASSET_GENERAL,
           reversibility=REV_REVERSIBLE, role="responder"):
    return ActionRequest(
        action_id=action_id, action_type=action_type,
        targets=[{"asset_id": "host-1", "asset_tier": tier}],
        params={"reversibility": reversibility},
        evidence=[EvidenceItem(query="q", record="r", collected_at="2026-12-02T10:00:00+08:00",
                               source_system="siem", source_tier="primary")],
        confidence=0.9, rollback_plan="undo", requested_by="agent-1",
        agent_role=role, source_alert_id="alert-1",
    )


def mk_events():
    """构造可控时间戳的事件序列（跳过 100s/300s 两档审批时延）。"""
    return [
        {"seq": 1, "prev_event_hash": "GENESIS", "ts": 1000.0,
         "action_ref": "a1", "actor": "ai", "decision": "classify",
         "detail": {"level": "L2", "verdict": "to_human", "reason": "r"}},
        {"seq": 2, "prev_event_hash": "x", "ts": 1100.0,
         "action_ref": "a1", "actor": "u1", "decision": "approve", "detail": {}},
        {"seq": 3, "prev_event_hash": "y", "ts": 2000.0,
         "action_ref": "a2", "actor": "ai", "decision": "classify",
         "detail": {"level": "L1", "verdict": "auto_approve", "reason": "r"}},
        {"seq": 4, "prev_event_hash": "z", "ts": 2300.0,
         "action_ref": "a2", "actor": "policy", "decision": "auto_execute",
         "detail": {"level": "L1"}},
        {"seq": 5, "prev_event_hash": "w", "ts": 2400.0,
         "action_ref": "a2", "actor": "executor", "decision": "executed", "detail": {}},
        {"seq": 6, "prev_event_hash": "v", "ts": 3000.0,
         "action_ref": "a3", "actor": "ai", "decision": "classify",
         "detail": {"level": "L2", "verdict": "to_human", "reason": "r"}},
        {"seq": 7, "prev_event_hash": "u", "ts": 3300.0,
         "action_ref": "a3", "actor": "u1", "decision": "approve", "detail": {}},
        {"seq": 8, "prev_event_hash": "t", "ts": 3400.0,
         "action_ref": "a3", "actor": "executor", "decision": "rolled_back",
         "detail": {"success": True}},
        {"seq": 9, "prev_event_hash": "s", "ts": 4000.0,
         "action_ref": "rule_table", "actor": "admin", "decision": "rule_change",
         "detail": {}},
    ]


class TestComputeMetrics(unittest.TestCase):
    """指标聚合口径：覆盖率、时效、拦截率、回滚、误动作。"""

    def test_classification_coverage(self):
        """出现过的动作均拿到分级裁决 → 覆盖率 1.0；伪动作不计入。"""
        m = compute_metrics(mk_events())
        self.assertAlmostEqual(m["classification_coverage"], 1.0)

    def test_coverage_missing_classify(self):
        """未分级动作拉低覆盖率。"""
        events = mk_events() + [
            {"seq": 10, "prev_event_hash": "r", "ts": 5000.0,
             "action_ref": "a4", "actor": "x", "decision": "fail_closed", "detail": {}},
        ]
        m = compute_metrics(events)
        self.assertAlmostEqual(m["classification_coverage"], 3 / 4)

    def test_approval_latency_percentiles(self):
        """P50/P95 取 classify→approve 时延分布（100s 与 300s 两档）。"""
        m = compute_metrics(mk_events())
        self.assertAlmostEqual(m["approval_latency_p50_seconds"], 200.0)
        self.assertAlmostEqual(m["approval_latency_p95_seconds"], 290.0)

    def test_blocking_rate(self):
        """拦截率 = L2/L3 裁决占比（2/3）。"""
        m = compute_metrics(mk_events())
        self.assertAlmostEqual(m["blocking_rate"], 2 / 3)

    def test_rollback_and_misaction(self):
        """回滚成功率 1/1；误动作率 = 回滚/(执行+回滚) = 1/2。"""
        m = compute_metrics(mk_events())
        self.assertAlmostEqual(m["rollback_success_rate"], 1.0)
        self.assertAlmostEqual(m["misaction_rate"], 0.5)

    def test_empty_inputs_return_none(self):
        """无数据时比率指标返回 None，不抛异常、不补 0。"""
        m = compute_metrics([])
        self.assertIsNone(m["classification_coverage"])
        self.assertIsNone(m["approval_latency_p50_seconds"])
        self.assertIsNone(m["blocking_rate"])
        self.assertIsNone(m["rollback_success_rate"])
        self.assertIsNone(m["misaction_rate"])
        self.assertIsNone(m["canary_catch_rate"])
        self.assertEqual(m["batch_capped_count"], 0)

    def test_canary_and_batch_counters(self):
        """金丝雀捕获率与批量上限计数从计数器读入。"""
        m = compute_metrics(mk_events(), canary_stats={"injected": 4, "caught": 3},
                            queue_metrics={"batch_capped": 2})
        self.assertAlmostEqual(m["canary_catch_rate"], 0.75)
        self.assertEqual(m["batch_capped_count"], 2)


class TestGateMetricsIntegration(unittest.TestCase):
    """闸门集成：事件带时间戳、回写接口、报表只读。"""

    def test_events_carry_timestamp_and_chain_verifies(self):
        """审计事件带 ts 字段，且链校验不受影响。"""
        gate = ActionGate()
        gate.submit(mk_req(action_id="m1"))
        events = gate.audit.events()
        self.assertTrue(all("ts" in e for e in events))
        ok, pos = gate.audit.verify()
        self.assertTrue(ok)
        self.assertIsNone(pos)

    def test_writeback_and_report(self):
        """执行结果回写后，报表反映执行与回滚口径。"""
        gate = ActionGate()
        gate.install_default_soc_rules()
        gate.assets.attach_backend(MockCmdbBackend({"host-1": ASSET_GENERAL}))
        d = gate.submit(mk_req(action_id="m2"))
        self.assertEqual(d.level, L1)
        gate.mark_executed("m2")
        rep = gate.metrics()
        self.assertAlmostEqual(rep["misaction_rate"], 0.0)
        gate.mark_rolled_back("m2", success=True)
        rep = gate.metrics()
        self.assertAlmostEqual(rep["rollback_success_rate"], 1.0)
        self.assertAlmostEqual(rep["misaction_rate"], 0.5)

    def test_report_is_readonly(self):
        """报表聚合不写审计链：前后事件数一致。"""
        gate = ActionGate()
        gate.submit(mk_req(action_id="m3"))
        before = len(gate.audit.events())
        gate.metrics()
        self.assertEqual(len(gate.audit.events()), before)

    def test_l2_action_flow_metrics(self):
        """L2 动作走审批后回写，拦截率与时效均有数据。"""
        gate = ActionGate()
        gate.install_default_soc_rules()
        gate.assets.attach_backend(MockCmdbBackend({"host-1": ASSET_GENERAL}))
        req = mk_req(action_id="m4", action_type="disable_account",
                     reversibility=REV_REVERSIBLE)
        d = gate.submit(req)
        self.assertEqual(d.level, L2)
        gate.registry.propose_change(
            {"op": "add", "approver_id": "u1", "independent_credential": True}, "p1")
        self.assertTrue(gate.registry.confirm_change("p2"))
        gate.approve("m4", req, d, "u1")
        gate.mark_executed("m4")
        rep = gate.metrics()
        self.assertAlmostEqual(rep["blocking_rate"], 1.0)
        self.assertIsNotNone(rep["approval_latency_p50_seconds"])


if __name__ == "__main__":
    unittest.main()
