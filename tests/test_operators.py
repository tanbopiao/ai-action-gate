# -*- coding: utf-8 -*-
"""v0.6 算子补齐测试：适配器后端（超时/重试/降级）、内置规则集、审计链持久化。

运行：python -m unittest discover -s tests -v
"""

import sys
import os
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from action_gate import (ActionRequest, EvidenceItem, RuleTable, AuditChain,
                         FileAuditSink, AssetContextAdapter, EventContextAdapter,
                         ResilientBackend, MockCmdbBackend, MockAlertChainBackend,
                         ActionGate, install_default_rules, remove_default_rules,
                         ASSET_CORE, ASSET_IMPORTANT, ASSET_GENERAL,
                         REV_REVERSIBLE, L0, L1, L2)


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


class TestResilientBackend(unittest.TestCase):
    """适配器后端算子：超时、重试、降级。"""

    def test_mock_backend_query(self):
        """mock 后端正常返回资产等级与告警链。"""
        cmdb = MockCmdbBackend({"host-1": ASSET_GENERAL})
        adapter = AssetContextAdapter()
        adapter.attach_backend(cmdb)
        self.assertEqual(adapter.get_asset_tier("host-1"), ASSET_GENERAL)

    def test_retry_then_success(self):
        """瞬时失败在重试预算内恢复 → 正常返回，不降级。"""
        class Flaky(MockCmdbBackend):
            def __init__(self):
                super().__init__({"host-1": ASSET_GENERAL})
                self.calls = 0

            def get_asset_tier(self, asset_id):
                self.calls += 1
                if self.calls < 3:
                    raise ConnectionError("flaky")
                return self._tiers.get(asset_id)

        adapter = AssetContextAdapter()
        adapter.attach_backend(ResilientBackend(Flaky(), max_retries=3, backoff_s=0.01))
        self.assertEqual(adapter.get_asset_tier("host-1"), ASSET_GENERAL)

    def test_exhausted_retries_degrade_to_none(self):
        """持续失败 → 重试耗尽 → 降级返回 None（fail-closed）。"""
        adapter = AssetContextAdapter()
        adapter.attach_backend(ResilientBackend(MockCmdbBackend(fail=True),
                                                max_retries=2, backoff_s=0.01))
        self.assertIsNone(adapter.get_asset_tier("host-1"))

    def test_alert_chain_backend_degrade(self):
        """告警链后端不可达 → 降级返回 None（缺上下文不允许自动放行）。"""
        adapter = EventContextAdapter()
        adapter.attach_backend(ResilientBackend(MockAlertChainBackend(fail=True),
                                                max_retries=1, backoff_s=0.01))
        self.assertIsNone(adapter.get_alert_chain("alert-1"))


class TestDefaultSocRules(unittest.TestCase):
    """内置 SOC 出厂规则集：整体安装、整体关闭、默认仍 fail-closed。"""

    def test_install_enables_default_levels(self):
        """安装后：只读 L0、一般资产可逆处置 L1、账号禁用/网段隔离 L2。"""
        rt = RuleTable()
        install_default_rules(rt, "admin")
        from action_gate import Classifier
        c = Classifier(rt)
        self.assertEqual(c.classify(mk_req(action_type="query_log")).level, L0)
        self.assertEqual(c.classify(mk_req(action_type="block_ip")).level, L1)
        self.assertEqual(c.classify(mk_req(action_type="isolate_host")).level, L1)
        self.assertEqual(c.classify(mk_req(action_type="disable_account")).level, L2)
        self.assertEqual(c.classify(mk_req(action_type="isolate_segment")).level, L2)

    def test_core_asset_not_covered_fails_closed(self):
        """核心资产不在出厂规则覆盖内 → 未命中 fail-closed L2。"""
        rt = RuleTable()
        install_default_rules(rt, "admin")
        from action_gate import Classifier
        d = Classifier(rt).classify(mk_req(tier=ASSET_CORE))
        self.assertEqual(d.level, L2)
        self.assertEqual(d.reason, "no_rule_match_fail_closed")

    def test_remove_restores_fail_closed(self):
        """整体卸载后回到纯 fail-closed：所有动作未命中 → L2。"""
        rt = RuleTable()
        install_default_rules(rt, "admin")
        remove_default_rules(rt, "admin")
        from action_gate import Classifier
        c = Classifier(rt)
        for at in ("query_log", "block_ip", "isolate_host"):
            d = c.classify(mk_req(action_type=at))
            self.assertEqual(d.level, L2)

    def test_gate_install_writes_audit(self):
        """经闸门安装/卸载 → 变更差异入审计链（M7）。"""
        gate = ActionGate()
        gate.install_default_soc_rules("admin")
        changes = [e for e in gate.audit.events() if e["decision"] == "rule_change"]
        self.assertEqual(len(changes), 5)
        gate.remove_default_soc_rules("admin")
        changes = [e for e in gate.audit.events() if e["decision"] == "rule_change"]
        self.assertEqual(len(changes), 10)


class TestAuditPersistence(unittest.TestCase):
    """审计链持久化算子：文件追加写、锚定导出、断链拒绝恢复。"""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sink = FileAuditSink(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_events_persisted_append_only(self):
        """事件同步落盘 JSONL，逐行追加。"""
        chain = AuditChain(sink=self.sink)
        chain.append("a1", "agent", "classify", {"level": "L1"})
        chain.append("a1", "human", "approve", {})
        rows = self.sink.read_events()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["action_ref"], "a1")

    def test_anchor_export(self):
        """定期锚定导出：锚点快照写入持久层。"""
        chain = AuditChain(sink=self.sink)
        chain.append("a1", "agent", "classify", {})
        chain.export_anchor(self.sink)
        anchors = self.sink.read_anchors()
        self.assertEqual(len(anchors), 1)
        self.assertTrue(chain.verify_against_anchor(anchors[0]))

    def test_restore_rejects_tampered_chain(self):
        """恢复时验链：被篡改的持久层断链 → 拒绝恢复（fail-closed）。"""
        chain = AuditChain(sink=self.sink)
        chain.append("a1", "agent", "classify", {})
        chain.append("a1", "human", "approve", {})
        rows = self.sink.read_events()
        rows[0]["actor"] = "attacker"  # 篡改历史行
        fresh = AuditChain()
        ok, pos = fresh.restore(rows)
        self.assertFalse(ok)
        self.assertEqual(pos, 0)
        self.assertEqual(fresh.events(), [])

    def test_restore_accepts_intact_chain(self):
        """完整链恢复成功，验链通过。"""
        chain = AuditChain(sink=self.sink)
        chain.append("a1", "agent", "classify", {})
        chain.append("a1", "human", "approve", {})
        rows = self.sink.read_events()
        fresh = AuditChain()
        ok, pos = fresh.restore(rows)
        self.assertTrue(ok)
        self.assertIsNone(pos)
        self.assertEqual(len(fresh.events()), 2)
        self.assertTrue(fresh.verify()[0])


if __name__ == "__main__":
    unittest.main()
