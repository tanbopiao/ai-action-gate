# -*- coding: utf-8 -*-
"""v0.9 身份登记表对接测试：等级由身份编码给出，来源可追溯，缺失 fail-closed。"""

import unittest

from action_gate import ActionGate, IdentityRegistryBackend, MockCmdbBackend, Rule
from action_gate.models import ActionRequest, EvidenceItem, L1

IDENTITY_CODE = "1.2.156.3088.1.30880001.30880002.0.P.3088.P001"


def make_request(action_id="act-1", asset_id="asset-a"):
    return ActionRequest(
        action_id=action_id, action_type="isolate_host",
        targets=[{"asset_id": asset_id}],
        params={"reversibility": "reversible"},
        rollback_plan="rollback: undo isolate",
        evidence=[EvidenceItem(query="q", record="r", collected_at="2026-12-02T10:00:00+08:00",
                               source_system="siem", source_tier="primary")],
        requested_by="agent-1", agent_role="responder", source_alert_id="alert-1",
    )


class IdentityTierTest(unittest.TestCase):
    def setUp(self):
        self.gate = ActionGate()
        self.gate.assets.attach_backend(IdentityRegistryBackend({
            "asset-a": {"tier": "general", "identity_code": IDENTITY_CODE},
        }))
        self.gate.update_rule(Rule("r1", "isolate_host", "general", "reversible", L1),
                              changed_by="test")

    def test_tier_from_identity_registry(self):
        """等级由身份登记表给出，不再依赖外部资产系统实时查询。"""
        decision = self.gate.submit(make_request())
        self.assertEqual(decision.level, L1)

    def test_tier_source_traceable_in_audit(self):
        """分级事件携带等级来源：可追溯至身份编码。"""
        self.gate.submit(make_request())
        events = self.gate.audit.events()
        classify = next(e for e in events if e.get("decision") == "classify")
        sources = classify.get("detail", {}).get("tier_sources")
        self.assertIsNotNone(sources, f"classify 事件缺 tier_sources：{classify}")
        self.assertEqual(sources.get("asset-a"), IDENTITY_CODE)

    def test_unregistered_asset_fail_closed(self):
        """未登记资产：按最高等级处理，来源标记为缺失降级。"""
        decision = self.gate.submit(make_request(asset_id="unknown-asset"))
        req = self.gate._requests["act-1"]
        target = req.targets[0]
        self.assertEqual(target["asset_tier"], "core")
        self.assertTrue(target["tier_degraded"])
        self.assertEqual(target["tier_source"], "degraded_missing")

    def test_backend_without_source_backward_compat(self):
        """旧后端（无 get_tier_source）不受影响：来源记为外部查询。"""
        gate = ActionGate()
        gate.assets.attach_backend(MockCmdbBackend({"asset-a": "general"}))
        gate.update_rule(Rule("r1", "isolate_host", "general", "reversible", L1),
                         changed_by="test")
        gate.submit(make_request())
        target = gate._requests["act-1"].targets[0]
        self.assertEqual(target["tier_source"], "external_query")

    def test_caller_cannot_self_declare_lower_tier(self):
        """提交方自报低等级不采信：等级以登记表为准（防降级套利）。"""
        req = make_request()
        req.targets[0]["asset_tier"] = "general"  # 自报一般资产
        # 登记表登记为核心资产
        self.gate.assets.attach_backend(IdentityRegistryBackend({
            "asset-a": {"tier": "core", "identity_code": IDENTITY_CODE},
        }))
        self.gate.submit(req)
        target = self.gate._requests["act-1"].targets[0]
        self.assertEqual(target["asset_tier"], "core")
        self.assertEqual(target["tier_source"], IDENTITY_CODE)


if __name__ == "__main__":
    unittest.main()
