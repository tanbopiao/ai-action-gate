# -*- coding: utf-8 -*-
"""v0.8 多写者审计层测试：并发不丢事件、链尾锚定可核验、历史篡改可检出。"""

import json
import os
import shutil
import tempfile
import threading
import unittest

from action_gate.audit import AuditChain
from action_gate.multi_writer import AnchorLedger, MultiWriterAuditHub


class MultiWriterTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gate_mw_")
        self.hub = MultiWriterAuditHub(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestConcurrentWriters(MultiWriterTestBase):
    def test_concurrent_writers_no_event_loss(self):
        """多写者并发各写各的链：事件一个不丢。"""
        n_agents, n_events = 4, 50

        def writer(agent_id):
            chain = self.hub.chain_for(agent_id)
            for i in range(n_events):
                chain.append(f"act-{agent_id}-{i}", agent_id, "auto_execute", {})

        threads = [threading.Thread(target=writer, args=(f"agent{k}",))
                   for k in range(n_agents)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        total = 0
        for k in range(n_agents):
            chain = self.hub.chain_for(f"agent{k}")
            self.assertEqual(len(chain.events()), n_events, f"agent{k} 丢事件")
            ok, bad = chain.verify()
            self.assertTrue(ok, f"agent{k} 链断裂@{bad}")
            total += len(chain.events())
        self.assertEqual(total, n_agents * n_events)

    def test_anchor_and_verify(self):
        """锚定后三重核验通过；继续写再锚定仍通过（多轮锚定）。"""
        for agent in ("alpha", "beta"):
            chain = self.hub.chain_for(agent)
            for i in range(10):
                chain.append(f"act-{agent}-{i}", agent, "auto_execute", {})
        self.hub.anchor_all()
        ok, problems = self.hub.verify()
        self.assertTrue(ok, problems)

        # 第一轮锚定后再写、再锚定：总账只增不覆盖
        first_round = len(self.hub._ledger.entries())
        for agent in ("alpha", "beta"):
            chain = self.hub.chain_for(agent)
            for i in range(5):
                chain.append(f"act2-{agent}-{i}", agent, "auto_execute", {})
        self.hub.anchor_all()
        self.assertEqual(len(self.hub._ledger.entries()), first_round + 2)
        ok, problems = self.hub.verify()
        self.assertTrue(ok, problems)

    def test_empty_chain_anchor(self):
        """空链也可锚定（head=GENESIS），核验通过。"""
        self.hub.chain_for("idle")
        self.hub.anchor_all()
        ok, problems = self.hub.verify()
        self.assertTrue(ok, problems)


class TestTamperDetection(MultiWriterTestBase):
    def test_history_rewrite_detected(self):
        """改写历史事件：验链必断或与总账锚点对不上。"""
        chain = self.hub.chain_for("victim")
        for i in range(6):
            chain.append(f"act-{i}", "victim", "auto_execute", {})
        self.hub.anchor_all()
        ok, _ = self.hub.verify()
        self.assertTrue(ok)

        # 从持久层改写历史（模拟篡改者改账本）
        events_path = os.path.join(self.tmp, "chains", "victim", "audit_events.jsonl")
        with open(events_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        tampered = json.loads(lines[2])
        tampered["decision"] = "auto_approve"  # 篡改历史判定
        lines[2] = json.dumps(tampered, sort_keys=True, ensure_ascii=False) + "\n"
        with open(events_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        ok, problems = self.hub.verify()
        self.assertFalse(ok, "篡改历史未被检出")
        self.assertTrue(any(p.startswith("chain_broken:victim") or
                            p.startswith("anchor_head_mismatch:victim")
                            for p in problems), problems)

    def test_chain_truncation_detected(self):
        """删尾（链变短）：核验发现链比锚点短。"""
        chain = self.hub.chain_for("trunc")
        for i in range(6):
            chain.append(f"act-{i}", "trunc", "auto_execute", {})
        self.hub.anchor_all()
        events_path = os.path.join(self.tmp, "chains", "trunc", "audit_events.jsonl")
        with open(events_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        with open(events_path, "w", encoding="utf-8") as f:
            f.writelines(lines[:3])  # 删掉后 3 条

        ok, problems = self.hub.verify()
        self.assertFalse(ok, "删尾未被检出")
        self.assertTrue(any("chain_shorter_than_anchor:trunc" in p for p in problems),
                        problems)

    def test_missing_chain_fail_closed(self):
        """总账有锚但链未登记：核验失败（fail-closed），不静默放过。"""
        self.hub.chain_for("gone")
        self.hub.anchor_all()
        # 模拟中枢重启后只登记了另一条链
        hub2 = MultiWriterAuditHub(self.tmp)
        hub2.chain_for("other")
        ok, problems = hub2.verify()
        self.assertFalse(ok)
        self.assertTrue(any("chain_missing:gone" in p for p in problems), problems)


class TestLedgerAppendOnly(MultiWriterTestBase):
    def test_ledger_never_rewrites(self):
        """总账逐轮追加：旧条目原样保留，新条目追加在后。"""
        chain = self.hub.chain_for("appender")
        chain.append("act-1", "appender", "auto_execute", {})
        self.hub.anchor_all()
        first = self.hub._ledger.entries()
        chain.append("act-2", "appender", "auto_execute", {})
        self.hub.anchor_all()
        second = self.hub._ledger.entries()
        self.assertEqual(len(second), len(first) + 1)
        self.assertEqual(second[:len(first)], first)

    def test_anchor_hash_self_consistent(self):
        """总账条目锚点哈希可独立复算（不依赖链即可验真）。"""
        entry = self.hub._ledger.append("x", 3, "abc")
        self.assertTrue(AnchorLedger.anchor_hash(3, "abc") == entry["anchor_hash"])
        self.assertFalse(AnchorLedger.anchor_hash(4, "abc") == entry["anchor_hash"])


class TestRegisteredLegacyChain(MultiWriterTestBase):
    def test_register_existing_chain(self):
        """试点期既有单写者链可登记进中枢，不迁移不重写。"""
        legacy = AuditChain()  # 无持久层的内存链
        legacy.append("act-1", "legacy", "auto_execute", {})
        self.hub.register("legacy", legacy)
        self.hub.anchor_all()
        ok, problems = self.hub.verify()
        self.assertTrue(ok, problems)


class TestRestartContinuity(MultiWriterTestBase):
    def test_restart_then_continue(self):
        """中枢重启后建链：先恢复持久层正本再续写，接缝不断。"""
        chain = self.hub.chain_for("restarter")
        for i in range(5):
            chain.append(f"act-{i}", "restarter", "auto_execute", {})
        self.hub.anchor_all()

        hub2 = MultiWriterAuditHub(self.tmp)  # 模拟重启
        chain2 = hub2.chain_for("restarter")
        for i in range(3):
            chain2.append(f"act2-{i}", "restarter", "auto_execute", {})
        hub2.anchor_all()
        ok, problems = hub2.verify()
        self.assertTrue(ok, problems)
        self.assertEqual(len(chain2.events()), 8)

    def test_broken_persisted_refuses_start(self):
        """持久层已断链：建链即拒绝启动（fail-closed）。"""
        chain = self.hub.chain_for("broken")
        chain.append("act-1", "broken", "auto_execute", {})
        events_path = os.path.join(self.tmp, "chains", "broken", "audit_events.jsonl")
        with open(events_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        tampered = json.loads(lines[0])
        tampered["decision"] = "rejected_l3"
        lines[0] = json.dumps(tampered, sort_keys=True, ensure_ascii=False) + "\n"
        with open(events_path, "w", encoding="utf-8") as f:
            f.writelines(lines)

        hub2 = MultiWriterAuditHub(self.tmp)
        with self.assertRaises(RuntimeError):
            hub2.chain_for("broken")


if __name__ == "__main__":
    unittest.main()
