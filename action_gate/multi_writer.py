# -*- coding: utf-8 -*-
"""多写者审计层（v0.8）：每写者独立哈希链＋定期链尾锚定合并进总账。

背景：单写者文件型审计链在多智能体并发场景下会互相覆盖（M8 单写者约束）。
本模块不改动已验证的内核（AuditChain 哈希链逻辑原样复用），在其上叠加：

  1. 每个写者（智能体）一条独立 AuditChain，各自持久化目录互不混写；
  2. 中枢（hub）周期性把各链链尾锚定进总账（append-only，只增不覆盖）；
  3. 核验＝逐链验链＋逐锚点对链核验：历史被改写必然与总账锚点对不上。

并发约定：同一写者内部串行（单执行器），不同写者之间无共享可变状态，
天然并发；总账追加用线程锁保护。备选的「中央写入服务」方案成新单点，
已由分链锚定合并方案取代（无新单点）。
"""

import hashlib
import json
import os
import threading
import time
from typing import Dict, List, Optional, Tuple

from .audit import AuditChain, FileAuditSink


class AnchorLedger:
    """总账：各链链尾锚点的 append-only 账本，只增不覆盖。"""

    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._lock = threading.Lock()
        self._entries: List[dict] = []
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        self._entries.append(json.loads(line))

    @staticmethod
    def anchor_hash(length: int, head_hash: str) -> str:
        payload = json.dumps({"length": length, "head": head_hash},
                             sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(self, agent_id: str, length: int, head_hash: str) -> dict:
        entry = {
            "agent_id": agent_id,
            "length": length,
            "head_hash": head_hash,
            "anchor_hash": self.anchor_hash(length, head_hash),
            "ts": time.time(),
        }
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
            self._entries.append(entry)
        return entry

    def entries(self, agent_id: Optional[str] = None) -> List[dict]:
        if agent_id is None:
            return list(self._entries)
        return [e for e in self._entries if e["agent_id"] == agent_id]


class MultiWriterAuditHub:
    """多写者审计中枢：管理各写者独立链，周期锚定合并，统一核验。"""

    def __init__(self, dir_path: str):
        self.dir_path = dir_path
        os.makedirs(dir_path, exist_ok=True)
        self._chains_dir = os.path.join(dir_path, "chains")
        self._ledger = AnchorLedger(os.path.join(dir_path, "anchor_ledger.jsonl"))
        self._chains: Dict[str, AuditChain] = {}
        self._lock = threading.Lock()

    def chain_for(self, agent_id: str) -> AuditChain:
        """取（或建）某写者的独立链；新链自动挂独立持久化目录。

        目录中已有持久层正本时先恢复再续写（断链拒绝启动，fail-closed），
        避免内存链从 GENESIS 重起造成持久层接缝断裂。
        """
        with self._lock:
            if agent_id not in self._chains:
                sink = FileAuditSink(os.path.join(self._chains_dir, agent_id))
                chain = AuditChain(sink=sink)
                persisted = sink.read_events()
                if persisted:
                    ok, bad = chain.restore(persisted)
                    if not ok:
                        raise RuntimeError(f"audit_chain_broken:{agent_id}@{bad}")
                self._chains[agent_id] = chain
            return self._chains[agent_id]

    def register(self, agent_id: str, chain: AuditChain):
        """登记既有链（如试点期已存在的单写者链），不迁移不重写。"""
        with self._lock:
            self._chains[agent_id] = chain

    def anchor_all(self) -> List[dict]:
        """把当前所有链的链尾锚定进总账；返回本次写入的锚点条目。"""
        written = []
        with self._lock:
            for agent_id, chain in self._chains.items():
                snapshot = chain.anchor()
                written.append(self._ledger.append(
                    agent_id, snapshot["length"], snapshot["head_hash"]))
        return written

    def _chain_events(self, agent_id: str, chain: AuditChain) -> List[dict]:
        """核验一律读持久层正本：能发现存储被改写，而非只看内存。"""
        if chain._sink is not None and isinstance(chain._sink, FileAuditSink):
            return chain._sink.read_events()
        return chain.events()

    def verify(self) -> Tuple[bool, List[str]]:
        """三重核验：逐链验链、逐锚点对链、锚点自洽。任一失败即 fail。"""
        problems: List[str] = []
        with self._lock:
            agents = dict(self._chains)
        # 锚点自洽：总账条目自身哈希可复算
        for entry in self._ledger.entries():
            if AnchorLedger.anchor_hash(entry["length"], entry["head_hash"]) != entry["anchor_hash"]:
                problems.append(f"ledger_anchor_hash_mismatch:{entry['agent_id']}")
        # 逐链核验
        for agent_id, chain in agents.items():
            events = self._chain_events(agent_id, chain)
            ok, bad_idx = self._verify_list(events)
            if not ok:
                problems.append(f"chain_broken:{agent_id}@{bad_idx}")
                continue
            for entry in self._ledger.entries(agent_id):
                length = entry["length"]
                if len(events) < length:
                    problems.append(f"chain_shorter_than_anchor:{agent_id}@{length}")
                    continue
                head = events[length - 1]["event_hash"] if length else "GENESIS"
                if head != entry["head_hash"]:
                    problems.append(f"anchor_head_mismatch:{agent_id}@{length}")
        # 总账里有锚、但链未登记：按缺失处理（fail-closed）
        anchored_ids = {e["agent_id"] for e in self._ledger.entries()}
        for missing in anchored_ids - set(agents):
            problems.append(f"chain_missing:{missing}")
        return (not problems), problems

    @staticmethod
    def _verify_list(events: List[dict]) -> Tuple[bool, Optional[int]]:
        prev = "GENESIS"
        for i, event in enumerate(events):
            if event.get("prev_event_hash") != prev:
                return False, i
            payload = {k: v for k, v in event.items() if k != "event_hash"}
            recomputed = hashlib.sha256(json.dumps(
                payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
            if recomputed != event.get("event_hash"):
                return False, i
            prev = event["event_hash"]
        return True, None
