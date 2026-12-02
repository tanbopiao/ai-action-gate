# -*- coding: utf-8 -*-
"""审计链（M8）：前向指针事件链，防篡改、可回放、定期异地锚定。"""

import hashlib
import json
from typing import List, Optional


class AuditChain:
    def __init__(self):
        self._events: List[dict] = []
        self._anchors: List[dict] = []  # 定期摘要锚点（异地存证的本地模拟）

    def _hash(self, event: dict) -> str:
        payload = json.dumps(event, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(self, action_ref: str, actor: str, decision: str, detail: dict = None) -> dict:
        prev = self._events[-1]["event_hash"] if self._events else "GENESIS"
        event = {
            "seq": len(self._events) + 1,
            "prev_event_hash": prev,
            "action_ref": action_ref,
            "actor": actor,
            "decision": decision,
            "detail": detail or {},
        }
        event["event_hash"] = self._hash({k: v for k, v in event.items() if k != "event_hash"})
        self._events.append(event)
        return event

    def verify(self) -> (bool, Optional[int]):
        """校验指针链连续性；断链返回 (False, 断链位置)。"""
        prev = "GENESIS"
        for i, event in enumerate(self._events):
            if event["prev_event_hash"] != prev:
                return False, i
            recomputed = self._hash({k: v for k, v in event.items() if k != "event_hash"})
            if recomputed != event["event_hash"]:
                return False, i
            prev = event["event_hash"]
        return True, None

    def replay(self, action_ref: str) -> List[dict]:
        """从链上回放某动作的全链路事件。"""
        return [e for e in self._events if e["action_ref"] == action_ref]

    def anchor(self) -> dict:
        """定期锚定：对当前链摘要做哈希存证（生产环境应异地存储）。"""
        head = self._events[-1]["event_hash"] if self._events else "GENESIS"
        snapshot = {
            "length": len(self._events),
            "head_hash": head,
            "anchor_hash": self._hash({"length": len(self._events), "head": head}),
        }
        self._anchors.append(snapshot)
        return snapshot

    def verify_against_anchor(self, anchor: dict) -> bool:
        """存储层被整体重建时，用锚点发现不一致（M8）。"""
        if len(self._events) < anchor["length"]:
            return False
        head = self._events[anchor["length"] - 1]["event_hash"] if anchor["length"] else "GENESIS"
        return self._hash({"length": anchor["length"], "head": head}) == anchor["anchor_hash"]

    def events(self) -> List[dict]:
        return list(self._events)
