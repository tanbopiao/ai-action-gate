# -*- coding: utf-8 -*-
"""审计链（M8）：前向指针事件链，防篡改、可回放、定期异地锚定。

v0.6 第一阶段：新增持久化算子——文件型追加写（JSONL）＋定期锚定导出；
数据库型留 AuditSink 接口，生产部署自行实现。
"""

import hashlib
import json
import os
import time
from typing import List, Optional


class AuditSink:
    """持久化算子接口：数据库型后端实现本接口即可接入（M8 留接口）。"""

    def append_event(self, event: dict):
        raise NotImplementedError

    def save_anchor(self, snapshot: dict):
        raise NotImplementedError


class FileAuditSink(AuditSink):
    """文件型持久化算子：事件追加写 JSONL，锚点摘要单独落盘。

    目录由部署方指定；写入为逐行追加（append-only），不重写历史行。
    """

    def __init__(self, dir_path: str):
        self.dir_path = dir_path
        os.makedirs(dir_path, exist_ok=True)
        self._events_path = os.path.join(dir_path, "audit_events.jsonl")
        self._anchors_path = os.path.join(dir_path, "audit_anchors.jsonl")

    def append_event(self, event: dict):
        with open(self._events_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")

    def save_anchor(self, snapshot: dict):
        with open(self._anchors_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(snapshot, sort_keys=True, ensure_ascii=False) + "\n")

    def read_events(self) -> List[dict]:
        if not os.path.exists(self._events_path):
            return []
        out = []
        with open(self._events_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def read_anchors(self) -> List[dict]:
        if not os.path.exists(self._anchors_path):
            return []
        out = []
        with open(self._anchors_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out


class AuditChain:
    def __init__(self, sink: Optional[AuditSink] = None):
        self._events: List[dict] = []
        self._anchors: List[dict] = []  # 定期摘要锚点（异地存证的本地模拟）
        self._sink = sink  # 持久化算子（v0.6）：None 表示仅内存

    def attach_sink(self, sink: AuditSink):
        """接入持久化算子；接入后新事件与锚点同步落盘。"""
        self._sink = sink

    def _hash(self, event: dict) -> str:
        payload = json.dumps(event, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(self, action_ref: str, actor: str, decision: str, detail: dict = None) -> dict:
        prev = self._events[-1]["event_hash"] if self._events else "GENESIS"
        event = {
            "seq": len(self._events) + 1,
            "prev_event_hash": prev,
            "ts": time.time(),
            "action_ref": action_ref,
            "actor": actor,
            "decision": decision,
            "detail": detail or {},
        }
        event["event_hash"] = self._hash({k: v for k, v in event.items() if k != "event_hash"})
        self._events.append(event)
        if self._sink is not None:
            self._sink.append_event(event)
        return event

    def verify(self) -> (bool, Optional[int]):
        """校验指针链连续性；断链返回 (False, 断链位置)。"""
        return self._verify_list(self._events)

    def _verify_list(self, events: List[dict]) -> (bool, Optional[int]):
        prev = "GENESIS"
        for i, event in enumerate(events):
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
        if self._sink is not None:
            self._sink.save_anchor(snapshot)
        return snapshot

    def restore(self, events: List[dict]) -> (bool, Optional[int]):
        """从持久层恢复事件链；恢复后先验链，断链拒绝恢复（fail-closed）。"""
        ok, pos = self._verify_list(events)
        if not ok:
            return False, pos
        self._events = list(events)
        return True, None

    def export_anchor(self, sink: AuditSink) -> dict:
        """定期锚定导出：生成锚点快照并写入指定持久层（生产环境应异地存储）。
        与已接入的持久层相同则不重复写入。"""
        snapshot = self.anchor()
        if sink is not self._sink:
            sink.save_anchor(snapshot)
        return snapshot

    def verify_against_anchor(self, anchor: dict) -> bool:
        """存储层被整体重建时，用锚点发现不一致（M8）。"""
        if len(self._events) < anchor["length"]:
            return False
        head = self._events[anchor["length"] - 1]["event_hash"] if anchor["length"] else "GENESIS"
        return self._hash({"length": anchor["length"], "head": head}) == anchor["anchor_hash"]

    def events(self) -> List[dict]:
        return list(self._events)
