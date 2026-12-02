# -*- coding: utf-8 -*-
"""审批队列治理（M11/M16）：优先级、去重、限额、积压升级、批量处置上限。"""

import time
from collections import defaultdict, deque
from typing import Callable, Dict, Optional
from .models import ActionRequest, ASSET_RANK, ASSET_CORE

# 高危动作类型（用于优先级与批量上限分档）
HIGH_RISK_ACTIONS = {"block_ip", "isolate_host", "disable_account", "isolate_segment"}


class ApprovalQueue:
    def __init__(self, per_engine_limit: int = 20, window_seconds: int = 60,
                 backlog_threshold: int = 50,
                 batch_caps: Optional[Dict[str, int]] = None,
                 escalation: Optional[Callable[[str], None]] = None):
        self._items = deque()
        self._fingerprints = set()          # 去重：同源告警 + 同动作 + 同目标
        self._engine_windows: Dict[str, deque] = defaultdict(deque)  # 单引擎限额
        self._batch_counts: Dict[str, deque] = defaultdict(deque)    # 批量上限（按资产等级）
        self.per_engine_limit = per_engine_limit
        self.window_seconds = window_seconds
        self.backlog_threshold = backlog_threshold
        self.batch_caps = batch_caps or {ASSET_CORE: 3, "important": 10, "general": 30}
        self.escalation = escalation
        self.metrics = {"deduped": 0, "rate_limited": 0, "batch_capped": 0, "escalated": 0}

    def _fingerprint(self, req: ActionRequest) -> str:
        targets = ",".join(sorted(t.get("asset_id", "") for t in req.targets))
        return "%s|%s|%s|%s" % (req.source_alert_id, req.action_type, targets, req.requested_by)

    def _gc(self, dq: deque, now: float):
        while dq and now - dq[0] > self.window_seconds:
            dq.popleft()

    def submit(self, req: ActionRequest) -> (bool, str):
        """入队；返回 (是否入队, 原因)。被拒的动作照常由调用方写审计。"""
        now = time.time()
        fp = self._fingerprint(req)

        # 1. 去重（M11）
        if fp in self._fingerprints:
            self.metrics["deduped"] += 1
            return False, "deduped"

        # 2. 单引擎限额（M11）
        w = self._engine_windows[req.requested_by]
        self._gc(w, now)
        if len(w) >= self.per_engine_limit:
            self.metrics["rate_limited"] += 1
            return False, "engine_rate_limited"

        # 3. 批量处置上限（M16）：按最高目标资产等级分档
        top_tier = max((t.get("asset_tier", ASSET_CORE) for t in req.targets), key=lambda x: ASSET_RANK.get(x, 3)) if req.targets else ASSET_CORE
        cap = self.batch_caps.get(top_tier, 3)
        bc = self._batch_counts[top_tier]
        self._gc(bc, now)
        if len(bc) >= cap:
            self.metrics["batch_capped"] += 1
            return False, "batch_cap_exceeded"

        # 通过：入队（优先级见排序键）
        self._fingerprints.add(fp)
        w.append(now)
        bc.append(now)
        priority = self._priority(req)
        self._items.append((priority, now, req))
        # 4. 积压升级（M11）
        if len(self._items) > self.backlog_threshold and self.escalation:
            self.metrics["escalated"] += 1
            self.escalation("backlog_over_threshold")
        return True, "queued"

    def _priority(self, req: ActionRequest) -> tuple:
        """优先级 = 资产等级 × 动作风险（M11）：核心资产高危动作插队。"""
        tier = max((ASSET_RANK.get(t.get("asset_tier"), 1) for t in req.targets), default=3)
        risk = 1 if req.action_type in HIGH_RISK_ACTIONS else 0
        return (tier, risk)

    def pop(self) -> Optional[ActionRequest]:
        """取最高优先级的待审动作；同优先级按入队先后（FIFO）。
        按索引删除，避免 tuple 比较触及不可排序的 ActionRequest。"""
        if not self._items:
            return None
        best_idx, best = 0, self._items[0]
        for i, item in enumerate(self._items):
            if i == 0:
                continue
            if item[0] > best[0] or (item[0] == best[0] and item[1] < best[1]):
                best_idx, best = i, item
        del self._items[best_idx]
        return best[2]

    def resubmit(self, req: ActionRequest) -> (bool, str):
        """修改后重新入队（A10 收口）：移除原条目与指纹后重新提交，避免被去重拦截或重复排队。"""
        fp = self._fingerprint(req)
        self._fingerprints.discard(fp)
        self._items = deque(item for item in self._items
                            if self._fingerprint(item[2]) != fp)
        return self.submit(req)

    def size(self) -> int:
        return len(self._items)
