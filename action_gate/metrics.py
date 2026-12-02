# -*- coding: utf-8 -*-
"""合规报表指标聚合（v0.7）：从审计链事件聚合为报表口径。

数据源是审计链本身（单一事实来源）；聚合只读、不写链。
指标口径（对应篇二「闸门合规报表」行）：
- 分级覆盖率：拿到分级裁决的动作占全部出现动作的比例；
- 审批时效 P50/P95：classify → approve 的耗时分布（秒）；
- 拦截率：分级裁决中 L2/L3（转人工/拒绝）占比；
- 回滚成功率：回滚动作中成功回滚的比例（detail.success）；
- 误动作率：执行与回滚动作中，回滚所占比例；
- 金丝雀捕获率：审批人识破假判例比例（M14）；
- 批量上限触发次数：队列治理计数（M16）。
伪动作（规则表、审批人列表治理）不计入动作口径。
"""

from typing import Dict, List, Optional

# 治理类伪动作：不是真实处置动作，不计入动作指标
_PSEUDO_REFS = {"rule_table", "approver_registry"}

_LEVELS_BLOCKING = ("L2", "L3")


def _percentile(sorted_vals: List[float], pct: float) -> Optional[float]:
    """线性插值百分位；空列表返回 None。"""
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (len(sorted_vals) - 1) * pct
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def compute_metrics(events: List[dict],
                    canary_stats: Optional[Dict[str, int]] = None,
                    queue_metrics: Optional[Dict[str, int]] = None) -> dict:
    """从审计事件列表聚合报表指标；只读，不修改事件。"""
    classify_by_action: Dict[str, dict] = {}
    approve_ts: Dict[str, float] = {}
    action_refs = set()
    classify_total = 0
    blocking_total = 0
    executed_total = 0
    rolled_back_total = 0
    rolled_back_success = 0

    for e in events:
        ref = e.get("action_ref")
        if ref in _PSEUDO_REFS:
            continue
        action_refs.add(ref)
        decision = e.get("decision")
        detail = e.get("detail") or {}
        if decision == "classify":
            classify_total += 1
            classify_by_action.setdefault(ref, e)
            if detail.get("level") in _LEVELS_BLOCKING:
                blocking_total += 1
        elif decision == "approve":
            approve_ts.setdefault(ref, e.get("ts"))
        elif decision == "executed":
            executed_total += 1
        elif decision == "rolled_back":
            rolled_back_total += 1
            if detail.get("success") is True:
                rolled_back_success += 1

    # 审批时效：classify → approve（秒）
    latencies = sorted(
        approve_ts[ref] - ev["ts"]
        for ref, ev in classify_by_action.items()
        if ref in approve_ts and approve_ts[ref] >= ev["ts"]
    )

    canary_stats = canary_stats or {}
    injected = canary_stats.get("injected", 0)
    caught = canary_stats.get("caught", 0)

    return {
        "classification_coverage": (len(classify_by_action) / len(action_refs))
                                   if action_refs else None,
        "approval_latency_p50_seconds": _percentile(latencies, 0.50),
        "approval_latency_p95_seconds": _percentile(latencies, 0.95),
        "blocking_rate": (blocking_total / classify_total) if classify_total else None,
        "rollback_success_rate": (rolled_back_success / rolled_back_total)
                                 if rolled_back_total else None,
        "misaction_rate": (rolled_back_total / (executed_total + rolled_back_total))
                          if (executed_total + rolled_back_total) else None,
        "canary_catch_rate": (caught / injected) if injected else None,
        "batch_capped_count": (queue_metrics or {}).get("batch_capped", 0),
    }


class GateMetrics:
    """闸门报表入口：直接从闸门实例读取审计链与计数器。"""

    def __init__(self, gate):
        self._gate = gate

    def report(self) -> dict:
        return compute_metrics(
            self._gate.audit.events(),
            canary_stats=dict(self._gate.engine.canary_stats),
            queue_metrics=dict(self._gate.queue.metrics),
        )
