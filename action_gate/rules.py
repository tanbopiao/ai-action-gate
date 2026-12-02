# -*- coding: utf-8 -*-
"""分级规则表（M7）：整个系统的"法律"，变更必须入审计链。

规则 = (动作类型, 资产等级, 可逆性, 时间窗口) → 级别。
未命中任何规则 → 一律 L2（fail-closed）。
"""

from typing import Dict, List, Optional, Tuple
from .models import (L0, L1, L2, L3, ASSET_CORE, ASSET_IMPORTANT, ASSET_GENERAL,
                     REV_REVERSIBLE)

# 通配符
ANY = "*"

# 资产等级通配展开顺序（具体优先于通配）
_TIER_SPECIFICITY = {ASSET_CORE: 3, ASSET_IMPORTANT: 2, ASSET_GENERAL: 1, ANY: 0}


class Rule:
    def __init__(self, rule_id: str, action_type: str, asset_tier: str,
                 reversibility: str, level: str, window: Optional[Tuple[int, int]] = None):
        self.rule_id = rule_id
        self.action_type = action_type
        self.asset_tier = asset_tier
        self.reversibility = reversibility
        self.level = level
        self.window = window  # (start_hour, end_hour)，None 表示全时段

    def matches(self, action_type: str, asset_tier: str, reversibility: str, hour: int) -> bool:
        if self.action_type != ANY and self.action_type != action_type:
            return False
        if self.asset_tier != ANY and self.asset_tier != asset_tier:
            return False
        if self.reversibility != ANY and self.reversibility != reversibility:
            return False
        if self.window is not None:
            start, end = self.window
            if not (start <= hour < end):
                return False
        return True

    def specificity(self) -> int:
        """越具体的规则优先级越高。"""
        return (
            1 if self.action_type != ANY else 0,
            _TIER_SPECIFICITY.get(self.asset_tier, 0),
            1 if self.reversibility != ANY else 0,
            1 if self.window is not None else 0,
        )


class RuleTable:
    """规则表：热更新；每次变更记录变更差异，由调用方写入审计链。"""

    def __init__(self):
        self._rules: Dict[str, Rule] = {}
        self.version = 0

    def upsert(self, rule: Rule, changed_by: str) -> dict:
        """新增或更新规则；返回变更差异（调用方负责入审计链）。"""
        old = self._rules.get(rule.rule_id)
        self._rules[rule.rule_id] = rule
        self.version += 1
        return {
            "kind": "upsert",
            "rule_id": rule.rule_id,
            "changed_by": changed_by,
            "old": None if old is None else {
                "level": old.level, "action_type": old.action_type,
                "asset_tier": old.asset_tier, "reversibility": old.reversibility,
            },
            "new": {"level": rule.level, "action_type": rule.action_type,
                    "asset_tier": rule.asset_tier, "reversibility": rule.reversibility},
        }

    def remove(self, rule_id: str, changed_by: str) -> Optional[dict]:
        if rule_id not in self._rules:
            return None
        old = self._rules.pop(rule_id)
        self.version += 1
        return {"kind": "remove", "rule_id": rule_id, "changed_by": changed_by,
                "old": {"level": old.level, "action_type": old.action_type,
                        "asset_tier": old.asset_tier, "reversibility": old.reversibility}}

    def match(self, action_type: str, asset_tier: str, reversibility: str, hour: int) -> Optional[Rule]:
        """返回最具体的命中规则；无命中返回 None（调用方按 L2 处理）。"""
        hits = [r for r in self._rules.values()
                if r.matches(action_type, asset_tier, reversibility, hour)]
        if not hits:
            return None
        hits.sort(key=lambda r: r.specificity(), reverse=True)
        return hits[0]

    def all_rules(self) -> List[Rule]:
        return list(self._rules.values())


# ---- 出厂默认规则集（v0.6 第一阶段）----
# 设计原则：只读放行、一般资产可逆处置降一档、其余不配规则（未命中仍 fail-closed L2）。
# 可整体安装/卸载；卸载后回到纯 fail-closed。规则变更仍走 M7 治理（入审计链）。

DEFAULT_SOC_RULES: List[Rule] = [
    # 只读查询：全资产、可逆 → L0 自动放行
    Rule("soc-default-query-log", "query_log", ANY, REV_REVERSIBLE, L0),
    # 一般资产的可逆处置 → L1 自动放行（重要/核心资产不配规则 → fail-closed L2）
    Rule("soc-default-block-ip", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1),
    Rule("soc-default-isolate-host", "isolate_host", ASSET_GENERAL, REV_REVERSIBLE, L1),
    # 账号禁用（部分可逆，影响业务）与网段隔离（影响面大）→ 不自动放行，转人工
    Rule("soc-default-disable-account", "disable_account", ANY, ANY, L2),
    Rule("soc-default-isolate-segment", "isolate_segment", ANY, ANY, L2),
]

DEFAULT_SOC_RULE_IDS = [r.rule_id for r in DEFAULT_SOC_RULES]


def install_default_rules(rule_table: RuleTable, changed_by: str = "system") -> List[dict]:
    """整体安装出厂规则集；返回逐条变更差异（调用方负责入审计链）。"""
    return [rule_table.upsert(r, changed_by) for r in DEFAULT_SOC_RULES]


def remove_default_rules(rule_table: RuleTable, changed_by: str = "system") -> List[dict]:
    """整体卸载出厂规则集（可整体关闭）；返回逐条变更差异。"""
    diffs = []
    for rule_id in DEFAULT_SOC_RULE_IDS:
        diff = rule_table.remove(rule_id, changed_by)
        if diff:
            diffs.append(diff)
    return diffs
