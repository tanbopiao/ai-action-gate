# -*- coding: utf-8 -*-
"""AI 动作分级授权与审批闸门 —— 参考实现（一期最小闭环）。

模块：models / rules / classifier / queue / approval / audit / adapters / gate。
覆盖设计验收口径 1–10、12（见 README 映射表）。
"""

from .models import (ActionRequest, EvidenceItem, Decision,
                     TIER_PRIMARY, TIER_RELAY, TIER_UNTRACEABLE,
                     ASSET_CORE, ASSET_IMPORTANT, ASSET_GENERAL,
                     REV_REVERSIBLE, REV_PARTIAL, REV_IRREVERSIBLE,
                     L0, L1, L2, L3)
from .rules import RuleTable, Rule, ANY
from .classifier import Classifier, DEFAULT_ROLE_BOUNDARIES
from .queue import ApprovalQueue
from .approval import (ApproverRegistry, BreakGlassManager, ApprovalEngine, ApprovalError)
from .audit import AuditChain
from .adapters import AssetContextAdapter, EventContextAdapter
from .gate import ActionGate

__version__ = "0.5.0"
