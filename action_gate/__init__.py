# -*- coding: utf-8 -*-
"""AI 动作分级授权与审批闸门 —— 参考实现。

v0.6：补齐三类参考算子——适配器后端（超时/重试/降级 + mock）、
内置 SOC 出厂规则集（可整体关闭）、审计链文件持久化（数据库留接口）。
覆盖设计验收口径 1–10、12（见 README 映射表）。
"""

from .models import (ActionRequest, EvidenceItem, Decision,
                     TIER_PRIMARY, TIER_RELAY, TIER_UNTRACEABLE,
                     ASSET_CORE, ASSET_IMPORTANT, ASSET_GENERAL,
                     REV_REVERSIBLE, REV_PARTIAL, REV_IRREVERSIBLE,
                     L0, L1, L2, L3)
from .rules import RuleTable, Rule, ANY, DEFAULT_SOC_RULES, DEFAULT_SOC_RULE_IDS
from .rules import install_default_rules, remove_default_rules
from .classifier import Classifier, DEFAULT_ROLE_BOUNDARIES
from .queue import ApprovalQueue
from .approval import (ApproverRegistry, BreakGlassManager, ApprovalEngine, ApprovalError)
from .audit import AuditChain, AuditSink, FileAuditSink
from .adapters import (AssetContextAdapter, EventContextAdapter,
                       ResilientBackend, MockCmdbBackend, MockAlertChainBackend)
from .gate import ActionGate

__version__ = "0.6.0"
