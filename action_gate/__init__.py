# -*- coding: utf-8 -*-
"""AI 动作分级授权与审批闸门 —— 参考实现。

v0.7：新增合规报表指标聚合（metrics）——从审计链聚合分级覆盖率、
审批时效 P50/P95、拦截率、回滚成功率、误动作率、金丝雀捕获率、
批量上限触发次数；审计事件补充时间戳；闸门新增执行结果回写接口。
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
                       ResilientBackend, MockCmdbBackend, MockAlertChainBackend,
                       IdentityRegistryBackend)
from .gate import ActionGate
from .metrics import GateMetrics, compute_metrics

__version__ = "0.9.0"
