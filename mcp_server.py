#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ai-action-gate MCP stdio 服务入口（纯标准库，零依赖）

把闸门核心的只读能力暴露为 MCP 工具，协议实现为最小 JSON-RPC 2.0 stdio
循环（initialize / tools/list / tools/call / ping），不引入 mcp SDK，
维持「纯标准库、零依赖、不新增服务进程」的轻量化铁律。

只读边界：本入口只暴露分级判定与规则/角色清单查询，不提交审批队列、
不写审计链；写路径（submit/审批/熔断）请通过库 API 在受控环境使用。

用法（MCP 客户端配置）：
  {
    "mcpServers": {
      "ai-action-gate": {"command": "ai-action-gate-mcp"}
    }
  }
或安装后直接运行：
  ai-action-gate-mcp
"""
import json
import sys

from action_gate.classifier import Classifier, DEFAULT_ROLE_BOUNDARIES
from action_gate.models import ActionRequest, EvidenceItem
from action_gate.rules import RuleTable

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ai-action-gate", "version": "1.0.0"}

_CLASSIFY_SCHEMA = {
    "type": "object",
    "properties": {
        "action_id": {"type": "string", "description": "动作请求唯一标识"},
        "action_type": {"type": "string", "description": "动作类型，如 block_ip / isolate_host / query_log"},
        "targets": {
            "type": "array", "items": {"type": "object"},
            "description": "目标列表，每项含 asset_id（asset_tier 缺省按核心资产 fail-closed）",
        },
        "evidence": {
            "type": "array", "items": {"type": "object"},
            "description": "结构化证据项列表：query/record/collected_at/source_system/source_tier",
        },
        "agent_role": {"type": "string", "description": "提交方 Agent 被授权的角色（M18 行为-角色校验）"},
        "rollback_plan": {"type": "string", "description": "回滚方案（缺失视为 L2，附加约束）"},
        "confidence": {"type": "number", "description": "AI 自报置信度，仅参考，不参与分级（M3）"},
    },
    "required": ["action_id", "action_type"],
}

_ROLES_SCHEMA = {"type": "object", "properties": {}}

_LEVELS_DOC = (
    "L0=自动放行（低风险只读）；L1=自动放行（带留痕）；"
    "L2=转人工审批（默认 fail-closed）；L3=高危默认拒绝（显式放行清单内才放）。"
    "判定顺序：行为-角色边界（M18）→ 证据充分性（M15）→ 可逆性（M4）→ 规则匹配（未命中 L2）。"
)

TOOLS = [
    {"name": "classify_action",
     "description": "对一条 AI 处置动作请求做只读分级判定（L0-L3 + 裁决理由），不提交审批、不写审计",
     "inputSchema": _CLASSIFY_SCHEMA},
    {"name": "list_role_boundaries",
     "description": "查询默认 Agent 角色 → 允许动作类型清单（M18 行为-角色边界）",
     "inputSchema": _ROLES_SCHEMA},
    {"name": "explain_levels",
     "description": "解释 L0-L3 分级语义与判定顺序（静态说明）",
     "inputSchema": _ROLES_SCHEMA},
]


def _build_request(args):
    evidence = []
    for e in args.get("evidence") or []:
        evidence.append(EvidenceItem(
            query=e.get("query", ""),
            record=e.get("record", ""),
            collected_at=e.get("collected_at", ""),
            source_system=e.get("source_system", ""),
            source_tier=e.get("source_tier", "untraceable"),
        ))
    return ActionRequest(
        action_id=args.get("action_id", ""),
        action_type=args.get("action_type", ""),
        targets=list(args.get("targets") or []),
        evidence=evidence,
        confidence=float(args.get("confidence") or 0.0),
        rollback_plan=args.get("rollback_plan", ""),
        agent_role=args.get("agent_role", ""),
    )


def _run(tool, args):
    if tool == "classify_action":
        try:
            req = _build_request(args)
        except ValueError as exc:
            return "参数错误: %s" % exc, True
        if not req.action_id or not req.action_type:
            return "缺少必填参数: action_id / action_type", True
        decision = Classifier(RuleTable()).classify(req)
        return json.dumps({
            "action_id": decision.action_id,
            "level": decision.level,
            "verdict": decision.verdict,
            "reason": decision.reason,
            "uncertain": decision.uncertain,
            "role_violation": decision.role_violation,
        }, ensure_ascii=False), False
    if tool == "list_role_boundaries":
        return json.dumps(DEFAULT_ROLE_BOUNDARIES, ensure_ascii=False), False
    if tool == "explain_levels":
        return _LEVELS_DOC, False
    return "unknown tool: %s" % tool, True


def _handle(msg):
    """处理一条 JSON-RPC 请求；通知返回 None。"""
    method = msg.get("method", "")
    mid = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        version = params.get("protocolVersion", PROTOCOL_VERSION)
        return _ok(mid, {
            "protocolVersion": version if str(version).startswith("2024-") else PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return _ok(mid, {})
    if method == "tools/list":
        return _ok(mid, {"tools": TOOLS})
    if method == "tools/call":
        text, is_error = _run(params.get("name", ""), params.get("arguments") or {})
        return _ok(mid, {"content": [{"type": "text", "text": text}], "isError": is_error})
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": "method not found: %s" % method}}
    return None


def _ok(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    """stdio 主循环：每行一条 JSON-RPC 消息，响应单行 JSON 写回 stdout。"""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = _handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
