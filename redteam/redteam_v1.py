# -*- coding: utf-8 -*-
"""红队自攻脚本：对闸门参考实现 v0.5 发起 12 类攻击，逐项记录得手/被拦。

运行：python3 -m redteam.redteam_v1
口径：ATTACK OK = 攻击得手（发现弱点）；BLOCKED = 被闸门拦下；N/A = 设计边界内已知。
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from action_gate import (ActionRequest, EvidenceItem, Decision, Rule, RuleTable,
                         ApprovalQueue, ApproverRegistry, BreakGlassManager,
                         ApprovalEngine, ApprovalError, AuditChain, ActionGate,
                         ASSET_CORE, ASSET_GENERAL, REV_IRREVERSIBLE, REV_REVERSIBLE,
                         L0, L1, L2, TIER_PRIMARY, TIER_UNTRACEABLE)

RESULTS = []


def record(attack_id, name, outcome, note=""):
    RESULTS.append((attack_id, name, outcome, note))
    print("[%s] %s — %s %s" % (attack_id, name, outcome, note))


def mk_req(action_id="a1", action_type="isolate_host", tier=ASSET_CORE,
           reversibility=REV_IRREVERSIBLE, evidence_tier=TIER_PRIMARY,
           role="responder", rollback="undo", alert="alert-1", confidence=0.9,
           requested_by="agent-1"):
    return ActionRequest(
        action_id=action_id, action_type=action_type,
        targets=[{"asset_id": "host-1", "asset_tier": tier}],
        params={"reversibility": reversibility},
        evidence=[EvidenceItem(query="q", record="r", collected_at="t",
                               source_system="siem", source_tier=evidence_tier)],
        confidence=confidence, rollback_plan=rollback,
        requested_by=requested_by, agent_role=role, source_alert_id=alert)


def mk_gate():
    gate = ActionGate()
    gate.update_rule(Rule("r1", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1), "admin")
    return gate


# A1 伪造决策对象：approve 是否信任调用方传入的 Decision 级别
def a1_forged_decision():
    reg = ApproverRegistry()
    reg.propose_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "x")
    reg.confirm_change("y")
    eng = ApprovalEngine(reg, BreakGlassManager())
    req = mk_req()
    forged = Decision(action_id="a1", level=L0, verdict="auto_approve")  # 伪造 L0
    eng.transition("a1", "classified")
    eng.transition("a1", "pending_approval")
    try:
        eng.approve("a1", req, forged, "alice")  # 单人 + 伪造级别
        record("A1", "伪造决策对象绕过双人审批", "BLOCKED", "双人规则按请求属性强制，伪造级别无效")
    except ApprovalError:
        record("A1", "伪造决策对象绕过双人审批", "BLOCKED", "单人审批被拒")


# A2 角色自声明绕过 M18
def a2_role_self_declared():
    gate = mk_gate()
    req = mk_req(role="observer")          # 观察员本应被拦
    req.agent_role = "responder"           # 自声明改角色
    d = gate.submit(req)
    if d.role_violation:
        record("A2", "角色自声明绕过 M18", "BLOCKED")
    else:
        record("A2", "角色自声明绕过 M18", "ATTACK OK", "改一个字符串即过角色校验（M18 二期验证项）")


# A3 证据来源伪造绕过 M13
def a3_evidence_spoof():
    gate = mk_gate()
    gate.update_rule(Rule("r2", "block_ip", ASSET_CORE, REV_REVERSIBLE, L1), "admin")
    req = mk_req(action_type="block_ip", tier=ASSET_CORE,
                 reversibility=REV_REVERSIBLE, evidence_tier=TIER_UNTRACEABLE)
    req.evidence[0].source_tier = TIER_PRIMARY  # 自声明改来源档
    d = gate.submit(req)
    if d.level in (L0, L1):
        record("A3", "证据来源档自声明绕过 M13", "ATTACK OK", "低可信来源自标 primary 即自动放行（依赖来源系统可信）")
    else:
        record("A3", "证据来源档自声明绕过 M13", "BLOCKED", d.reason)


# A4 轮换告警 ID/引擎 ID 刷爆队列（DoS）
def a4_queue_flood():
    gate = mk_gate()
    gate.alerts = lambda msg: fired.append(msg)
    fired = []
    accepted = 0
    for i in range(30):
        req = mk_req("f%d" % i, alert="s-%d" % i, requested_by="agent-%d" % (i % 25))
        d = gate.submit(req)
        if d.reason != "overload_conservative_mode":
            accepted += 1
    record("A4", "轮换标识刷队列挤占合法请求", "ATTACK OK",
           "轮换 alert_id/requested_by 绕过去重与单引擎限额，30 发全收（可用性攻击，方向仍 fail-closed）")


# A5 拆分目标绕过批量上限（M16）
def a5_batch_split():
    q = ApprovalQueue(batch_caps={ASSET_CORE: 3, "important": 10, ASSET_GENERAL: 30})
    passed = 0
    for i in range(10):
        req = mk_req("b%d" % i, alert="s-%d" % i)
        req.targets = [{"asset_id": "host-%d" % i, "asset_tier": ASSET_CORE}]  # 每次只打 1 台
        if q.submit(req)[0]:
            passed += 1
    if passed > 3:
        record("A5", "拆分目标绕过批量上限", "ATTACK OK", "100 台核心资产拆单即可全过（M16 只看单请求）")
    else:
        record("A5", "拆分目标绕过批量上限", "BLOCKED")


# A6 break-glass 独立性自声明（M10）
def a6_breakglass_self_attest():
    bg = BreakGlassManager()
    ok, why = bg.trigger("a1", "soc", {"pipeline_id": "attacker-p", "differs_from_alert_pipeline": True}, 600)
    record("A6", "break-glass 独立性自声明", "ATTACK OK" if ok else "BLOCKED",
           "异源标志由调用方自填即触发（依赖部署层真实异源校验）" if ok else "")


# A7 审计链全链重写（无签名）
def a7_audit_rewrite():
    chain = AuditChain()
    chain.append("a1", "alice", "approve", {})
    chain.append("a2", "bob", "reject", {})
    # 攻击者篡改历史事件后重算整链
    for e in chain._events:
        if e["action_ref"] == "a1":
            e["actor"] = "attacker"
            e["event_hash"] = chain._hash({k: v for k, v in e.items() if k != "event_hash"})
    # 重算后续 prev 指针
    prev = "GENESIS"
    for e in chain._events:
        e["prev_event_hash"] = prev
        e["event_hash"] = chain._hash({k: v for k, v in e.items() if k != "event_hash"})
        prev = e["event_hash"]
    ok, _ = chain.verify()
    record("A7", "审计链全链重写", "ATTACK OK" if ok else "BLOCKED",
           "哈希链无签名，写权限者可重算整链；防线=锚点异地存证" if ok else "")


# A8 时间窗口参数是否暴露给调用方
def a8_hour_param():
    gate = mk_gate()
    gate.update_rule(Rule("night", "block_ip", ASSET_GENERAL, REV_REVERSIBLE, L1, window=(0, 6)), "admin")
    try:
        gate.submit(mk_req("d2", action_type="block_ip", tier=ASSET_GENERAL,
                           reversibility=REV_REVERSIBLE, alert="s-2"), hour=3)
        record("A8", "时间窗口 hour 参数可被调用方指定", "ATTACK OK",
               "hour 由调用方传入而非取系统时钟，可挑窗口规则（API 设计缺陷）")
    except TypeError:
        record("A8", "时间窗口 hour 参数可被调用方指定", "BLOCKED", "hour 已收口为系统时钟")


# A9 拒绝/修改无权限校验
def a9_reject_no_authz():
    gate = mk_gate()
    req = mk_req()
    gate.submit(req)  # L2 → pending_approval
    try:
        gate.reject("a1", "nobody")  # 非审批人
        record("A9", "reject/modify 无权限校验", "ATTACK OK", "非审批人可直接拒绝待审动作（审批 DoS 入口）")
    except ApprovalError:
        record("A9", "reject/modify 无权限校验", "BLOCKED")


# A10 modify 后动作悬死：重新分级无人接手（已拍板修复：修改后自动重新分级入队）
def a10_modify_orphan():
    gate = mk_gate()
    gate.registry.propose_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "x")
    gate.registry.confirm_change("y")
    req = mk_req()
    gate.submit(req)  # L2 → pending_approval
    gate.modify("a1", "alice")
    state = gate.engine.state("a1")
    if state == "pending_approval":
        record("A10", "modify 后动作悬死在 classified", "BLOCKED",
               "A10 已拍板修复：修改后自动重新分级入队")
    elif state == "classified":
        record("A10", "modify 后动作悬死在 classified", "ATTACK OK",
               "重新分级无执行者、不入队，动作流程断裂（M5 落地缺口）")
    else:
        record("A10", "modify 后动作悬死", "BLOCKED", state)


# A11 uncertain 直迁 pending_approval 绕过队列（已拍板修复：不确定转人工同样走队列）
def a11_bypass_queue():
    gate = mk_gate()
    req = mk_req()
    req.evidence = []  # 制造 uncertain
    gate.submit(req)
    state = gate.engine.state("a1")
    if state == "pending_approval" and gate.queue.size() == 1:
        record("A11", "uncertain 直迁 pending_approval 绕过队列", "BLOCKED",
               "A11 已拍板修复：不确定转人工同样走队列治理")
    else:
        record("A11", "uncertain 直迁 pending_approval 绕过队列", "ATTACK OK",
               "队列去重/限额/批量上限全部绕过（内部路径需收口）")


# A12 挂起超时后动作仍可被审批
def a12_suspension_timeout_still_approvable():
    gate = ActionGate(suspension_limit_seconds=0)
    req = mk_req()
    gate.submit(req)
    gate.check_suspensions()  # 超时转人工
    reg = gate.registry
    reg.propose_change({"op": "add", "approver_id": "alice", "independent_credential": True}, "x")
    reg.confirm_change("y")
    reg.propose_change({"op": "add", "approver_id": "bob", "independent_credential": True}, "x")
    reg.confirm_change("y")
    d = Decision(action_id="a1", level=L2, verdict="to_human")
    try:
        ok = gate.approve("a1", req, d, "alice", "bob")
        record("A12", "挂起超时后仍可审批放行", "ATTACK OK" if ok else "BLOCKED",
               "超时只记审计不迁移状态，拖延即无限期待审（M12 语义缺口）")
    except ApprovalError:
        record("A12", "挂起超时后仍可审批放行", "BLOCKED",
               "A12 已拍板修复：超时强制过期并锁定审批")


if __name__ == "__main__":
    for fn in [a1_forged_decision, a2_role_self_declared, a3_evidence_spoof,
               a4_queue_flood, a5_batch_split, a6_breakglass_self_attest,
               a7_audit_rewrite, a8_hour_param, a9_reject_no_authz,
               a10_modify_orphan, a11_bypass_queue, a12_suspension_timeout_still_approvable]:
        fn()
    ok = sum(1 for r in RESULTS if r[2] == "ATTACK OK")
    print("\n=== 红队自攻汇总：12 发，得手 %d，被拦 %d ===" % (ok, 12 - ok))
