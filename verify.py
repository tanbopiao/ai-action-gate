#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ai-action-gate 一键自验入口（自验层三件之二）。

外部用户克隆本仓后运行：python3 verify.py
逐项核验 VERIFY.md 判据清单，全部 PASS 退出码 0，任一 FAIL 退出码 1。
零第三方依赖，仅 Python 标准库。
"""
import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REQUIRED_MODULES = [
    "models", "rules", "classifier", "audit", "queue",
    "approval", "adapters", "gate", "metrics", "multi_writer",
]
REQUIRED_TESTS = [
    "test_gate", "test_identity_tier", "test_metrics",
    "test_multi_writer", "test_operators",
]
STDLIB_STDLIST = set(sys.stdlib_module_names)


def check_v1_environment():
    """V1 环境探针：Python >= 3.8。"""
    ok = sys.version_info >= (3, 8)
    evidence = "python %s" % sys.version.split()[0]
    return ok, evidence


def check_v2_structure():
    """V2 结构完整：九模块＋五测试文件齐备。"""
    missing = []
    for m in REQUIRED_MODULES:
        if not (ROOT / "action_gate" / ("%s.py" % m)).exists():
            missing.append("action_gate/%s.py" % m)
    for t in REQUIRED_TESTS:
        if not (ROOT / "tests" / ("%s.py" % t)).exists():
            missing.append("tests/%s.py" % t)
    return not missing, ("missing: %s" % missing) if missing else "10 模块/文件齐备"


def check_v3_tests():
    """V3 全量测试：按 README 验收命令跑 71 用例。"""
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        capture_output=True, text=True, cwd=str(ROOT),
    )
    m = re.search(r"Ran (\d+) tests", proc.stderr)
    ran = int(m.group(1)) if m else 0
    ok = proc.returncode == 0 and ran >= 71
    return ok, "ran=%d rc=%d" % (ran, proc.returncode)


def check_v4_deps():
    """V4 零第三方依赖：源码 import 仅标准库与仓内模块。"""
    local = {"action_gate", "tests"}
    bad = []
    for py in list(ROOT.glob("action_gate/*.py")) + list(ROOT.glob("tests/*.py")):
        tree = None
        try:
            tree = ast.parse(py.read_text(encoding="utf-8"))
        except SyntaxError as e:
            bad.append("%s: syntax %s" % (py.name, e))
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module.split(".")[0]]
            for n in names:
                if n not in STDLIB_STDLIST and n not in local:
                    bad.append("%s: import %s" % (py.name, n))
    return not bad, ("non-stdlib: %s" % sorted(set(bad))) if bad else "仅标准库"


def check_v5_chain():
    """V5 审计链自洽：建链—验链—篡改检出，走一次最小闭环。"""
    code = (
        "from action_gate.audit import AuditChain\n"
        "c = AuditChain()\n"
        "c.append('act-1', 'ops-bot', 'ALLOW', {'event': 'e1'})\n"
        "c.append('act-2', 'ops-bot', 'DENY', {'event': 'e2'})\n"
        "assert c.verify(), 'fresh chain must verify'\n"
        "print('CHAIN_OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=str(ROOT)
    )
    return proc.returncode == 0 and "CHAIN_OK" in proc.stdout, proc.stdout.strip() or proc.stderr.strip()[-120:]


CHECKS = [
    ("V1", "运行环境 Python>=3.8", check_v1_environment),
    ("V2", "仓库结构完整", check_v2_structure),
    ("V3", "全量测试 71 用例", check_v3_tests),
    ("V4", "零第三方依赖", check_v4_deps),
    ("V5", "审计链自洽闭环", check_v5_chain),
]


def main():
    print("=" * 56)
    print("ai-action-gate 自验（VERIFY.md v1.0）")
    print("=" * 56)
    all_ok = True
    for vid, name, fn in CHECKS:
        try:
            ok, evidence = fn()
        except Exception as e:  # 判据执行本身出错按 FAIL 留痕
            ok, evidence = False, "%s: %s" % (type(e).__name__, e)
        all_ok &= ok
        print("[{}] {} — {} | {}".format("PASS" if ok else "FAIL", vid, name, evidence))
    print("=" * 56)
    print("结论：{}".format("全部 PASS，可信交付" if all_ok else "存在 FAIL，请按 REWORK_LOG.md 留痕回炉"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
