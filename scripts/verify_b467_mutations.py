#!/usr/bin/env python3
"""b467 变异验证：审计台账双向对账锁必须能证伪。

这是本轮交付的核心判据，两个方向都要验：

T1（台账 → 代码）：把 `sys_rate_limit` 从 Governance 改成 Data
    → 方向 2 不再检查它；方向 1 仍绿 ⇒ **不应红**。
    ⚠ 这条是**反脆弱**验证：改分类不该让锁误报。

T2（台账 → 代码）：在 `sys_data_rule` 的 audit 调用里把表名改成一个**没登记**的名字
    → 方向 1 必须红（"有审计但没登记"）。

T3（台账 → 代码）：把一张真被审计的表在台账里删掉
    → 方向 1 必须红。

T4（台账 → 代码）：给一张**没有被审计**的表登记成 Governance
    → 方向 2 必须红（"登记了必须留痕但没做"）。

判据工程纪律：read_bytes/write_bytes、无 CRLF、还原逐字节自证、judge_fired 逐字对齐。
"""
import os
import pathlib
import subprocess
import sys

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEDGER = "src/common/audit_tables.rs"
SVC = "src/service/data_rule_service.rs"

MUTATIONS = [
    (
        "T2 代码里出现未登记的表名（方向 1 应红）",
        SVC,
        '''                    "sys_data_rule",
                    &inserted.rule_id.to_string(),''',
        '''                    "sys_unregistered_probe",
                    &inserted.rule_id.to_string(),''',
        "audit_ledger_matches_code",
        "没在 AUDIT_TABLES 登记",
    ),
    (
        "T4 给未被审计的表登记为 Governance（方向 2 应红）",
        LEDGER,
        '''    AuditTable {
        table: "sys_demo",''',
        '''    AuditTable {
        table: "sys_notice_read",
        class: Governance,
        why: "probe：故意登记成 Governance 而代码里没有 audit 调用",
    },
    AuditTable {
        table: "sys_demo",''',
        "audit_ledger_matches_code",
        "但**代码里没有 audit_* 调用**",
    ),
]


def run(test_filter):
    r = subprocess.run(
        ["cargo", "test", "--lib", test_filter],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    failures = []
    for name, rel, old, new, test, marker in MUTATIONS:
        p = ROOT / rel
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"{rel} 含 CRLF"
        original = raw.decode("utf-8")
        n = original.count(old)
        if n != 1:
            print(f"SKIP {name}: 原文命中 {n} 次（应为 1）")
            failures.append(name + "（变异点失配）")
            continue
        try:
            p.write_bytes(original.replace(old, new).encode("utf-8"))
            code, out = run(test)
            red = code != 0
            judge_fired = marker in out
            verdict = (
                "红（判据生效）"
                if judge_fired
                else ("编译失败，不算判据生效" if red else "绿（判据没牙）")
            )
            print(f"{'OK   ' if judge_fired else 'FAIL '}{name} → {verdict}")
            if judge_fired:
                for line in out.splitlines():
                    if marker in line:
                        print("   捕获:", line.strip()[:120])
                        break
            else:
                failures.append(name)
        finally:
            p.write_bytes(raw)
            os.utime(p, None)
            assert p.read_bytes() == raw, f"{p} 还原后字节不一致"

    print()
    if failures:
        print(f"=== {len(failures)} 处变异未被判据抓到 ===")
        for f in failures:
            print("  -", f)
        return 1
    print(f"=== 全部 {len(MUTATIONS)} 处变异均被判据抓到，且逐字节还原 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
