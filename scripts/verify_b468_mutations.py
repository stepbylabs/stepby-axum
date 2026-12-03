#!/usr/bin/env python3
"""b468 变异验证：本轮补齐的 4 张表的审计必须能被对账锁抓出。

关键：这些变异**不改台账**，只删代码里的 audit 调用 —— 由 b467 立的
`audit_ledger_matches_code`（方向 2：台账 Governance → 代码）自动抓出。
这正好验证了「台账锁比逐文件形状锁更强」：新增的表不需要再写专门的形状锁。

M1 sys_report 删掉 audit_insert
M2 sys_report_sub 删掉 audit_insert
M3 sys_scim_group 删掉 audit_insert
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

REPORT = "src/service/sys_report_service.rs"
SCIM = "src/service/scim_group_service.rs"

MUTATIONS = [
    (
        "M1 sys_report 删掉 audit_insert",
        REPORT,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_report",
                        &saved.report_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = (&operator_owned, &saved);
                    Ok(saved)""",
    ),
    (
        "M2 sys_report_sub 删掉 audit_insert",
        REPORT,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_report_sub",
                        &saved.sub_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = (&operator_owned, &saved);
                    Ok(saved)""",
    ),
    (
        "M3 sys_scim_group 删掉 audit_insert",
        SCIM,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_scim_group",
                        &group.group_id.to_string(),
                        &group,
                        None,
                        Some("scim"),
                    )
                    .await
                    .map_err(db_err_500)?;""",
        """                    let _ = (&group, &member_ids);""",
    ),
]

# b468：动作覆盖检查上线后，删掉单个动作的审计会报"动作覆盖不完整"，
# 而不是旧的"代码里没有 audit_* 调用"。marker 必须与实际文案逐字对齐。
MARKER = "动作覆盖不完整"


def run():
    r = subprocess.run(
        ["cargo", "test", "--lib", "audit_ledger_matches_code"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    failures = []
    for name, rel, old, new in MUTATIONS:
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
            code, out = run()
            red = code != 0
            judge_fired = MARKER in out
            verdict = (
                "红（台账锁自动抓出）"
                if judge_fired
                else ("编译失败，不算判据生效" if red else "绿（判据没牙）")
            )
            print(f"{'OK   ' if judge_fired else 'FAIL '}{name} → {verdict}")
            if judge_fired:
                for line in out.splitlines():
                    if "  - " in line:
                        print("   捕获:", line.strip()[:100])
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
    print(f"=== 全部 {len(MUTATIONS)} 处变异均被**台账锁**抓到，且逐字节还原 ===")
    print("（注意：本脚本没有写任何逐文件形状锁，全靠 b467 的对账锁）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
