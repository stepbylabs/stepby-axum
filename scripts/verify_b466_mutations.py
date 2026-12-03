#!/usr/bin/env python3
"""b466 变异验证：消息模板审计形状锁必须能证伪。"""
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
SVC = "src/service/sys_msg_service.rs"

MUTATIONS = [
    (
        "M1 add_template 删掉 audit_insert",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_msg_template",
                        &saved.template_id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = &operator_owned;
                    Ok(saved)""",
        "every_msg_template_write",
        "必须同事务留痕",
    ),
    (
        "M2 edit_template 删掉 audit_update",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_msg_template",
                        &saved.template_id.to_string(),
                        &before,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = (&before, &operator_owned);
                    Ok(saved)""",
        "every_msg_template_write",
        "必须同事务留痕",
    ),
    (
        "M3 delete_template 删掉 audit_delete",
        SVC,
        """                for t in &existing {
                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_msg_template",
                        &t.template_id.to_string(),
                        t,
                        None,
                        None,
                    )
                    .await?;
                }""",
        """                let _ = &existing;""",
        "every_msg_template_write",
        "必须同事务留痕",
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
