#!/usr/bin/env python3
"""b462 变异验证：限流配置审计的两条判据必须能证伪。

M1：`edit` 删掉 `audit_update`（最需要归因的一处）
    → `every_rate_limit_write_audits_inside_its_transaction` 必须红

M2：`add` 删掉 `audit_insert`
    → 同判据必须红

M3：把 `capacity` 塞进脱敏清单（反向判据）
    → `rate_limit_security_params_must_stay_visible_in_audit` 必须红
    ——这条防的是"审计变成只记录有人改过、说不出改成多少"。

判据工程纪律：`read_bytes`/`write_bytes`；变异前断言无 CRLF；
还原后逐字节自证；**必须断言判据自己的失败消息出现过**（`judge_fired`）。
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

SVC = "src/service/sys_rate_limit_service.rs"
AUDIT = "src/service/sys_audit_change_service.rs"

MUTATIONS = [
    (
        "M1 edit 删掉 audit_update",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_rate_limit",
                        &saved.id.to_string(),
                        &before,
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = (&before, &operator_owned);
                    Ok(saved)""",
        "every_rate_limit_write",
        "必须同事务留痕",
    ),
    (
        "M2 add 删掉 audit_insert",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_rate_limit",
                        &saved.id.to_string(),
                        &saved,
                        None,
                        Some(operator_owned.as_str()),
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = &operator_owned;
                    Ok(saved)""",
        "every_rate_limit_write",
        "必须同事务留痕",
    ),
    (
        "M3 把 capacity 塞进脱敏清单（反向判据应红）",
        AUDIT,
        """    "api_key",
    "apikey",""",
        """    "api_key",
    "apikey",
    "capacity",""",
        "rate_limit_security_params",
        "不得进脱敏清单",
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
        assert b"\r\n" not in raw, f"{rel} 含 CRLF ⇒ 变异字面量会匹配失败"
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
                        print("   捕获:", line.strip()[:130])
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
