#!/usr/bin/env python3
"""b463 变异验证：数据权限规则审计的两条判据必须能证伪。

M1：`save` 的更新分支删掉 `audit_update`
M2：`save` 的新建分支删掉 `audit_insert`
M3：把 `rule_value` 塞进脱敏清单（反向判据）

判据工程纪律：read_bytes/write_bytes、变异前断言无 CRLF、还原后逐字节自证、
必须断言判据自己的失败消息出现过（judge_fired）。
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
SVC = "src/service/data_rule_service.rs"
AUDIT = "src/service/sys_audit_change_service.rs"

MUTATIONS = [
    (
        "M1 save 更新分支删掉 audit_update",
        SVC,
        """                crate::service::sys_audit_change_service::audit_update(
                    &txn,
                    "sys_data_rule",
                    &id.to_string(),
                    &before_rule,
                    &updated,
                    None,
                    Some(operator),
                )
                .await?;""",
        """                let _ = (&before_rule, &updated);""",
        "every_data_rule_write",
        "都必须留痕",
    ),
    (
        "M2 save 新建分支删掉 audit_insert",
        SVC,
        """                crate::service::sys_audit_change_service::audit_insert(
                    &txn,
                    "sys_data_rule",
                    &inserted.rule_id.to_string(),
                    &inserted,
                    None,
                    Some(operator),
                )
                .await?;""",
        """                // audit removed for mutation""",
        "every_data_rule_write",
        "都必须留痕",
    ),
    (
        "M3 把 rule_value 塞进脱敏清单（反向判据应红）",
        AUDIT,
        '''    "api_key",
    "apikey",''',
        '''    "api_key",
    "apikey",
    "rule_value",''',
        "data_rule_semantic_fields",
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
