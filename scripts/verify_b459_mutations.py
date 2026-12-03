#!/usr/bin/env python3
"""b459 变异验证：两处审计形状锁必须能证伪。

M1：`sys_tenant_domain::remove` 删掉 `audit_delete`（退回原缺陷）
    → `every_write_method_audits_inside_its_transaction` 必须红

M2：`sys_pat::create_locked` 删掉 `audit_insert`
    → `every_credential_write_audits_inside_its_transaction` 必须红

判据工程纪律：`read_bytes`/`write_bytes`、变异前断言无 CRLF、还原后逐字节自证。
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

# (名称, 相对路径, old, new, 测试过滤串)
MUTATIONS = [
    (
        "M1 租户域名 remove 删掉 audit_delete",
        "src/service/sys_tenant_domain_service.rs",
        """                repo.soft_delete_conn(txn, domain_id, &operator_owned, &freed_owned)
                    .await?;
                crate::service::sys_audit_change_service::audit_delete(
                    txn,
                    "sys_tenant_domain",
                    &before.domain_id.to_string(),
                    &before,
                    None,
                    Some(operator_owned.as_str()),
                )
                .await?;
                Ok(())""",
        """                repo.soft_delete_conn(txn, domain_id, &operator_owned, &freed_owned)
                    .await?;
                Ok(())""",
        "every_write_method_audits",
    ),
    (
        "M2 PAT create_locked 删掉 audit_insert",
        "src/service/sys_pat_service.rs",
        """                    repo.insert_conn(txn, audit_model.clone()).await?;
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_pat",
                        &audit_model.pat_id,
                        &audit_model,
                        Some(audit_model.user_id),
                        Some(operator_owned.as_str()),
                    )
                    .await?;""",
        """                    repo.insert_conn(txn, audit_model.clone()).await?;""",
        "every_credential_write",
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
    for name, rel, old, new, test in MUTATIONS:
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
            print(
                f"{'OK   ' if red else 'FAIL '}{name} → 期望红，实际 {'红' if red else '绿（判据没牙）'}"
            )
            if red:
                for line in out.splitlines():
                    if "写方法" in line or "没有调用 audit" in line:
                        print("   捕获:", line.strip()[:130])
            else:
                failures.append(name)
        finally:
            p.write_bytes(raw)
            os.utime(p, None)
            assert p.read_bytes() == raw, f"{p} 还原后字节不一致"

    print()
    if failures:
        print(f"=== {len(failures)} 处变异未被抓到 ===")
        for f in failures:
            print("  -", f)
        return 1
    print(f"=== 全部 {len(MUTATIONS)} 处变异均被判据抓到，且逐字节还原 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
