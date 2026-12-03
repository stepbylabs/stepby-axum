#!/usr/bin/env python3
"""b461 变异验证：passkey 凭据审计的两条判据必须能证伪（含反向断言）。

M1：`delete_credential` 删掉 `audit_delete`
    → `passkey_create_and_delete_audit_inside_their_transactions` 必须红

M2：`create_passkey` 删掉 `audit_insert`
    → 同判据必须红

M3：给 `update_counter` **加上** `audit_update`（反向断言）
    → `auth_counter_updates_must_not_be_audited` 必须红
    ——这条是"防止将来有人心安理得地顺手加审计"的正控。

## 判据工程纪律

- `read_bytes`/`write_bytes`；变异前断言无 CRLF；还原后逐字节自证；
- **必须断言判据自己的失败消息出现过**（`judge_fired`），只判退出码非 0 不够：
  能让代码**编译不过**的变异同样是非 0 退出，而那时判据一行都没执行。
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

SVC = "src/service/webauthn_service.rs"
REPO = "src/repository/sys_user_credential.rs"

# (名称, 相对路径, old, new, 测试过滤串, 判据失败消息的特征串)
MUTATIONS = [
    (
        "M1 delete_credential 删掉 audit_delete",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_delete(
                        txn,
                        "sys_user_credential",
                        &before.cred_id.to_string(),
                        &before,
                        Some(before.user_id),
                        None,
                    )
                    .await?;
                    Ok(())""",
        """                    let _ = &before;
                    Ok(())""",
        "passkey_create_and_delete_audit",
        "凭据增删必须同事务留痕",
    ),
    (
        "M2 create_passkey 删掉 audit_insert",
        SVC,
        """                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_user_credential",
                        &saved.cred_id.to_string(),
                        &saved,
                        Some(audit_user),
                        None,
                    )
                    .await?;
                    Ok(saved)""",
        """                    let _ = audit_user;
                    Ok(saved)""",
        "passkey_create_and_delete_audit",
        "凭据增删必须同事务留痕",
    ),
    (
        "M3 给 update_counter 加审计（反向断言应红）",
        REPO,
        """        SysUserCredential::update_many()
            .col_expr(Column::SignCount, Expr::value(sign_count))
            .col_expr(Column::LastUsedAt, Expr::value(last_used_at))
            .filter(Column::CredentialId.eq(credential_id))
            .exec(self.base.db())
            .await?;
        Ok(())""",
        """        SysUserCredential::update_many()
            .col_expr(Column::SignCount, Expr::value(sign_count))
            .col_expr(Column::LastUsedAt, Expr::value(last_used_at))
            .filter(Column::CredentialId.eq(credential_id))
            .exec(self.base.db())
            .await?;
        let _probe = "audit_update";
        Ok(())""",
        "auth_counter_updates",
        "不得写审计",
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
