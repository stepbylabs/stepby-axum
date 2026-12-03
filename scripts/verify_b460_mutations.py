#!/usr/bin/env python3
"""b460 变异验证：SSO 客户端审计形状锁必须能证伪。

M1：`toggle_client` 删掉 `audit_update`（退回原缺陷）
    → `every_oauth_client_write_audits_inside_its_transaction` 必须红

M2：`rotate_client_secret` 删掉 `audit_update`
    → 同判据必须红

## 为什么不做「把审计挪到事务外」这个变异

那需要把 `audit_update(txn, ...)` 改成 `audit_update(db, ...)`，但闭包内没有 `db`
（闭包捕获的是 `db_owned`，且闭包要求 `'static`）——改完是**编译错误**，
而「编译失败」与「判据变红」在退出码上同形（都是非 0），会被误当成判据生效。
这正是判据工程里最容易自欺的一种形态。

所以本脚本只做**不破坏编译**的变异，并额外断言「判据自己的失败消息出现过」
（`judge_fired`）——只非 0 退出不够，编译失败也是非 0。

「位置在事务外」这个形态由形状锁**静态**保证（`audit_at < tx_at` 断言）；
它的反证是 M1/M2：删掉调用直接红，说明采集面确实覆盖到该函数体。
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
TARGET = "src/service/sso_service.rs"
TEST = "every_oauth_client_write"

MUTATIONS = [
    (
        "M1 toggle_client 删掉 audit_update",
        """                    let saved = repo.base().update_conn(txn, am).await?;
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_oauth_client",
                        &saved.sso_client_id.to_string(),
                        &before,
                        &saved,
                        None,
                        None,
                    )
                    .await?;
                    Ok(())""",
        """                    let saved = repo.base().update_conn(txn, am).await?;
                    let _ = (&saved, &before);
                    Ok(())""",
    ),
    (
        "M2 rotate_client_secret 删掉 audit_update",
        """                        crate::service::sys_audit_change_service::audit_update(
                            txn,
                            "sys_oauth_client",
                            &before.sso_client_id.to_string(),
                            &before,
                            &after,
                            None,
                            Some(operator.as_str()),
                        )
                        .await?;
                    }
                    // res == 0（并发落败）⇒ 什么都没改，不留痕
                    Ok(res)""",
        """                        let _ = (&after, &operator);
                    }
                    // res == 0（并发落败）⇒ 什么都没改，不留痕
                    Ok(res)""",
    ),
]


def run():
    r = subprocess.run(
        ["cargo", "test", "--lib", TEST],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def main():
    p = ROOT / TARGET
    raw = p.read_bytes()
    assert b"\r\n" not in raw, f"{TARGET} 含 CRLF ⇒ 变异字面量会匹配失败"
    original = raw.decode("utf-8")

    failures = []
    for name, old, new in MUTATIONS:
        n = original.count(old)
        if n != 1:
            print(f"SKIP {name}: 原文命中 {n} 次（应为 1）")
            failures.append(name + "（变异点失配）")
            continue
        try:
            p.write_bytes(original.replace(old, new).encode("utf-8"))
            code, out = run()
            red = code != 0
            judge_fired = "写方法必须同事务留痕" in out
            verdict = (
                "红（判据生效）"
                if judge_fired
                else ("编译失败，不算判据生效" if red else "绿（判据没牙）")
            )
            print(f"{'OK   ' if judge_fired else 'FAIL '}{name} → {verdict}")
            if judge_fired:
                for line in out.splitlines():
                    if "没有调用 audit" in line:
                        print("   捕获:", line.strip()[:130])
            else:
                failures.append(name)
        finally:
            p.write_bytes(raw)
            os.utime(p, None)
            assert p.read_bytes() == raw, "还原后字节不一致"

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
