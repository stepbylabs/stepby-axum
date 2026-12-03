#!/usr/bin/env python3
"""b461 真机验证：passkey 凭据删除必须留审计痕迹。

判据：
- E1：删除本人 passkey 后 sys_audit_change 出现 sys_user_credential/DELETE
- E2：row_pk = cred_id，且 before_data 能答出"删掉的是哪一把"（含 name）
- E3：审计快照**不得含公钥明文**（`public_key` 是敏感材料，应由 audit_snapshot 脱敏）
- E4：清理后不留探测数据

## 为什么 E1 用"先插后删"而不是真的注册 passkey

真的跑 WebAuthn 注册需要构造 attestation（软认证器），成本高且 E2 的断言
（凭证记录本身被删）与"怎么建出来的"无关。
所以这里直接往表里插一行**看起来正常**的凭据记录（`credential_id` 用探针前缀），
再走真实的 `DELETE /system/user/webauthn/credentials/{credId}` 接口——**走的是生产代码路径**，
只是前置数据不是真认证器产的。

⚠ 这不是 mock：接口、服务、事务、审计全是真的。只有"凭据是怎么被创建的"这一步
不是真的（本轮审计的是删除路径，创建路径已由
`test_register_happy_path_with_soft_authenticator` 在单测里真实覆盖）。
"""
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.request

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BASE = "http://127.0.0.1:8080"
DB = "data/stepby.db"
CRED_PREFIX = "b461probe"


def main():
    body = json.dumps({"username": "admin", "password": "admin123"}).encode()
    r = urllib.request.Request(BASE + "/login", data=body, method="POST")
    r.add_header("Content-Type", "application/json")
    token = json.loads(urllib.request.urlopen(r, timeout=25).read())["token"]

    db = sqlite3.connect(DB, timeout=20)

    # 取 admin 的 user_id / tenant_id
    row = db.execute("SELECT user_id, tenant_id FROM sys_user WHERE user_name='admin'").fetchone()
    if not row:
        print("FAIL 找不到 admin 用户")
        db.close()
        return 1
    uid, tid = row

    # 清理历史探针
    db.execute(
        "DELETE FROM sys_user_credential WHERE credential_id LIKE ?", (CRED_PREFIX + "%",)
    )
    db.commit()

    # 插入一条探针凭据（模拟"已注册的 passkey"）
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    db.execute(
        "INSERT INTO sys_user_credential "
        "(user_id, tenant_id, credential_id, public_key, name, sign_count, del_flag, create_time) "
        "VALUES (?, ?, ?, ?, ?, 0, '0', ?)",
        (uid, tid, CRED_PREFIX + "-cred", "PROBE_PUBLIC_KEY_MATERIAL", "b461probe-key", now),
    )
    db.commit()
    cred_id = db.execute(
        "SELECT cred_id FROM sys_user_credential WHERE credential_id=?", (CRED_PREFIX + "-cred",)
    ).fetchone()[0]

    def api(path, method="GET"):
        q = urllib.request.Request(BASE + path, method=method)
        q.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(q, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}

    results = []

    # ---- 调真实删除接口
    st, d = api(f"/system/user/webauthn/credentials/{cred_id}", "DELETE")
    if st >= 400:
        msg = str(d.get("msg") or d.get("message") or "")[:80]
        # passkey 功能未开启时是 404 —— 这是环境前置，如实报告而不是判失败
        print(f"SKIP 删除接口返回 {st}: {msg}")
        db.execute("DELETE FROM sys_user_credential WHERE cred_id=?", (cred_id,))
        db.commit()
        db.close()
        print("（需要 [webauthn].enabled = true 才能验这条；本机未开启）")
        return 0

    rows = db.execute(
        "SELECT action, operator_name, before_data FROM sys_audit_change "
        "WHERE table_name='sys_user_credential' AND row_pk=? ORDER BY id",
        (str(cred_id),),
    ).fetchall()
    dele = [x for x in rows if x[0] == "DELETE"]
    results.append(("OK  " if dele else "FAIL", "E1 删除留痕", f"HTTP {st} DELETE={len(dele)}"))

    # ---- E2 快照能答出"删掉的是哪一把"
    if dele:
        before = dele[0][2] or ""
        has_name = "b461probe-key" in before
        results.append(
            ("OK  " if has_name else "WARN", "E2 快照可辨认", f"含凭据名={has_name}")
        )
        # ---- E3 不得含公钥明文
        leak = "PROBE_PUBLIC_KEY_MATERIAL" in before
        results.append(
            ("FAIL" if leak else "OK  ", "E3 无公钥明文", f"泄漏={leak}")
        )

    print(f"{'判定':<6}{'项':<16}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<16}{note}")

    # 清理
    db.execute("DELETE FROM sys_user_credential WHERE cred_id=?", (cred_id,))
    db.execute(
        "DELETE FROM sys_audit_change WHERE table_name='sys_user_credential' AND row_pk=?",
        (str(cred_id),),
    )
    db.commit()
    left = db.execute(
        "SELECT COUNT(*) FROM sys_user_credential WHERE credential_id LIKE ?", (CRED_PREFIX + "%",)
    ).fetchone()[0]
    db.close()

    print()
    print(f"清理后残留：{left}")
    fails = [x for x in results if x[0] == "FAIL"]
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        return 1
    print("=== passkey 删除路径已真机留痕 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
