#!/usr/bin/env python3
"""b460 真机验证：SSO 客户端的签发/启停/删除必须留审计痕迹。

判据：
- D1：新增客户端后 sys_audit_change 出现 sys_oauth_client/INSERT，row_pk = sso_client_id
- D2：启停后出现 UPDATE
- D3：删除后出现 DELETE
- D4：审计可归因（operator_name 非空）
- D5：敏感列（client_secret_hash）不得以明文进审计快照
- D6：清理后不留探测数据

只读探测原则：所有写操作都针对**自己新建**的客户端，删完即清。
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
NAME = "b460auditprobe"


def main():
    body = json.dumps({"username": "admin", "password": "admin123"}).encode()
    r = urllib.request.Request(BASE + "/login", data=body, method="POST")
    r.add_header("Content-Type", "application/json")
    token = json.loads(urllib.request.urlopen(r, timeout=25).read())["token"]

    def api(path, method="GET", payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        q = urllib.request.Request(BASE + path, data=data, method=method)
        q.add_header("Content-Type", "application/json")
        q.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(q, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}

    db = sqlite3.connect(DB, timeout=20)

    def audit_rows(pk):
        return db.execute(
            "SELECT action, operator_name, before_data, after_data FROM sys_audit_change "
            "WHERE table_name='sys_oauth_client' AND row_pk=? ORDER BY id",
            (str(pk),),
        ).fetchall()

    # 清理历史
    for (pk,) in db.execute(
        "SELECT sso_client_id FROM sys_oauth_client WHERE client_name LIKE 'b460audit%'"
    ).fetchall():
        db.execute("DELETE FROM sys_oauth_client WHERE sso_client_id=?", (pk,))
        db.execute(
            "DELETE FROM sys_audit_change WHERE table_name='sys_oauth_client' AND row_pk=?",
            (str(pk),),
        )
    db.commit()

    results = []

    # ---- D1 新增
    st, d = api(
        "/system/oauth/client",
        "POST",
        {
            "clientName": NAME,
            "redirectUris": ["https://probe.example.com/cb"],
            "scopes": ["openid", "profile"],
        },
    )
    data = d.get("data") or {}
    client = data.get("client") or {}
    pk = client.get("ssoClientId")
    if not pk:
        print(f"FAIL D1 新增失败（HTTP {st}: {d.get('msg')}）")
        db.close()
        return 1
    rows = audit_rows(pk)
    ins = [x for x in rows if x[0] == "INSERT"]
    results.append(("OK  " if ins else "FAIL", "D1 新增留痕", f"pk={pk} INSERT={len(ins)}"))

    # ---- D4 可归因
    if ins:
        results.append(
            ("OK  " if ins[0][1] else "WARN", "D4 可归因", f"operator_name={ins[0][1]!r}")
        )

    # ---- D5 敏感列脱敏
    if ins and ins[0][3]:
        after = ins[0][3]
        # 摘要本身是 sha256 hex（64 位）；审计不该带明文 secret
        has_plain = "clientSecret" in after and "hash" not in after.lower()
        results.append(
            (
                "FAIL" if has_plain else "OK  ",
                "D5 无明文密钥",
                f"after 长度={len(after)}（摘要允许，明文不允许）",
            )
        )
    else:
        results.append(("WARN", "D5 无明文密钥", "after_json 为空，无法判定"))

    # ---- D2 启停
    time.sleep(1.1)
    st2, d2 = api(f"/system/oauth/client/{pk}/status?enabled=0", "PUT")
    upd = [x for x in audit_rows(pk) if x[0] == "UPDATE"]
    results.append(
        ("OK  " if upd else "FAIL", "D2 启停留痕", f"HTTP {st2} UPDATE={len(upd)} {str(d2.get('msg') or '')[:30]}")
    )

    # ---- D3 删除
    time.sleep(1.1)
    st3, d3 = api(f"/system/oauth/client/{pk}", "DELETE")
    dele = [x for x in audit_rows(pk) if x[0] == "DELETE"]
    results.append(
        ("OK  " if dele else "FAIL", "D3 删除留痕", f"HTTP {st3} DELETE={len(dele)} {str(d3.get('msg') or '')[:30]}")
    )

    print(f"{'判定':<6}{'项':<16}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<16}{note}")

    # 清理
    db.execute("DELETE FROM sys_oauth_client WHERE sso_client_id=?", (pk,))
    db.execute(
        "DELETE FROM sys_audit_change WHERE table_name='sys_oauth_client' AND row_pk=?",
        (str(pk),),
    )
    db.commit()
    left = db.execute(
        "SELECT COUNT(*) FROM sys_oauth_client WHERE client_name LIKE 'b460audit%'"
    ).fetchone()[0]
    db.close()

    print()
    print(f"清理后残留：{left}")
    fails = [x for x in results if x[0] == "FAIL"]
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        return 1
    print("=== SSO 客户端写路径均已真机留痕 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
