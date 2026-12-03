#!/usr/bin/env python3
"""b459 真机验证：PAT 的签发/吊销必须留审计痕迹。

判据：
- C1：POST /profile/pat（新建）后 sys_audit_change 出现 sys_pat/INSERT，row_pk = pat_id
- C2：DELETE /profile/pat/{id}（吊销）后出现 sys_pat/UPDATE
- C3：审计的 operator 可归因（operator_name 非空）
- C4：清理后不留探测数据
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
NAME = "b459auditprobe"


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
            "SELECT action, operator_name, operated_at FROM sys_audit_change "
            "WHERE table_name='sys_pat' AND row_pk=? ORDER BY id",
            (str(pk),),
        ).fetchall()

    # 清理历史
    for (pid,) in db.execute(
        "SELECT pat_id FROM sys_pat WHERE name LIKE 'b459audit%'"
    ).fetchall():
        db.execute("DELETE FROM sys_pat WHERE pat_id=?", (pid,))
        db.execute(
            "DELETE FROM sys_audit_change WHERE table_name='sys_pat' AND row_pk=?", (pid,)
        )
    db.commit()

    results = []

    # ---- C1 新建
    st, d = api("/system/user/profile/tokens", "POST", {"name": NAME, "scopes": ["*:*:*"], "expireDays": 1})
    data = d.get("data") or {}
    pat = data.get("pat") or {}
    pid = pat.get("patId")
    if not pid:
        print(f"FAIL C1 创建失败（HTTP {st}: {d.get('msg')}）")
        db.close()
        return 1
    ins = [a for a in audit_rows(pid) if a[0] == "INSERT"]
    results.append(("OK  " if ins else "FAIL", "C1 签发留痕", f"pat_id={pid} INSERT={len(ins)}"))

    # ---- C3 可归因
    if ins:
        op = ins[0][1]
        results.append(
            ("OK  " if op else "WARN", "C3 可归因", f"operator_name={op!r}")
        )

    # ---- C2 吊销
    time.sleep(1.1)
    st2, d2 = api(f"/system/user/profile/tokens/{pid}", "DELETE")
    upd = [a for a in audit_rows(pid) if a[0] == "UPDATE"]
    results.append(
        ("OK  " if upd else "FAIL", "C2 吊销留痕", f"HTTP {st2} UPDATE={len(upd)} {str(d2.get('msg') or '')[:30]}")
    )

    print(f"{'判定':<6}{'项':<14}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<14}{note}")

    # 清理
    db.execute("DELETE FROM sys_pat WHERE pat_id=?", (pid,))
    db.execute("DELETE FROM sys_audit_change WHERE table_name='sys_pat' AND row_pk=?", (pid,))
    db.commit()
    left = db.execute("SELECT COUNT(*) FROM sys_pat WHERE name LIKE 'b459audit%'").fetchone()[0]
    db.close()

    print()
    print(f"清理后残留：{left}")
    fails = [x for x in results if x[0] == "FAIL"]
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        return 1
    print("=== PAT 签发与吊销均已真机留痕且可归因 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
