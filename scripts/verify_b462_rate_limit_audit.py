#!/usr/bin/env python3
"""b462 真机验证：限流配置的增改删必须留审计痕迹。

判据：
- F1：新增限流规则后 sys_audit_change 出现 sys_rate_limit/INSERT
- F2：**改 capacity** 后出现 UPDATE，且 before/after 能读出"从多少改到多少"
      —— 这是安全事件复盘的核心问题（"谁把登录接口的限流从 5 调到 10000"）
- F3：删除后出现 DELETE
- F4：审计可归因（operator_name 非空）
- F5：清理后不留探测数据

## F2 的断言形态

不是"有 UPDATE 记录"就算过——要能从快照里**读出两个数值**。
若有人把 `capacity` 加进脱敏清单，快照会变成 `"***"`，F2 必然失败。
（单测 `rate_limit_security_params_must_stay_visible_in_audit` 在代码层锁同一件事，
这里是真机侧的独立度量。）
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
PATTERN = "/b462/probe/rate-limit"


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
            "WHERE table_name='sys_rate_limit' AND row_pk=? ORDER BY id",
            (str(pk),),
        ).fetchall()

    # 清理历史
    for (rid,) in db.execute(
        "SELECT id FROM sys_rate_limit WHERE route_pattern=?", (PATTERN,)
    ).fetchall():
        db.execute("DELETE FROM sys_rate_limit WHERE id=?", (rid,))
        db.execute(
            "DELETE FROM sys_audit_change WHERE table_name='sys_rate_limit' AND row_pk=?",
            (str(rid),),
        )
    db.commit()

    results = []

    # ---- F1 新增
    st, d = api(
        "/system/rateLimit",
        "POST",
        {
            "routePattern": PATTERN,
            "capacity": 5,
            "refillPerSecond": 0.1,
            "enabled": True,
            "description": "b462 probe",
        },
    )
    row = db.execute(
        "SELECT id FROM sys_rate_limit WHERE route_pattern=?", (PATTERN,)
    ).fetchone()
    if not row:
        print(f"FAIL F1 新增失败（HTTP {st}: {d.get('msg')}）")
        db.close()
        return 1
    rid = row[0]
    rows = audit_rows(rid)
    ins = [x for x in rows if x[0] == "INSERT"]
    results.append(("OK  " if ins else "FAIL", "F1 新增留痕", f"id={rid} INSERT={len(ins)}"))

    # ---- F4 可归因
    if ins:
        results.append(
            ("OK  " if ins[0][1] else "WARN", "F4 可归因", f"operator_name={ins[0][1]!r}")
        )

    # ---- F2 改 capacity（5 -> 10000，模拟"放开限流"）
    time.sleep(1.1)
    st2, d2 = api(
        "/system/rateLimit",
        "PUT",
        {
            "id": rid,
            "routePattern": PATTERN,
            "capacity": 10000,
            "refillPerSecond": 500.0,
            "enabled": True,
            "description": "b462 probe (loosened)",
        },
    )
    upd = [x for x in audit_rows(rid) if x[0] == "UPDATE"]
    if upd:
        before = upd[0][2] or ""
        after = upd[0][3] or ""
        # 必须能读出两个数值（不能被脱敏成 ***）
        has_before_5 = '"capacity":5' in before.replace(" ", "") or '"capacity":"5"' in before
        has_after_10000 = "10000" in after
        masked = '"***"' in before or '"***"' in after
        ok = has_before_5 and has_after_10000 and not masked
        results.append(
            (
                "OK  " if ok else "FAIL",
                "F2 改值可读",
                f"before含5={has_before_5} after含10000={has_after_10000} 被打码={masked}",
            )
        )
    else:
        results.append(("FAIL", "F2 改值可读", f"HTTP {st2} 无 UPDATE 记录"))

    # ---- F3 删除
    time.sleep(1.1)
    st3, d3 = api(f"/system/rateLimit/{rid}", "DELETE")
    dele = [x for x in audit_rows(rid) if x[0] == "DELETE"]
    results.append(
        ("OK  " if dele else "FAIL", "F3 删除留痕", f"HTTP {st3} DELETE={len(dele)}")
    )

    print(f"{'判定':<6}{'项':<16}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<16}{note}")

    # 清理
    db.execute("DELETE FROM sys_rate_limit WHERE id=?", (rid,))
    db.execute(
        "DELETE FROM sys_audit_change WHERE table_name='sys_rate_limit' AND row_pk=?",
        (str(rid),),
    )
    db.commit()
    left = db.execute(
        "SELECT COUNT(*) FROM sys_rate_limit WHERE route_pattern=?", (PATTERN,)
    ).fetchone()[0]
    db.close()

    print()
    print(f"清理后残留：{left}")
    fails = [x for x in results if x[0] == "FAIL"]
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        return 1
    print("=== 限流配置写路径均已真机留痕且**改值可读** ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
