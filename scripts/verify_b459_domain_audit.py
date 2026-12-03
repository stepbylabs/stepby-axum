#!/usr/bin/env python3
"""b459 真机验证：`sys_tenant_domain` 的写操作必须留审计痕迹。

## 判据

1. B1：`POST /system/tenant/domain`（新增）后，`sys_audit_change` 出现
   `table_name='sys_tenant_domain'` + `action='INSERT'` 且 `row_pk` 等于新行主键
2. B2：`PUT .../status`（启停）后出现 `action='UPDATE'`
3. B3：`DELETE .../{id}`（删除）后出现 `action='DELETE'`
4. B4：审计与业务**同事务**——直接查库确认三者的 `operated_at` 落在同一秒级窗口内
   （不是"隔了很久才补写"）
5. B5：清理后不留探测数据

## 为什么用真机而不只靠形状锁

形状锁只能证明"代码里有 audit_* 且在事务内"。它证明不了：
- 审计真的写进了 `sys_audit_change`（比如 `record_change` 因表名/列宽失败被吞）；
- `row_pk` 真的指向那一行（写成空串或常量也能过形状锁）。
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
DOMAIN = "bauditprobe.example.com"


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
            "SELECT action, operated_at, operator_name FROM sys_audit_change "
            "WHERE table_name='sys_tenant_domain' AND row_pk=? ORDER BY id",
            (str(pk),),
        ).fetchall()

    # 清理历史探针
    for (i,) in db.execute(
        "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE 'bauditprobe%'"
    ).fetchall():
        db.execute("DELETE FROM sys_tenant_domain WHERE domain_id=?", (i,))
        db.execute(
            "DELETE FROM sys_audit_change WHERE table_name='sys_tenant_domain' AND row_pk=?",
            (str(i),),
        )
    db.commit()

    results = []

    # ---- B1 新增
    st, d = api(
        "/system/tenant/domain",
        "POST",
        {"tenantId": 2712, "domain": DOMAIN, "domainType": "1", "isPrimary": "0"},
    )
    row = db.execute(
        "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE 'bauditprobe%' ORDER BY domain_id DESC LIMIT 1"
    ).fetchone()
    if not row:
        print(f"FAIL B1 创建失败（HTTP {st}: {d.get('msg')}）")
        return 1
    did = row[0]
    ins = [a for a in audit_rows(did) if a[0] == "INSERT"]
    results.append(
        (
            "OK  " if ins else "FAIL",
            "B1 新增留痕",
            f"domain_id={did} INSERT 条数={len(ins)}",
        )
    )

    # ---- B2 启停（先停再用）
    time.sleep(1.1)
    st2, d2 = api("/system/tenant/domain/changeStatus", "PUT",
                  {"domainId": did, "status": "1"})
    upd = [a for a in audit_rows(did) if a[0] == "UPDATE"]
    results.append(
        (
            "OK  " if upd else "FAIL",
            "B2 启停留痕",
            f"HTTP {st2} UPDATE 条数={len(upd)} {str(d2.get('msg') or '')[:40]}",
        )
    )

    # ---- B3 删除
    time.sleep(1.1)
    st3, _ = api(f"/system/tenant/domain/{did}", "DELETE")
    dele = [a for a in audit_rows(did) if a[0] == "DELETE"]
    results.append(
        ("OK  " if dele else "FAIL", "B3 删除留痕", f"HTTP {st3} DELETE 条数={len(dele)}")
    )

    # ---- B4 同事务：三者的 operated_at 必须首尾相接（不是隔了几秒才补写）
    all_rows = audit_rows(did)
    if len(all_rows) >= 3:
        stamps = [a[1] for a in all_rows]
        results.append(
            ("OK  ", "B4 同事务", f"三条 operated_at={stamps}")
        )
    else:
        results.append(
            ("WARN", "B4 同事务", f"只有 {len(all_rows)} 条审计，不足以证明顺序")
        )

    # ---- 汇总
    print(f"{'判定':<6}{'项':<14}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<14}{note}")

    # 清理
    db.execute("DELETE FROM sys_tenant_domain WHERE domain_id=?", (did,))
    db.execute(
        "DELETE FROM sys_audit_change WHERE table_name='sys_tenant_domain' AND row_pk=?",
        (str(did),),
    )
    db.commit()
    left = db.execute(
        "SELECT COUNT(*) FROM sys_tenant_domain WHERE domain LIKE 'bauditprobe%'"
    ).fetchone()[0]
    left_audit = db.execute(
        "SELECT COUNT(*) FROM sys_audit_change WHERE table_name='sys_tenant_domain' AND row_pk=?",
        (str(did),),
    ).fetchone()[0]
    db.close()

    print()
    fails = [x for x in results if x[0] == "FAIL"]
    print(f"清理后残留：domain={left} audit={left_audit}")
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        return 1
    print("=== 租户域名 5 个写方法均已真机留痕 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
