#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b456 真机复验：软删必须落「删除时刻」，且回收站/自动清理读同一口径。

## 为什么需要它（与单测互补）

单测（`every_soft_delete_write_stamps_update_time` / `deleted_at_never_falls_back_to_create_time`）
只能证明源码形状与内存 SQLite 语义；真机上还有三件事它证不了：

1. **真实接口路径**走 handler → service → repository，任何一层漏接线都会在真实链路上
   表现出来（单测可能直接调 service，绕过 handler 的 DTO 映射）；
2. **真实方言**是 SQLite 文件 + 连接池，`Expr::value(Some(NaiveDateTime))` 的绑定形态
   与内存库未必一致；
3. **审计表回填**只在真实存量数据上有意义（内存库没有历史 DELETE 留痕）。

## 判据（每条都在真实库上取证，不只信接口返回）

- A 新建→删除→直查库：`update_time` 必须晚于 `create_time`，且≈本次删除动作；
- B 回收站列表：该行 `deletedAt` 必须等于库里的 `update_time`，**不等于** `create_time`；
- C 回收站排序：有删除时刻的行按时间倒序；
- D 自动清理口径：刚删的行**不**被判过期（retention=30 天）；
- E 存量回填：有审计 DELETE 留痕的软删行不再缺 `update_time`。

## 用法

    python stepby-axum/scripts/verify_b456_soft_delete_time.py

退出码 0 = 全绿。**会创建并清理一条探针岗位**（post_code 前缀 b456probe）。
"""
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

BASE = "http://127.0.0.1:8080"
DB = "data/stepby.db"
PROBE_CODE = "b456probe"
failures = []


def check(name, ok, detail=""):
    print(("OK   " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""))
    if not ok:
        failures.append(name)


def req(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:  # noqa: BLE001
        return -1, {"msg": str(e)}


def parse_db_time(raw):
    """库里的朴素 UTC 文本（可能带纳秒）→ aware datetime（UTC）。"""
    if not raw:
        return None
    s = str(raw).strip().replace("T", " ").rstrip("Z")
    if "." in s:
        head, frac = s.split(".", 1)
        s = head + "." + (frac + "000000")[:6]
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def cleanup(conn):
    """清掉历史探针（含软删行与它们的审计留痕），保证可重复运行。"""
    rows = conn.execute(
        "SELECT post_id FROM sys_post WHERE post_code LIKE ?", (PROBE_CODE + "%",)
    ).fetchall()
    for (pid,) in rows:
        conn.execute("DELETE FROM sys_post WHERE post_id = ?", (pid,))
        conn.execute(
            "DELETE FROM sys_audit_change WHERE table_name='sys_post' AND row_pk = ?",
            (str(pid),),
        )
    conn.commit()


def main():
    try:
        conn = sqlite3.connect(DB, timeout=10)
    except Exception as e:  # noqa: BLE001
        print(f"FAIL 无法打开数据库 {DB}: {e}")
        return 1

    st, d = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        print(f"FAIL 登录失败 {st} {d}")
        return 1
    tok = d["token"]

    cleanup(conn)

    # ---- A 新建 → 删除 → 直查库 ----
    st, d = req(
        "/system/post",
        "POST",
        {
            "postCode": PROBE_CODE,
            "postName": "b456探针岗位",
            "postSort": 99,
            "status": "0",
        },
        tok,
    )
    check("A1 新建探针岗位 200", st == 200, f"实际 {st} {d.get('msg')}")
    row = conn.execute(
        "SELECT post_id, create_time, update_time FROM sys_post "
        "WHERE post_code = ? ORDER BY post_id DESC LIMIT 1",
        (PROBE_CODE,),
    ).fetchone()
    if not row:
        print("FAIL 探针岗位未落库，后续判据无法执行")
        return 1
    pid, create_time, _ = row
    create_dt = parse_db_time(create_time)

    # 隔 3 秒再删：接口返回的 deletedAt 精度是**秒**，而 create_time 带微秒。
    # 间隔太短（如 1.2s）会让"按秒截断后的删除时刻"与创建时刻差不足 1 秒，
    # B4 那条"没拿 create_time 顶替"就分不出来（判据自身精度不足，不是产品问题）。
    time.sleep(3.0)
    delete_started = datetime.now(timezone.utc)
    st, d = req(f"/system/post/{pid}", "DELETE", None, tok)
    check("A2 删除探针岗位 200", st == 200, f"实际 {st} {d.get('msg')}")

    row = conn.execute(
        "SELECT del_flag, post_code, create_time, update_time FROM sys_post WHERE post_id = ?",
        (pid,),
    ).fetchone()
    if not row:
        print("FAIL 删除后行不见了（应为软删）")
        return 1
    del_flag, post_code, create_time2, update_time = row
    check("A3 软删标记已写", del_flag == "2", f"del_flag={del_flag!r}")
    check(
        "A4 唯一键已改名释放",
        post_code.startswith(PROBE_CODE) and "_deleted_" in post_code,
        f"post_code={post_code!r}",
    )
    upd_dt = parse_db_time(update_time)
    check("A5 删除时刻已落库（非 NULL）", upd_dt is not None, f"update_time={update_time!r}")
    if upd_dt and create_dt:
        check(
            "A6 删除时刻晚于创建时刻（本轮核心判据）",
            upd_dt > create_dt,
            f"create={create_time2} update={update_time}",
        )
        check(
            "A7 删除时刻 ≈ 本次删除动作",
            abs((upd_dt - delete_started).total_seconds()) < 60,
            f"偏差 {abs((upd_dt - delete_started).total_seconds()):.1f}s",
        )
    else:
        check("A6 删除时刻晚于创建时刻（本轮核心判据）", False, "无法解析时间")
        check("A7 删除时刻 ≈ 本次删除动作", False, "无法解析时间")

    # ---- B 回收站列表显示该删除时刻 ----
    st, d = req("/system/recycle/list?table=sys_post&pageNum=1&pageSize=200", token=tok)
    rows = d.get("rows") if isinstance(d, dict) else None
    check("B1 回收站列表可读", st == 200 and isinstance(rows, list), f"实际 {st}")
    target = next((r for r in (rows or []) if r.get("id") == pid), None)
    check("B2 探针行出现在回收站", target is not None, f"共 {len(rows or [])} 行")
    if target and upd_dt:
        shown = parse_db_time(target.get("deletedAt"))
        check(
            "B3 回收站显示的删除时刻 == 库里的 update_time",
            shown is not None and abs((shown - upd_dt).total_seconds()) < 2,
            f"列表={target.get('deletedAt')} 库={update_time}",
        )
        check(
            "B4 回收站没拿 create_time 顶替（回退分支已死）",
            # shown 被截断到秒 ⇒ 容差取 1.5s（探针间隔 3s，足够区分）
            shown is None or create_dt is None or abs((shown - create_dt).total_seconds()) > 1.5,
            f"列表={target.get('deletedAt')} create={create_time2}",
        )
    else:
        check("B3 回收站显示的删除时刻 == 库里的 update_time", False, "无目标行")
        check("B4 回收站没拿 create_time 顶替（回退分支已死）", False, "无目标行")

    # ---- C 排序：有删除时刻的行按时间倒序 ----
    if rows:
        stamps = [parse_db_time(r.get("deletedAt")) for r in rows]
        with_stamp = [s for s in stamps if s is not None]
        check(
            "C1 有删除时刻的行按时间倒序",
            all(with_stamp[i] >= with_stamp[i + 1] for i in range(len(with_stamp) - 1)),
            f"前 5 个时刻: {[s.isoformat() if s else None for s in stamps[:5]]}",
        )

    # ---- D 自动清理口径：刚删的行不在清理面 ----
    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    hit = conn.execute(
        "SELECT COUNT(*) FROM sys_post WHERE post_id = ? AND del_flag <> '0' AND update_time < ?",
        (pid, cutoff.strftime("%Y-%m-%d %H:%M:%S")),
    ).fetchone()[0]
    check(
        "D1 刚删的行不被判过期（retention=30 天）",
        hit == 0,
        "命中即为误删面：它会在一轮 auto_purge 里被物理删除",
    )

    # ---- E 存量回填 ----
    total_null = 0
    miss = 0
    for table, pk in [
        ("sys_user", "user_id"),
        ("sys_role", "role_id"),
        ("sys_dept", "dept_id"),
        ("sys_menu", "menu_id"),
        ("sys_post", "post_id"),
        ("sys_dict_type", "dict_id"),
        ("sys_dict_data", "dict_code"),
        ("sys_job", "job_id"),
    ]:
        try:
            n = conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE del_flag <> '0' AND update_time IS NULL"
            ).fetchone()[0]
            m = conn.execute(
                f"SELECT COUNT(*) FROM {table} t "
                f"WHERE t.del_flag <> '0' AND t.update_time IS NULL "
                f"AND EXISTS (SELECT 1 FROM sys_audit_change a WHERE a.table_name = '{table}' "
                f"AND a.action='DELETE' AND a.row_pk = CAST(t.{pk} AS TEXT))"
            ).fetchone()[0]
            total_null += n
            miss += m
            if m:
                print(f"   {table}: 仍有 {m} 条可回填但未回填")
        except Exception as e:  # noqa: BLE001
            print(f"   {table}: 查询失败 {e}")
    check(
        "E1 有审计留痕的存量软删行均已回填删除时刻",
        miss == 0,
        f"未回填 {miss} 条（无时刻软删行共 {total_null} 条）",
    )
    print(
        f"   注：无时刻软删行共 {total_null} 条；其中无审计留痕的是种子行，"
        "按设计保持 NULL 且不参与自动清理（可手动彻底删除）"
    )

    cleanup(conn)
    conn.close()

    print()
    if failures:
        print(f"=== FAILED: {len(failures)} 项 ===")
        for f in failures:
            print("  -", f)
        return 1
    print("=== 全部判据通过 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
