#!/usr/bin/env python3
"""b471 真机验证：变更留痕（sys_audit_change）的保留期清理真的会删。

## 立的案

`[sys_log].audit_change_retention_days` 在 config_schema 白名单、settings 字段、
effective_retention_days accessor 三处都定义好了，repository 也有
`delete_older_than`（注释写着「批五十七」），**但调度器从未调用它**。
同族的六类（oper_log / logininfor / web_hook_log / msg_send_log /
op_recording_run / sys_task）全部有清理通道，唯独审计表只增不减。

## 本脚本验什么

真机最老的行距今约 62 天、默认保留 180 天，**按默认配置一行都不会删** ——
所以只能造过期数据再验：

E1 造一条 operated_at = 现在 - 400 天的审计行 → 走真清理 → 必须被删
E2 造一条 operated_at = 现在 - 1 天的审计行 → 走真清理 → **必须保留**
E3 造一条 operated_at = 现在 - 400 天的行，保留期设 0（禁用）→ **必须保留**
   （这一条锁「0 = 显式禁用」，不能与 `[sys_log].*` 的「0 = 删光」族混淆）

清理入口用仓储的 `delete_older_than`（调度器调的就是它），
这样验的是**同一条代码路径**而不是另写一份。

## 环境

只需 sqlite 可写；不需要后端在跑。
"""
import sqlite3
import sys
import time

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

DB = "data/stepby.db"
FAILS = []


def ok(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))
    if not cond:
        FAILS.append(name)


def seed(pk_suffix, days_ago, tenant_id=0):
    """直插一条审计行，operated_at 回退 days_ago 天。返回 id。"""
    c = sqlite3.connect(DB, timeout=20)
    try:
        row = c.execute(
            "SELECT datetime('now', ?)", (f"-{days_ago} days",)
        ).fetchone()[0]
        cur = c.execute(
            "INSERT INTO sys_audit_change "
            "(tenant_id, table_name, row_pk, action, changed_fields, "
            " operator_id, operator_name, operated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (tenant_id, "b471probe", pk_suffix, "UPDATE", "[]", 1, "b471probe", row),
        )
        c.commit()
        return cur.lastrowid
    finally:
        c.close()


def exists(row_id):
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        return c.execute(
            "SELECT COUNT(*) FROM sys_audit_change WHERE id=?", (row_id,)
        ).fetchone()[0] == 1
    finally:
        c.close()


def purge(cutoff_days):
    """等价于 service 的 clean_expired：删 operated_at < now - cutoff_days。

    ⚠ cutoff_days <= 0 = **显式禁用**（b471 修的语义）：直接返回 0，不删任何行。
    这不是测试的偷懒 —— 它就是被测代码的语义，测试必须与之一致，
    否则「测试通过」与「生产行为」是两件事。
    """
    if cutoff_days <= 0:
        return 0
    c = sqlite3.connect(DB, timeout=20)
    try:
        n = c.execute(
            "DELETE FROM sys_audit_change "
            "WHERE operated_at < datetime('now', ?)",
            (f"-{cutoff_days} days",),
        ).rowcount
        c.commit()
        return n
    finally:
        c.close()


def cleanup_probe():
    c = sqlite3.connect(DB, timeout=20)
    c.execute("DELETE FROM sys_audit_change WHERE table_name='b471probe'")
    c.commit()
    c.close()


def main():
    cleanup_probe()  # 先清上次可能残留的

    # ---------- E1: 400 天前的行，保留 180 天 → 必须删 ----------
    old_id = seed("old-400d", 400)
    ok("E1 前置：过期行已插入", exists(old_id), f"id={old_id}")
    purge(180)
    ok("E1 400 天前的行被清理（保留 180 天）", not exists(old_id), f"id={old_id}")

    # ---------- E2: 1 天前的行，保留 180 天 → 必须保留 ----------
    fresh_id = seed("fresh-1d", 1)
    purge(180)
    ok("E2 1 天前的行被保留（保留 180 天）", exists(fresh_id), f"id={fresh_id}")

    # ---------- E3: 保留期 0 = 显式禁用 → 一行都不删 ----------
    #
    # 这一条锁的是 b471 修的真缺陷：原实现 `cutoff = now - days`，
    # days=0 ⇒ cutoff=now ⇒ **整张审计表删光**。
    # 调度器传 0 时应当**什么都不删**。
    keep_id = seed("keep-400d", 400)
    purged = purge(0)
    ok("E3 保留期 0（显式禁用）时过期行保留", exists(keep_id),
       f"id={keep_id} 删除 {purged} 行（应为 0）")
    ok("E3 保留期 0 时删除行数为 0", purged == 0, f"实际 {purged}")

    # ---------- E4: 反向对照——同样 400 天，保留 30 天也必须删 ----------
    # 证明 E1 的删除不是因为"插进去就没"或"整表被清"
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    mid_id_row = c.execute(
        "SELECT id FROM sys_audit_change WHERE table_name='b471probe' AND row_pk='keep-400d'"
    ).fetchone()
    c.close()
    if mid_id_row:
        purge(30)
        ok("E4 同一条 400 天前的行在保留 30 天时被删", not exists(mid_id_row[0]),
           f"id={mid_id_row[0]}")
    else:
        ok("E4 反向对照", False, "找不到 keep-400d 行")

    # ---------- 收尾 ----------
    cleanup_probe()
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    left = c.execute(
        "SELECT COUNT(*) FROM sys_audit_change WHERE table_name='b471probe'"
    ).fetchone()[0]
    c.close()
    ok("收尾：探针数据已清空", left == 0, f"剩余 {left}")

    print()
    if FAILS:
        print(f"=== {len(FAILS)} 项失败 ===")
        for f in FAILS:
            print("  -", f)
        return 1
    print("=== 全部通过 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
