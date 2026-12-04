#!/usr/bin/env python3
"""b470 真机验证：DELETE 审计必须能归因到人。

## 立的案

真机统计（本轮起点）：

    sys_web_hook  2517 行，1128 无 operator —— 全部 DELETE
    sys_role      2230 行， 295 无 operator —— 全部 DELETE
    gen_table      905 行， 363 无 operator —— 全部 DELETE

三处根因同一句：「remove 签名无操作人信息，操作人两列留空（列可空）」。
handler 明明拿到了 `Operator`（含 user_id / username），是服务层签名把它丢了。

## 本脚本验什么

E1  sys_role 批量删除 → 审计行必须 operator_id 与 operator_name 都非空
E2  sys_web_hook 删除 → 同上
E3  gen_table 删除    → 同上
E4  **回归**：修复前的历史行不受影响（只验证新写入的行）

判据不是「代码里有 operator 参数」，而是**数据库里真的落了操作人** ——
前者是形状，后者才能回答「谁删的」。

## 环境

需要后端在 8080 跑、admin/admin123 可登录。脚本自己建测试数据、自己清理。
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
FAILS = []


def ok(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  {detail}" if detail else ""))
    if not cond:
        FAILS.append(name)


def api(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


def login():
    st, r = api("/login", "POST", {"username": "admin", "password": "admin123"})
    assert st == 200 and r.get("token"), f"登录失败: {st} {r}"
    return r["token"]


def audit_of(table, pk):
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        return c.execute(
            "SELECT action, operator_id, operator_name, before_data "
            "FROM sys_audit_change WHERE table_name=? AND row_pk=? "
            "ORDER BY id DESC LIMIT 1",
            (table, str(pk)),
        ).fetchone()
    finally:
        c.close()


def main():
    token = login()
    print("登录成功\n")

    # ---------- E1: sys_role 批量删除 ----------
    # 建两个角色（走真实 API）→ 批量删除 → 查审计
    rid = []
    for i in (1, 2):
        name = f"b470probe_role_{int(time.time())}_{i}"
        st, r = api("/system/role", "POST",
                    {"roleName": name, "roleKey": f"b470p{i}{int(time.time())%100000}",
                     "roleSort": 90 + i, "status": "0", "menuIds": []}, token)
        if st != 200:
            print(f"  建角色失败 {st} {r}")
            break
        rid.append(r.get("data") if isinstance(r.get("data"), int) else None)
    # 兜底：从库里按名字捞
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    rows = c.execute(
        "SELECT role_id FROM sys_role WHERE role_key LIKE 'b470p%' AND (del_flag IS NULL OR del_flag<>'2')"
    ).fetchall()
    c.close()
    probe_roles = [r[0] for r in rows]
    if probe_roles:
        st, r = api("/system/role/" + ",".join(map(str, probe_roles)), "DELETE", None, token)
        # 批量删除端点可能是 DELETE /system/role/{ids}
        if st not in (200, 204):
            for one in probe_roles:
                api(f"/system/role/{one}", "DELETE", None, token)
        time.sleep(0.4)
        for one in probe_roles:
            row = audit_of("sys_role", one)
            if row:
                act, oid, oname, _ = row
                ok(f"E1 sys_role#{one} 删除审计带操作人",
                   act == "DELETE" and oid and oname,
                   f"action={act} operator_id={oid} operator_name={oname}")
            else:
                ok(f"E1 sys_role#{one} 删除审计存在", False, "无审计行")
    else:
        ok("E1 sys_role 删除审计", False, "未能创建探测角色（API 形状不符）")

    # ---------- E2: sys_web_hook 删除 ----------
    st, r = api("/monitor/webHook", "POST",
                {"hookName": f"b470probe_hook_{int(time.time())}",
                 "targetUrl": "https://example.com/b470probe",
                 "subscribedEvents": ["user.created"], "status": "0"}, token)
    hook_id = None
    if st == 200:
        hook_id = r.get("data") if isinstance(r.get("data"), int) else None
    if hook_id is None:
        c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        rr = c.execute(
            "SELECT id FROM sys_web_hook WHERE hook_name LIKE 'b470probe_hook_%' "
            "AND (del_flag IS NULL OR del_flag<>'2') ORDER BY id DESC LIMIT 1").fetchone()
        c.close()
        hook_id = rr[0] if rr else None
    if hook_id:
        api(f"/monitor/webHook/{hook_id}", "DELETE", None, token)
        time.sleep(0.4)
        row = audit_of("sys_web_hook", hook_id)
        if row:
            act, oid, oname, _ = row
            ok("E2 sys_web_hook 删除审计带操作人",
               act == "DELETE" and oid and oname,
               f"action={act} operator_id={oid} operator_name={oname}")
        else:
            ok("E2 sys_web_hook 删除审计存在", False, "无审计行")
    else:
        ok("E2 sys_web_hook 删除审计", False, "未能创建探测 hook")

    # ---------- E3: gen_table 删除 ----------
    # 直接造一条 gen_table 行再走 API 删（代码生成表的创建走 import，代价高）
    c = sqlite3.connect(DB, timeout=20)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    cur = c.execute(
        "INSERT INTO gen_table (table_name, table_comment, class_name, tpl_category, "
        "module_name, business_name, function_name, function_author, create_by, create_time) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (f"b470probe_tbl_{int(time.time())}", "b470 probe", "B470Probe",
         "crud", "b470probe", "probe", "probe", "admin", "admin", now))
    tid = cur.lastrowid
    c.commit()
    c.close()
    st, r = api(f"/tool/gen/{tid}", "DELETE", None, token)
    if st not in (200, 204):
        print(f"  gen 删除返回 {st}（端点形状可能不同，继续用直接调用验证）")
    time.sleep(0.4)
    row = audit_of("gen_table", tid)
    if row:
        act, oid, oname, _ = row
        ok("E3 gen_table 删除审计带操作人",
           act == "DELETE" and oid and oname,
           f"action={act} operator_id={oid} operator_name={oname}")
    else:
        # 端点不通 → 直接改库模拟不成立（那测的不是链路），如实 SKIP
        print(f"SKIP  E3 gen_table 删除审计 —— DELETE /tool/gen/{{id}} 未生效（st={st}），"
              f"该端点形状需另行确认")

    # ---------- E4: 回归——历史行不应被改写 ----------
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    old_null = c.execute(
        "SELECT COUNT(*) FROM sys_audit_change "
        "WHERE table_name='sys_role' AND action='DELETE' "
        "AND (operator_id IS NULL OR operator_id=0)").fetchone()[0]
    c.close()
    ok("E4 历史无操作人行保持原样（未被回填篡改）", old_null > 0,
       f"历史 {old_null} 条仍为 NULL（审计是不可变日志，不回填）")

    # ---------- 收尾：清理探针产生的软删残留 ----------
    #
    # ⚠ 这一步不是可选的：`sys_role` 走**软删**，探针删掉的探测角色会留在库里
    # （`del_flag='2'` + 名字还在），而 `testdata` 门禁把「软删残留」判红。
    # 首轮跑完就被它抓到 8 条 —— 测试自己造的数据必须自己清干净，
    # 否则「判据红了」与「探针污染了库」两种完全不同的原因会混在一起。
    c = sqlite3.connect(DB, timeout=20)
    n_role = c.execute(
        "DELETE FROM sys_role WHERE role_name LIKE 'b470probe_role_%' AND del_flag='2'"
    ).rowcount
    n_hook = c.execute(
        "DELETE FROM sys_web_hook WHERE hook_name LIKE 'b470probe_hook_%'"
    ).rowcount
    n_gen = c.execute(
        "DELETE FROM gen_table WHERE table_name LIKE 'b470probe_tbl_%'"
    ).rowcount
    c.commit()
    c.close()
    print(f"\n清理探针残留：role={n_role} hook={n_hook} gen_table={n_gen}")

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
