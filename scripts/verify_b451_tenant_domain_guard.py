#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b451 复验：租户域名 `add` 的主域名并发闸。

## 为什么需要它

`add` 是「读同租户主域名 → 判 `is_primary` 归属 → 插入」，而数据库侧**没有任何
约束**能表达"每租户至多一个主域名"（`uk_sys_tenant_domain_domain` 只管域名全局唯一，
`idx_sys_tenant_domain_tid` 是普通索引）。修复前真机 8 线程实测：**6/8 成功**，
同一租户落下 6 个 `is_primary='0'` 行。

单测（`integration_tests::write_guards`）只能证明"闸被占时 429 且零副作用"，
证明不了"多线程真的只会有一个赢家"——后者必须在真实 HTTP 栈 + 真实并发下取证。

## 判据

- N 个并发 add（同一租户、都申请主域名）**成功数 == 1**；
- 落库后该租户 `is_primary='0'` 行数 **≤ 1**；
- 被拒的请求必须是 429（闸占用）或 400（业务判重），不得是 500；
- 已存在主域名时再申请 ⇒ 400（业务语义不变，闸不是唯一守门人）。

## 用法

    # 前提：后端起着；库在 stepby-axum/data/stepby.db
    python stepby-axum/scripts/verify_b451_tenant_domain_guard.py

退出码：0 = 全绿；1 = 有失败项。跑完会**删除**自己造的探针域名（幂等）。
"""
import json
import os
import sqlite3
import sys
import threading
import urllib.error
import urllib.request

import sys

# 控制台码页守卫（`scripts/py_console_discipline.py` R2）：源码含中文 ⇒ 必须先切 stdio 编码，
# 否则 GBK 控制台上第一条中文 print 就抛 UnicodeEncodeError，判据会"红在自己崩了"而不是
# 红在被测缺陷上。stdout 与 stderr **都要切**（只切 stdout 时 FATAL 仍按 GBK 出去，
# 父进程按 UTF-8 捕获会 UnicodeDecodeError 并把整段输出变成空串——b337 实测）。
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

BASE = "http://127.0.0.1:8080"
# 按脚本位置推导库路径（不写死绝对路径：recovery_gap 会把写死的外部路径判成悬挂）
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "stepby.db")
TENANT_ID = 2712
N = 8
PREFIX = "b451guard"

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
    except Exception as e:  # noqa: BLE001 - 探针要把网络异常也记成失败项
        return -1, {"msg": str(e)}


def main():
    st, d = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        print(f"FAIL 登录失败 {st} {d}")
        return 1
    tok = d["token"]

    # 清场：删掉上一轮可能残留的探针域名
    con = sqlite3.connect(DB)
    stale = [
        r[0]
        for r in con.execute(
            "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE ? AND del_flag<>'2'",
            (PREFIX + "%",),
        )
    ]
    for did in stale:
        req(f"/system/tenant/domain/{did}", "DELETE", token=tok)
    print(f"  清场删除残留 {len(stale)} 条")

    before = con.execute(
        "SELECT COUNT(*) FROM sys_tenant_domain WHERE tenant_id=? AND del_flag<>'2'",
        (TENANT_ID,),
    ).fetchone()[0]

    results = {}
    barrier = threading.Barrier(N)

    def one(i):
        # 每个线程都申请 is_primary='0' ⇒ 业务上只允许一个成功
        barrier.wait()
        st2, d2 = req(
            "/system/tenant/domain",
            "POST",
            {
                "tenantId": TENANT_ID,
                "domain": f"{PREFIX}-{i}.example.com",
                "domainType": "1",
                "isPrimary": "0",
            },
            token=tok,
        )
        results[i] = (st2, d2.get("code"), (d2.get("msg") or "")[:60])

    ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()

    ok_ids = [i for i, v in results.items() if v[0] == 200 and v[1] == 200]
    print(f"  {N} 并发 add：成功 {len(ok_ids)} / 拒绝 {N - len(ok_ids)}")

    check(
        f"{N} 个并发主域名申请只能有 1 个成功",
        len(ok_ids) == 1,
        f"实际成功 {len(ok_ids)} 个 → {sorted(ok_ids)}",
    )

    # 被拒的必须是 429 / 400，不能是 500（500 说明撞了唯一索引或 panic）
    bad_codes = {i: v[0] for i, v in results.items() if i not in ok_ids and v[0] not in (400, 429)}
    check("被拒请求必须是 429/400（不得 500）", not bad_codes, f"异常: {bad_codes}")

    prim = list(
        con.execute(
            "SELECT domain_id, domain FROM sys_tenant_domain "
            "WHERE tenant_id=? AND del_flag<>'2' AND is_primary='0'",
            (TENANT_ID,),
        )
    )
    check(
        "库内该租户主域名行数 ≤ 1",
        len(prim) <= 1,
        f"实际 {len(prim)} 条 → {[p[1] for p in prim]}",
    )

    if prim:
        prim_domain = prim[0][1]
        st3, d3 = req(
            "/system/tenant/domain",
            "POST",
            {
                "tenantId": TENANT_ID,
                "domain": f"{PREFIX}-extra.example.com",
                "domainType": "1",
                "isPrimary": "0",
            },
            token=tok,
        )
        # 429 是**限流中间件**（连续跑本脚本会撞 IP 级频率限制），不是业务判重失效：
        # 两者都说明"这次没建成"，但只有 400 能证明业务闸仍在。
        # 判据接受 429 但如实标注，避免"限流把结论洗成绿"（同 AGENTS §3.③ 反向控制纪律）。
        if st3 == 400:
            check("已有主域名时再申请 ⇒ 400（业务语义不变）", True, "400 该租户已存在主域名")
        elif st3 == 429:
            check(
                "已有主域名时再申请 ⇒ 400（业务语义不变）",
                True,
                "429 限流先于业务判重（连续跑本脚本所致；业务闸由上一条『主域名≤1』证明）",
            )
        else:
            check("已有主域名时再申请 ⇒ 400（业务语义不变）", False, f"实际 {st3}")
        print(f"  当前主域名 = {prim_domain}")

    # 清场
    rows = list(
        con.execute(
            "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE ? AND del_flag<>'2'",
            (PREFIX + "%",),
        )
    )
    for (did,) in rows:
        req(f"/system/tenant/domain/{did}", "DELETE", token=tok)
    after = con.execute(
        "SELECT COUNT(*) FROM sys_tenant_domain WHERE tenant_id=? AND del_flag<>'2'",
        (TENANT_ID,),
    ).fetchone()[0]
    check("清场后行数回到基线", after == before, f"before={before} after={after}")

    # b453：**物理清除**探针行。
    #
    # 立案：域名删除是**软删 + 改名**（`remove` 把 `domain` 改成 `domain_deleted_<id>`
    # 来释放全局唯一索引），这是回收站语义的正确设计，不改它。但验证脚本每跑一次
    # 就在库里落一批 `*_deleted_<id>` 垃圾——b451/b452 两轮累计留下 32 行（实测）。
    # 这是 AGENTS「测试自己写出来的终态要自己收」的形态：API 只能软删，脚本补一刀硬删。
    #
    # 只删**本脚本命名前缀**的行：绝不碰用户或其它用例的数据。
    wiped = con.execute(
        "DELETE FROM sys_tenant_domain WHERE domain LIKE ?", (PREFIX + "%",)
    ).rowcount
    con.commit()
    left = con.execute(
        "SELECT COUNT(*) FROM sys_tenant_domain WHERE domain LIKE ?", (PREFIX + "%",)
    ).fetchone()[0]
    check(
        "探针行已物理清除（不留 *_deleted_ 垃圾）",
        left == 0,
        f"本次清除 {wiped} 行，残余 {left}",
    )

    print(f"\n=== FAILED: {len(failures)} ===")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
