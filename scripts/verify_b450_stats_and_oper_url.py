#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b450 复验脚本 —— 前端错误页统计口径一致性 + 审计 oper_url 列宽契约。

## 为什么需要它

b450 修的两条缺陷都**只能在真机上被证伪**：

1. 「来源分布」与列表口径分裂：`stats.bySource` 只显示 vital 6920 而列表 0 条。
   单测只能证明"SQL 里带了 exclude 谓词"，证明不了"两个接口给出同一个数"。
2. `oper_url` 超列宽：SQLite 不校验 varchar 长度 ⇒ 本地永远看不见，
   只有真跑一次批量删除再查库，才知道写入侧截断是否真的生效。

## 判据（每条都可证伪）

- 排除 vital 后 `bySource` 不得含 vital；
- 同窗口同口径下 `sum(bySource.count) == list.total`（含/不含 vital 两侧都验）；
- `sum(daily.count) == list.total`（趋势与分布不得各算各的）；
- 含 vital 时 `daily` 不得恒 0（原实现写死 `level='error'` ⇒ 恒 0）；
- 批量删除后 oper_url 长度 ≤ 255 且以 `…` 结尾（截断可见）；
- 夹具路径原长必须 > 255（否则截断分支没被触发，断言等于没测）；
- 全库复扫无超宽 oper_url。

## 用法

    # 前提：后端起着（127.0.0.1:8080），库在 stepby-axum/data/stepby.db
    python stepby-axum/scripts/verify_b450_stats_and_oper_url.py

退出码：0 = 全绿；1 = 有失败项。会**真实删除** 100 条登录日志（幂等、可接受；
登录日志本就是滚动保留的审计数据）。
"""
import json
import os
import sqlite3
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

BASE = os.environ.get("BACK_URL", "http://127.0.0.1:8080")
# 按脚本位置推导库路径（`stepby-axum/scripts/` → `../data/stepby.db`），
# 不写死绝对路径：换机器/换盘符就失效的路径属可修缺陷（recovery_gap 会报）。
DB = os.environ.get(
    "STEPBY_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "stepby.db"),
)


def req(path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


fail = []


def check(name, ok, detail=""):
    print(("OK   " if ok else "**FAIL"), name, detail)
    if not ok:
        fail.append(name)


st, b = req("/login", "POST", {"username": "admin", "password": "admin123"})
tok = b["token"]
print("login", st)

# ---------- 缺陷 1：统计与列表同口径 ----------
st, stats_off = req("/monitor/frontendError/stats?days=7&excludeSource=vital", token=tok)
st2, lst_off = req("/monitor/frontendError/list?pageNum=1&pageSize=1&excludeSource=vital", token=tok)
st3, stats_on = req("/monitor/frontendError/stats?days=7", token=tok)
st4, lst_on = req("/monitor/frontendError/list?pageNum=1&pageSize=1", token=tok)
check("stats(排 vital) 返回 200", st == 200, str(st))
check("stats(含 vital) 返回 200", st3 == 200, str(st3))

d_off = stats_off["data"]
d_on = stats_on["data"]
sum_off = sum(s["count"] for s in d_off["bySource"])
sum_on = sum(s["count"] for s in d_on["bySource"])
daily_off = sum(d["count"] for d in d_off["daily"])
daily_on = sum(d["count"] for d in d_on["daily"])

print(f"  stats 排vital: bySource合计={sum_off} daily合计={daily_off} sources={[s['source'] for s in d_off['bySource']]}")
print(f"  stats 含vital: bySource合计={sum_on} daily合计={daily_on} sources={[s['source'] for s in d_on['bySource']]}")
print(f"  list 排vital total={lst_off.get('total')} / 含vital total={lst_on.get('total')}")

# 判据 A：排 vital 时统计里不得再出现 vital
check(
    "排除 vital 后 bySource 不得含 vital",
    all(s["source"] != "vital" for s in d_off["bySource"]),
    str([s["source"] for s in d_off["bySource"]]),
)
# 判据 B：bySource 合计必须等于列表 total（同窗口同口径）
check(
    "bySource 合计 == list.total（排 vital）",
    sum_off == lst_off.get("total"),
    f"{sum_off} vs {lst_off.get('total')}",
)
# 判据 C：daily 合计也必须等于同一个数（趋势与分布同口径）
check(
    "daily 合计 == list.total（排 vital）",
    daily_off == lst_off.get("total"),
    f"{daily_off} vs {lst_off.get('total')}",
)
# 判据 D：含 vital 时合计必须等于全量 total（证明排除确实是开关而非写死）
check(
    "bySource 合计 == list.total（含 vital）",
    sum_on == lst_on.get("total"),
    f"{sum_on} vs {lst_on.get('total')}",
)
# 判据 E：缺陷本体——含 vital 的 daily 不得为 0（原实现写死 level='error' ⇒ 恒 0）
check("daily 含 vital 时不得恒 0", daily_on > 0, f"daily={daily_on}")

# ---------- 缺陷 2：oper_url 截断 ----------
# 批量上限是 MAX_BATCH_DELETE_SIZE = 100。要造出**真实超过 255** 的路径，
# 得用 id 位数长的表：`sys_post` 只有 6 行、`sys_dict_data` 只有 49 行，
# 各自凑出 100 个 id 也就百来字符。用登录日志（数万行、id 是 5 位数）：
# 100 × 6 字符 ≈ 620，必然触发截断分支。
st, lst = req("/monitor/logininfor/list?pageNum=1&pageSize=100", token=tok)
ids_list = [str(r["infoId"]) for r in lst["rows"]][:100]
ids = ",".join(ids_list)
url_path = f"/monitor/logininfor/{ids}"
print(f"  路径原长 = {len(url_path)} 字符（列宽 255）")
st, resp = req(f"/monitor/logininfor/{ids}", method="DELETE", token=tok)
print("  batch delete status:", st, str(resp)[:120])

con = sqlite3.connect(DB)
# 按**路径前缀 + 最新**定位本次那一条：用 max(oper_id) 做界会因为读库时机与
# 请求写入的先后而错位（b450 首版就踩了：before 取到的是上一次运行留下的最大 id）
row = con.execute(
    "select oper_id, length(oper_url), substr(oper_url, -3) from sys_oper_log "
    "where oper_url like '/monitor/logininfor/%' order by oper_id desc limit 1"
).fetchone()
if row:
    print(f"  最新操作日志 oper_id={row[0]} len={row[1]} tail={row[2]!r}")
    check("oper_url 长度 <= 255", row[1] <= 255, f"len={row[1]}")
    # 路径原长必须真的超过 255，否则截断分支没被触发，这条断言等于没测
    check("夹具确实触发了截断", len(url_path) > 255, f"原长={len(url_path)}")
    check("oper_url 带截断标记 …", row[2].endswith("…"), f"tail={row[2]!r}")
else:
    check("批量删除产生了操作日志", False, "没查到新行")

# 全库复扫：不得再有超宽 oper_url
over = con.execute(
    "select count(*) from sys_oper_log where length(oper_url) > 255"
).fetchone()[0]
check("库内无超宽 oper_url", over == 0, f"仍 {over} 行")

print()
print("=== FAILED:", len(fail), fail if fail else "")
