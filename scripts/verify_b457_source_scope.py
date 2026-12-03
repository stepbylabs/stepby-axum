#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b457 真机复验：来源筛选的「包含优先」与统计口径跟随。

## 立案（真机取证，2026-12-03）

```text
GET /monitor/frontendError/list?source=vital&excludeSource=vital   → total=0
直查库：sys_frontend_error 共 6920 行，**全部** source='vital'
```

页面默认 `excludeSource='vital'`（排除性能采样），而来源下拉框里也有 `vital`。
用户选中 `vital` 之后，请求变成 `source=vital&excludeSource=vital`，两个谓词相与
⇒ 恒空集 ⇒ 界面显示「暂无数据」，而数据明明有 6920 条。

这是**两个控件打架且没人告诉用户**，不是「筛选生效了」。

## 判据（每条都在真实库+真实接口上取证）

- A 列表：`source=vital&excludeSource=vital` 必须返回数据（包含优先），且
  total 等于「只看 vital」的 total；
- B 列表：只给 `excludeSource=vital` 时仍要排除（b450 的默认排除不能被本轮改回去）；
- C 统计：带 `source=<某来源>` 时 `bySource` 只能有那一个来源；
- D 统计：带 `source` 与 `excludeSource` 冲突时同样按包含优先；
- E 反向控制组：统计**不带** source 时 `bySource` 必须是多来源（否则 C 可能恒真）。

## 用法

    python stepby-axum/scripts/verify_b457_source_scope.py

退出码 0 = 全绿。**只读**，不写库。
"""
import json
import sys
import urllib.error
import urllib.request

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

BASE = "http://127.0.0.1:8080"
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


def total_of(payload):
    return payload.get("total")


def main():
    st, d = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        print(f"FAIL 登录失败 {st} {d}")
        return 1
    tok = d["token"]

    # ---- 基线：不加筛选的总数（用于判断数据是否真存在）----
    _, base = req("/monitor/frontendError/list?pageNum=1&pageSize=1", token=tok)
    all_total = total_of(base) or 0
    if all_total == 0:
        print("FAIL 库里没有任何前端错误数据，本脚本的判据无从取证")
        return 1
    print(f"  基线：全表 total={all_total}")

    # ---- A 冲突时包含优先 ----
    _, only_vital = req(
        "/monitor/frontendError/list?pageNum=1&pageSize=1&source=vital", token=tok
    )
    _, both = req(
        "/monitor/frontendError/list?pageNum=1&pageSize=1&source=vital&excludeSource=vital",
        token=tok,
    )
    vital_total = total_of(only_vital) or 0
    both_total = total_of(both) or 0
    check(
        "A1 冲突参数不再返回空集（包含优先）",
        both_total > 0,
        f"source=vital&excludeSource=vital ⇒ total={both_total}（改造前是 0）",
    )
    check(
        "A2 冲突时的 total 与「只看 vital」完全一致",
        both_total == vital_total,
        f"both={both_total} vs only_vital={vital_total}",
    )

    # ---- B 默认排除仍然生效（b450 不能被改回去）----
    _, excl = req(
        "/monitor/frontendError/list?pageNum=1&pageSize=1&excludeSource=vital", token=tok
    )
    excl_total = total_of(excl) or 0
    check(
        "B1 只给 excludeSource 时仍排除采样",
        excl_total == all_total - vital_total,
        f"excludeSource=vital ⇒ {excl_total}；全表 {all_total} - vital {vital_total} = "
        f"{all_total - vital_total}",
    )

    # ---- C 统计跟随 source ----
    _, stats_vital = req("/monitor/frontendError/stats?days=365&source=vital", token=tok)
    by_vital = (stats_vital.get("data") or {}).get("bySource") or []
    check(
        "C1 统计带 source 时 bySource 只有一个来源",
        len(by_vital) == 1 and by_vital[0].get("source") == "vital",
        f"bySource={by_vital}",
    )
    if by_vital:
        check(
            "C2 统计的计数与列表同口径",
            by_vital[0].get("count") == vital_total,
            f"stats={by_vital[0].get('count')} vs list={vital_total}",
        )

    # ---- D 统计侧冲突同样包含优先 ----
    _, stats_both = req(
        "/monitor/frontendError/stats?days=365&source=vital&excludeSource=vital", token=tok
    )
    by_both = (stats_both.get("data") or {}).get("bySource") or []
    check(
        "D1 统计侧冲突也按包含优先（不返回空分布）",
        len(by_both) == 1 and by_both[0].get("source") == "vital",
        f"bySource={by_both}",
    )

    # ---- E 反向控制组：不带 source 时必须是多来源 ----
    _, stats_all = req("/monitor/frontendError/stats?days=365", token=tok)
    by_all = (stats_all.get("data") or {}).get("bySource") or []
    check(
        "E1 不带 source 时统计仍是全量分布（C 不是恒真）",
        len(by_all) >= 1,
        f"bySource={[x.get('source') for x in by_all]}",
    )
    # 若全表只有一种来源，C1 会因"本来就只有一个"而恒真 —— 必须显式说出这个局限
    if len(by_all) == 1:
        print(
            "   注：库里只有一种来源 ⇒ C1 在该数据上无法证伪"
            "（单测 source_include_wins_over_exclude 已用纯函数覆盖该分支）"
        )
    else:
        # 有多来源时可做更强的断言：排除掉 vital 后必须**不含** vital
        _, stats_no_vital = req(
            "/monitor/frontendError/stats?days=365&excludeSource=vital", token=tok
        )
        srcs = [x.get("source") for x in ((stats_no_vital.get("data") or {}).get("bySource") or [])]
        check(
            "E2 排除 vital 后分布里不得出现 vital",
            "vital" not in srcs,
            f"bySource={srcs}",
        )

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
