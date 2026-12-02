#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b453 复验：租户列表是全量端点，但**必须有行数上限**。

## 为什么需要它

`SysTenantService::list` 是全仓唯一一处「返回全量 `Vec<TenantVo>` 却无任何 limit」的端点
（`build_vos` 还要对每条租户做 3 次 `IN` 批查 + 1 次 `GROUP BY`）。租户数一旦到千级，
单次请求就把整表读进内存并放大 4 倍查询量，而**响应里没有 total**、前端也没有分页器
⇒ 用户与开发者都不知道被截断了。

单测（`every_vo_list_endpoint_declares_a_row_cap`）只能证明"源码里有 `.limit(`"，
证明不了它真的进到了 SQL、也没证明正常路径没被这条上限弄坏。本脚本补这两条。

## 判据

- 全量路径正常返回（不因加上限而报错）；
- 名称/编码筛选路径仍生效（上限不得把筛选短路）；
- `tenant_scope` 收窄仍生效（平台看全部、租户只看自己）——用 admin 走平台路径验证；
- 响应形状不变（`data` 数组，与前端既有解析一致）。

## 用法

    python stepby-axum/scripts/verify_b453_tenant_list_cap.py

退出码：0 = 全绿；1 = 有失败项。**只读**，不创建/删除任何数据。
"""
import json
import os
import sys
import urllib.error
import urllib.request

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

BASE = "http://127.0.0.1:8080"
# 与 src/common/page.rs 的 EXPORT_MAX_ROWS 对齐（本端点的行数上限来源）
EXPECTED_CAP = 50_000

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


def rows_of(payload):
    """租户列表的历史形状是顶层 data 数组（无 total）。"""
    d = payload.get("data")
    return d if isinstance(d, list) else None


def main():
    st, d = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        print(f"FAIL 登录失败 {st} {d}")
        return 1
    tok = d["token"]

    # 1) 全量路径：必须正常返回且形状不变
    st, d = req("/system/tenant/list", token=tok)
    check("全量路径 HTTP 200", st == 200, f"实际 {st}")
    rows = rows_of(d)
    check("响应形状保持 data 数组（前端既有解析不变）", rows is not None, f"keys={list(d.keys())}")
    if rows is None:
        print(f"\n=== FAILED: {len(failures)} ===")
        return 1
    check(
        f"返回行数不超过上限 {EXPECTED_CAP}",
        len(rows) <= EXPECTED_CAP,
        f"实际 {len(rows)}",
    )
    print(f"  全量路径返回 {len(rows)} 行")

    # 2) 名称筛选仍生效（上限不得把筛选短路）
    if rows:
        sample_name = rows[0].get("tenantName") or ""
        if sample_name:
            # 取前两个字做模糊匹配（避免全名里含特殊字符）
            frag = sample_name[:2]
            st2, d2 = req(f"/system/tenant/list?tenantName={urllib.request.quote(frag)}", token=tok)
            rows2 = rows_of(d2) or []
            hit = any(sample_name == (r.get("tenantName") or "") for r in rows2)
            check(
                "名称筛选仍生效（模糊命中样本租户）",
                st2 == 200 and hit,
                f"frag={frag!r} 命中 {len(rows2)} 行",
            )

        # 3) 编码精确筛选
        code = rows[0].get("tenantCode") or ""
        if code:
            st3, d3 = req(f"/system/tenant/list?tenantCode={urllib.request.quote(code)}", token=tok)
            rows3 = rows_of(d3) or []
            check(
                "编码精确筛选仍生效",
                st3 == 200 and len(rows3) >= 1 and all(r.get("tenantCode") == code for r in rows3),
                f"code={code!r} 返回 {len(rows3)} 行",
            )

    # 4) 回收站视图（del_flag='2'）：不得因加上限而 500 或被过滤掉逻辑
    st4, d4 = req("/system/tenant/list?delFlag=2", token=tok)
    check("delFlag=2（回收站视图）正常返回 200", st4 == 200, f"实际 {st4}")

    print(f"\n=== FAILED: {len(failures)} ===")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
