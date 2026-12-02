#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b454 复验：审计链 `verified` 与 `checked` 的语义必须如实。

## 为什么需要它

`verify_chain` 遇首个不匹配**立即短路**（防篡改该有的保守方向：断点之后的数据已不可信）。
而响应里的 `checked` 一直是 `count_chained()`（**全表计数**），VO 注释还写着
「参与校验的链节点数」⇒ 真机 `valid=false` 时界面说"共校验 6201 条"，
实际只验到第 6062 行就停了，其后 475 行**从未被校验**。

这是"失败被报成完备"的典型形态，只能靠真实响应体证伪——单测能证明
`verified` 被赋值，证明不了它在真实链上给出正确的数。

## 判据

- `valid=true` ⇒ `verified == checked`（全部验过，两个数必须相等）；
- `verified <= checked`（永远不能超）；
- `valid=true` ⇒ `brokenAtOperId` 必须为 null；
- 响应里**必须存在** `verified` 字段（缺字段 = 前端展示会变成 undefined）。

## 用法

    python stepby-axum/scripts/verify_b454_chain_verified.py

退出码：0 = 全绿；1 = 有失败项。**只读**，不改任何数据。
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
        with urllib.request.urlopen(r, timeout=120) as resp:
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

    st, payload = req("/monitor/operlog/verify-chain", token=tok)
    check("verify-chain HTTP 200", st == 200, f"实际 {st}")
    vo = payload.get("data") or {}

    # ① 字段存在性：缺 verified ⇒ 前端 `verifiedOfChecked` 会渲染成 "undefined"
    check(
        "响应含 verified 字段",
        "verified" in vo,
        f"实际 keys={sorted(vo.keys())}",
    )
    checked = vo.get("checked")
    verified = vo.get("verified")
    check("checked 是数字", isinstance(checked, int), f"实际 {checked!r}")
    check("verified 是数字", isinstance(verified, int), f"实际 {verified!r}")
    if not isinstance(checked, int) or not isinstance(verified, int):
        print(f"\n=== FAILED: {len(failures)} ===")
        return 1

    print(f"  checked={checked}  verified={verified}  valid={vo.get('valid')}")

    # ② 语义：verified 永远不能超过 checked
    check(
        "verified ≤ checked（不能验出比总数还多）",
        verified <= checked,
        f"{verified} vs {checked}",
    )

    # ③ valid=true ⇒ 两个数必须相等且无断点
    if vo.get("valid") is True:
        check(
            "valid=true ⇒ verified == checked（全部验过）",
            verified == checked,
            f"{verified} vs {checked}",
        )
        check(
            "valid=true ⇒ brokenAtOperId 为 null",
            vo.get("brokenAtOperId") is None,
            f"实际 {vo.get('brokenAtOperId')!r}",
        )
    else:
        # 断链时 verified 必须严格小于 checked（否则"短路"没生效，说明数字在撒谎）
        check(
            "valid=false ⇒ verified < checked（短路后不能报全量）",
            verified < checked,
            f"{verified} vs {checked}",
        )
        check(
            "valid=false ⇒ brokenAtOperId 非 null（要能定位断点）",
            vo.get("brokenAtOperId") is not None,
            f"实际 {vo.get('brokenAtOperId')!r}",
        )

    print(f"\n=== FAILED: {len(failures)} ===")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
