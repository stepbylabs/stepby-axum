#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b452 复验：写闸 429 必须携带 `Retry-After`。

## 为什么需要它

`with_write_guard` 的 `on_busy` 闭包由**调用方**构造错误，全仓 8 个调用点各写一遍
`ServiceError::new(429, ...)`，没有一处带 `Retry-After`。而前端早已就绪：

- `utils/retryAfter.ts::parseRetryAfterSeconds` 解析该头；
- `composables/useRetryAfterLock` 据此起倒计时闸；
- `common.retryAfterSeconds` 文案「请在 {seconds} 秒后重试」；
- `utils/blobRequest` 的下载失败态也读它。

⇒ 后端不发这个头，用户只看到"请稍后重试"，不知道是 1 秒还是 30 秒，多数人会立刻
重按（再次 429）或直接放弃。单测只能证明 `ServiceError.retry_after` 有值，
证明不了它真的**出现在 HTTP 响应头**上（要穿过 AppError → IntoResponse 两跳）。

## 判据

- 并发触发 429 时响应头含 `Retry-After`；
- 该值必须是正整数且等于该闸的 TTL（`TENANT_DOMAIN_LOCK_TTL_SECS=30`）；
- 429 的业务码与文案与既有契约一致（不因加头而改形状）。

## 用法

    python stepby-axum/scripts/verify_b452_retry_after.py

退出码：0 = 全绿；1 = 有失败项。会真实创建/删除探针域名。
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
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "stepby.db")
TENANT_ID = 2712
PREFIX = "b452ra"
# 与 src/common/write_guard.rs 的 TENANT_DOMAIN_LOCK_TTL_SECS 对齐
EXPECTED_TTL = 30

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
    # HTTP 头名大小写不敏感：统一收敛成小写键再比较。
    # b452 首版直接 `dict(resp.headers).get("Retry-After")` —— urllib 保留服务端原始
    # 大小写（实测 axum 发的是 `retry-after`）⇒ 判据恒假红。这是**判据自身缺陷**，
    # 不是产品缺陷（同 b447「扫描器/探针自身是头号误报源」）。
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), {
                k.lower(): v for k, v in resp.headers.items()
            }
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read() or b"{}")
        except Exception:
            payload = {}
        return e.code, payload, {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:  # noqa: BLE001 - 探针要把网络异常也记成失败项
        return -1, {"msg": str(e)}, {}


def main():
    st, d, _ = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        print(f"FAIL 登录失败 {st} {d}")
        return 1
    tok = d["token"]

    con = sqlite3.connect(DB)
    for (did,) in list(
        con.execute(
            "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE ? AND del_flag<>'2'",
            (PREFIX + "%",),
        )
    ):
        req(f"/system/tenant/domain/{did}", "DELETE", token=tok)

    N = 6
    results = {}
    barrier = threading.Barrier(N)

    def one(i):
        barrier.wait()
        st2, d2, h2 = req(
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
        results[i] = (st2, d2, h2)

    ts = [threading.Thread(target=one, args=(i,)) for i in range(N)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()

    # 429 有两个来源，**必须分开判**（b453 实测：两者会同时出现）：
    #  ① 写闸 `with_write_guard` —— 文案「另一次操作正在进行中」+ Retry-After = 闸 TTL(30)
    #  ② 限流中间件 `rate_limit`   —— 文案「请求过于频繁」+ Retry-After = 按令牌补充速率算出
    #                                的剩余秒数（实测 1~5 秒，与本脚本的 TTL 无关）
    # 首版把两者混成一个集合，多跑几次撞上限流就报「值不等于 30」⇒ 假红。
    # 判据只对**写闸**那批断言 TTL，对限流那批只断言"有头且是正整数"。
    all_429 = [(i, v) for i, v in results.items() if v[0] == 429]

    def is_gate(item) -> bool:
        msg = item[1][1].get("msg") or ""
        return "正在进行" in msg or "另一次操作" in msg

    busy = [it for it in all_429 if is_gate(it)]
    throttled = [it for it in all_429 if not is_gate(it)]
    print(
        f"  {N} 并发：成功 {N - len(all_429)} / 写闸 429 {len(busy)} / 限流 429 {len(throttled)}"
    )
    check("并发确实触发了至少一个 429", bool(all_429), f"429 数 = {len(all_429)}")
    check(
        "其中至少有一个来自写闸（否则本轮测的不是写闸）",
        bool(busy),
        f"写闸 {len(busy)} / 限流 {len(throttled)}",
    )

    # 限流那批也必须带头（同一条契约，只是数值来源不同）
    thr_missing = [i for i, (_, _, h) in throttled if not h.get("retry-after")]
    check("限流 429 也必须带 Retry-After", not thr_missing, f"缺头: {thr_missing}")

    if busy:
        # 逐个检查（不同请求可能一个带一个不带——那才是真缺陷）
        missing = [i for i, (_, _, h) in busy if not h.get("retry-after")]
        check("所有写闸 429 都带 Retry-After", not missing, f"缺头: {missing}")

        vals = {}
        for i, (_, _, h) in busy:
            raw = h.get("retry-after")
            if raw is None:
                continue
            try:
                vals[i] = int(raw)
            except (TypeError, ValueError):
                vals[i] = None
        bad_type = {i: v for i, v in vals.items() if v is None}
        check("Retry-After 必须是整数秒", not bad_type, f"非整数: {bad_type}")
        bad_val = {i: v for i, v in vals.items() if v is not None and v != EXPECTED_TTL}
        check(
            f"Retry-After 必须等于闸 TTL({EXPECTED_TTL})",
            not bad_val,
            f"不符: {bad_val}；全部取值={sorted(set(v for v in vals.values() if v))}",
        )

        # 形状不变：业务码与文案仍是既有契约
        _, d0, _h0 = busy[0][1]
        check("429 业务码保持 429", d0.get("code") == 429, f"实际 {d0.get('code')}")
        check(
            "429 文案保持既有契约（并发冲突）",
            "稍后重试" in (d0.get("msg") or "") or "正在进行" in (d0.get("msg") or ""),
            f"实际 {d0.get('msg')!r}",
        )

    # 清场
    for (did,) in list(
        con.execute(
            "SELECT domain_id FROM sys_tenant_domain WHERE domain LIKE ? AND del_flag<>'2'",
            (PREFIX + "%",),
        )
    ):
        req(f"/system/tenant/domain/{did}", "DELETE", token=tok)

    # b453：**物理清除**探针行。域名删除是软删 + 改名（回收站语义，正确设计），
    # 但验证脚本每跑一次就留一批 `*_deleted_<id>` 垃圾（b451/b452 累计实测 32 行）。
    # 只删本脚本前缀，绝不碰用户或其它用例的数据。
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
