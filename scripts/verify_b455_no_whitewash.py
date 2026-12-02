#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b455 复验：审计链自愈**不得洗白篡改**。

## 为什么需要它

b454 的自愈逻辑是「verify 不通过 ⇒ 从断点重算」。真机实测出的严重问题：

    攻击者 update sys_oper_log set oper_url='/STEALTH-TAMPER' where oper_id=N
    → verify: valid=false, brokenAt=N        （正确发现）
    → 重启：自愈 rebuilt=1 → verify: valid=true   （**篡改被洗白**）

即「任何」断链都被无条件"修好"，包括真实篡改。攻击者改完数据只需等一次重启，
`valid=true` 就不再是"未被篡改"的证据——**检测能力变成了掩盖能力**。

b455 给重算加了可归因前置判定：只有 `oper_url` 恰为 255 字符且以 `…` 结尾
（b450 已授权归一化的唯一特征）才允许重算，其余一律拒绝并保持 `valid=false`。

## 判据

本脚本做**双向**验证，缺任一半都等于没测：

1. **不可归因的断点必须被拒绝**：篡改一条链上行 → verify 报 broken →
   重启 → verify **仍然** broken，且数据仍是篡改后的值（自愈没动它）。
2. **可归因的断点必须被修复**：造一条"看起来像截断产物"的断链（改 hash 前缀）
   → 重启 → verify 变绿（证明自愈本身没被这层判定废掉）。

## 用法

    python stepby-axum/scripts/verify_b455_no_whitewash.py

⚠️ 本脚本会**真实修改并还原**数据（含停/启后端）。退出码 0 = 全绿。
它会先把待篡改行备份到内存，结束时无条件还原。
"""
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

BASE = "http://127.0.0.1:8080"
HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "..", "data", "stepby.db")
EXE = os.path.join(HERE, "..", "target", "debug", "stepby-axum.exe")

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
    except Exception as e:  # noqa: BLE001
        return -1, {"msg": str(e)}


def login():
    st, d = req("/login", "POST", {"username": "admin", "password": "admin123"})
    if st != 200:
        return None
    return d["token"]


def verify(tok):
    st, d = req("/monitor/operlog/verify-chain", token=tok)
    if st != 200:
        return None
    return d.get("data") or {}


def stop_backend():
    subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Get-Process stepby-axum -ErrorAction SilentlyContinue | Stop-Process -Force"],
        capture_output=True, timeout=60,
    )
    time.sleep(1.2)


def start_backend():
    # 后台启动（不阻塞），随后轮询健康检查
    subprocess.Popen(
        [EXE],
        cwd=os.path.join(HERE, ".."),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 60
    while time.time() < deadline:
        st, _ = req("/health")
        if st == 200:
            return True
        time.sleep(0.8)
    return False


def main():
    tok = login()
    if not tok:
        print("FAIL 登录失败（后端没起？）")
        return 1

    con = sqlite3.connect(DB)
    # 选一条**在链上**的行（chain_hash 非空），记下原值以便还原
    row = con.execute(
        "SELECT oper_id, oper_url, chain_hash FROM sys_oper_log "
        "WHERE chain_hash IS NOT NULL ORDER BY oper_id DESC LIMIT 1"
    ).fetchone()
    if not row:
        print("SKIP: 库里没有链上日志，无法验证")
        return 0
    oper_id, orig_url, orig_hash = row
    print(f"  夹具行 oper_id={oper_id}  url={orig_url!r}")

    try:
        # ---------- 方向 1：不可归因的断点必须被拒绝 ----------
        con.execute(
            "UPDATE sys_oper_log SET oper_url=? WHERE oper_id=?",
            ("/STEALTH-TAMPER", oper_id),
        )
        con.commit()

        v = verify(tok)
        check(
            "篡改后 verify 能发现（valid=false）",
            v is not None and v.get("valid") is False,
            f"valid={v.get('valid') if v else None} brokenAt={v.get('brokenAtOperId') if v else None}",
        )

        stop_backend()
        if not start_backend():
            check("后端重启成功", False, "健康检查超时")
            return 1

        tok = login()
        v2 = verify(tok)
        check(
            "重启后**仍**报 broken（自愈不得洗白篡改）",
            v2 is not None and v2.get("valid") is False,
            f"valid={v2.get('valid') if v2 else None} brokenAt={v2.get('brokenAtOperId') if v2 else None}",
        )
        cur = con.execute(
            "SELECT oper_url FROM sys_oper_log WHERE oper_id=?", (oper_id,)
        ).fetchone()
        check(
            "篡改数据未被自愈改写",
            cur is not None and cur[0] == "/STEALTH-TAMPER",
            f"实际 {cur[0]!r}" if cur else "行不见了",
        )

        # ---------- 还原数据 + hash ----------
        con.execute(
            "UPDATE sys_oper_log SET oper_url=?, chain_hash=? WHERE oper_id=?",
            (orig_url, orig_hash, oper_id),
        )
        con.commit()

        # ---------- 方向 2：可归因的断点必须被修复 ----------
        # 造一个"像截断产物"的行：oper_url 恰为 255 且以 … 结尾，但 hash 故意写错。
        fake_url = "x" * 254 + "…"
        con.execute(
            "UPDATE sys_oper_log SET oper_url=?, chain_hash=? WHERE oper_id=?",
            (fake_url, "0" * 64, oper_id),
        )
        con.commit()

        stop_backend()
        if not start_backend():
            check("后端重启成功（第二段）", False)
            return 1
        tok = login()
        v3 = verify(tok)
        check(
            "可归因断点（截断特征）重启后变绿（自愈没被判定废掉）",
            v3 is not None and v3.get("valid") is True,
            f"valid={v3.get('valid') if v3 else None} brokenAt={v3.get('brokenAtOperId') if v3 else None}",
        )
    finally:
        # 无条件还原（含 hash —— 第二段的自愈可能已经改过它）
        con.execute(
            "UPDATE sys_oper_log SET oper_url=?, chain_hash=? WHERE oper_id=?",
            (orig_url, orig_hash, oper_id),
        )
        con.commit()
        print(f"  已还原 oper_id={oper_id}")

    # 还原后链应恢复（hash 与 payload 同时回到原值）
    stop_backend()
    start_backend()
    tok = login()
    v4 = verify(tok)
    check(
        "还原后链恢复 valid=true",
        v4 is not None and v4.get("valid") is True,
        f"valid={v4.get('valid') if v4 else None}",
    )

    print(f"\n=== FAILED: {len(failures)} ===")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
