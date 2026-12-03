#!/usr/bin/env python3
"""b458 真机验证：`nextValidTime` 与 `schedulerTimezone` 必须成对下发。

立的案：`/monitor/job/list` 的同一行里，`createTime` 是 UTC 时刻（`…T…Z`）、
`nextValidTime` 是 `[scheduler].timezone` 的墙钟串（`2026-12-04 03:00:00`）。
前端 `parseTime` 对两者走**不同分支**，所以墙钟串必须自带时区名，
否则跨时区部署时静默偏 8 小时。

判据：
- A1 列表每个 job 都必须有 `schedulerTimezone`（非空）
- A2 有 `nextValidTime` 时，它必须是**墙钟形态**（空格分隔、无 T/Z）
      ——若某天它被改成 ISO+Z，前端按墙钟解释就会反向偏移
- A3 `schedulerTimezone` 必须等于配置的 `[scheduler].timezone`
- A4 `createTime` 仍是 ISO+Z（两种形态**并存**是本案的前提，不是 bug）
- A5 详情接口同样下发（列表与详情是两个 handler，容易只改一处）
"""
import json
import re
import sys
import urllib.error
import urllib.request

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BASE = "http://127.0.0.1:8080"
SPACE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


def main():
    body = json.dumps({"username": "admin", "password": "admin123"}).encode()
    r = urllib.request.Request(BASE + "/login", data=body, method="POST")
    r.add_header("Content-Type", "application/json")
    token = json.loads(urllib.request.urlopen(r, timeout=25).read())["token"]

    def get(path):
        q = urllib.request.Request(BASE + path)
        q.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(q, timeout=25) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, {}

    results = []

    st, d = get("/monitor/job/list?pageNum=1&pageSize=10")
    rows = d.get("rows") or []
    if not rows:
        print("FAIL 任务列表为空，无法验证")
        return 1

    timezones = set()
    for row in rows:
        jid = row.get("jobId")
        tzname = row.get("schedulerTimezone")
        nvt = row.get("nextValidTime")
        ct = row.get("createTime")
        if not tzname:
            results.append(("FAIL", f"A1 job#{jid}", "缺少 schedulerTimezone（前端无法解释墙钟）"))
        else:
            timezones.add(tzname)
        if nvt is not None:
            if not SPACE.match(nvt):
                results.append(
                    ("FAIL", f"A2 job#{jid}", f"nextValidTime 不是墙钟形态: {nvt!r}（应为 'YYYY-MM-DD HH:MM:SS'）")
                )
        if ct is not None and not ISO_Z.match(ct):
            results.append(("WARN", f"A4 job#{jid}", f"createTime 不是 ISO+Z: {ct!r}"))

    # A3：时区名必须与配置一致（本机 config.toml 是 Asia/Shanghai）
    if len(timezones) != 1:
        results.append(("FAIL", "A3 同源", f"同一列表里出现了多个时区名: {sorted(timezones)}"))
    elif timezones != {"Asia/Shanghai"}:
        results.append(
            ("WARN", "A3 同源", f"schedulerTimezone={sorted(timezones)}（本机 config.toml 期望 Asia/Shanghai）")
        )

    # A5：详情接口
    jid = rows[0].get("jobId")
    st2, d2 = get(f"/monitor/job/{jid}")
    detail = d2.get("data") or d2
    if isinstance(detail, dict):
        if not detail.get("schedulerTimezone"):
            results.append(("FAIL", "A5 详情", f"详情接口未下发 schedulerTimezone（jobId={jid}）"))
        else:
            results.append(("OK", "A5 详情", f"schedulerTimezone={detail.get('schedulerTimezone')}"))

    # 汇总
    print(f"{'判定':<6}{'项':<18}说明")
    for v, n, note in results:
        print(f"{v:<6}{n:<18}{note}")
    print()
    print("样例行：")
    for row in rows[:2]:
        print(
            f"  job#{row.get('jobId')} createTime={row.get('createTime')!r} "
            f"nextValidTime={row.get('nextValidTime')!r} tz={row.get('schedulerTimezone')!r}"
        )
    print()
    fails = [x for x in results if x[0] == "FAIL"]
    warns = [x for x in results if x[0] == "WARN"]
    if fails:
        print(f"=== {len(fails)} 项 FAIL ===")
        for v, n, note in fails:
            print(f"  - {n}: {note}")
        return 1
    if warns:
        print(f"=== {len(warns)} 项 WARN ===")
        for v, n, note in warns:
            print(f"  - {n}: {note}")
    print("=== 时区名与墙钟成对下发，形态符合契约 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
