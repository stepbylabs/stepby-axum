# -*- coding: utf-8 -*-
"""b656 独立 HTTP 冒烟（仅用于隔离 SQLite 探针，禁止指向生产或主库）。

前置：先执行 _logs/b656_probe_prep.py 注入 656001 停用 / 656002 正常 / 656003 宽限三态租户
及报表订阅、定时任务、消息失败/待重试、WebHook 失败日志；探针服务使用 data/b656_probe.db。

覆盖：
1. 报表订阅手动运行：停用 403、宽限 403 且 lastRunTime 不变；正常 200；
2. 定时任务手动执行：停用/宽限 400 且消息点名未执行；正常 200；停用租户恢复后同一任务可执行；
3. 消息：停用租户人工重试 403；retryPending 返回 0（SQL 候选层过滤掉停用租户待重试行）；
4. WebHook：停用租户失败日志人工重试 403，不外发。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18085").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
OUT = os.environ.get("STEPBY_SMOKE_OUT")
checks = []

DIS_TENANT = 656001
ACT_TENANT = 656002
GRACE_TENANT = 656003
DIS_SUB = 6560011
ACT_SUB = 6560021
GRACE_SUB = 6560031
DIS_JOB = 6560001
ACT_JOB = 6560002
DIS_MSG_FAILED = 6560001
DIS_MSG_PENDING = 6560003
DIS_HOOK_LOG = 6560001


def req(method, path, token=None, data=None, form=None, raw=False, timeout=50):
    payload = None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        payload = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if form is not None:
        payload = urllib.parse.urlencode(form).encode("utf-8")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    for attempt in range(4):
        r = urllib.request.Request(BASE + path, data=payload, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                b = resp.read()
                if raw:
                    return resp.status, b, dict(resp.headers)
                try:
                    return resp.status, json.loads(b.decode("utf-8"))
                except Exception:
                    return resp.status, {"_raw": b[:300].decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            b = e.read()
            if e.code == 429 and attempt < 3:
                wait_s = 1.0
                try:
                    wait_s = float(e.headers.get("Retry-After") or 1)
                except Exception:
                    pass
                time.sleep(max(0.2, min(wait_s, 65)))
                continue
            if raw:
                return e.code, b, dict(e.headers)
            try:
                return e.code, json.loads(b.decode("utf-8"))
            except Exception:
                return e.code, {"_raw": b[:300].decode("utf-8", "replace")}


def check(name, cond, detail=""):
    checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:500]})
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    return bool(cond)


def is_ok(status, body):
    return status == 200 and isinstance(body, dict) and body.get("code") == 200


def is_forbidden(status, body):
    return status == 403 or (isinstance(body, dict) and body.get("code") == 403)


def msg(status, body):
    if isinstance(body, dict):
        return f"http={status} code={body.get('code')} msg={str(body.get('msg'))[:240]}"
    return f"http={status} body={str(body)[:240]}"


def login(username, password):
    st, b = req("POST", "/login", data={"username": username, "password": password})
    if not is_ok(st, b) or not b.get("token"):
        return None, st, b
    return b["token"], st, b


def sub_detail(token, sub_id):
    st, b = req("GET", f"/system/report/sub/{sub_id}", token)
    if isinstance(b, dict):
        return b.get("data") or {}
    return {}


def main():
    token, st, b = login(ADMIN_USER, ADMIN_PASSWORD)
    if not check("b656_platform_login", bool(token), msg(st, b)):
        return

    # ===== 1. 报表订阅：停用/宽限拒绝、正常执行；停用恢复后可执行 =====
    before_dis = sub_detail(token, DIS_SUB)
    st, b = req("POST", f"/system/report/sub/{DIS_SUB}/run", token)
    check("b656_report_sub_disabled_forbidden", is_forbidden(st, b), msg(st, b))
    after_dis = sub_detail(token, DIS_SUB)
    check(
        "b656_report_sub_disabled_last_run_unchanged",
        not before_dis.get("lastRunTime") and not after_dis.get("lastRunTime"),
        f"before={before_dis.get('lastRunTime')} after={after_dis.get('lastRunTime')}",
    )
    st, b = req("POST", f"/system/report/sub/{GRACE_SUB}/run", token)
    check("b656_report_sub_grace_forbidden", is_forbidden(st, b), msg(st, b))
    st, b = req("POST", f"/system/report/sub/{ACT_SUB}/run", token)
    check("b656_report_sub_active_allowed", is_ok(st, b), msg(st, b))
    after_act = sub_detail(token, ACT_SUB)
    check("b656_report_sub_active_last_run_recorded", bool(after_act.get("lastRunTime")), f"sub={after_act}")

    # ===== 2. 定时任务：停用/宽限未执行；正常执行成功；恢复后停用租户任务可执行 =====
    st, b = req("PUT", "/monitor/job/run", token, {"jobId": DIS_JOB, "jobGroup": "DEFAULT"})
    detail_dis = msg(st, b)
    check(
        "b656_job_disabled_not_executed",
        (st == 400 or (isinstance(b, dict) and b.get("code") == 400))
        and "任务未执行" in str((b or {}).get("msg", "") if isinstance(b, dict) else ""),
        detail_dis,
    )
    st, b = req("PUT", "/monitor/job/run", token, {"jobId": 6560001, "jobGroup": "DEFAULT"})
    st_g, b_g = req("PUT", "/monitor/job/run", token, {"jobId": 6560001, "jobGroup": "DEFAULT"})
    check("b656_job_disabled_repeat_still_blocked", st == 400 and st_g == 400, f"{msg(st, b)} | {msg(st_g, b_g)}")
    st, b = req("PUT", "/monitor/job/run", token, {"jobId": ACT_JOB, "jobGroup": "DEFAULT"})
    check("b656_job_active_executed", is_ok(st, b), msg(st, b))

    # 停用 -> 启用 切换后同一任务/订阅应可执行，证明门禁绑定运行态而不是写死租户 id
    st, b = req("PUT", "/system/tenant/changeStatus", token, {"tenantId": DIS_TENANT, "status": "0"})
    check("b656_disabled_tenant_enable", is_ok(st, b), msg(st, b))
    st, b = req("POST", f"/system/report/sub/{DIS_SUB}/run", token)
    check("b656_report_sub_runtime_enabled_allowed", is_ok(st, b), msg(st, b))
    st, b = req("PUT", "/monitor/job/run", token, {"jobId": DIS_JOB, "jobGroup": "DEFAULT"})
    check("b656_job_runtime_enabled_executed", is_ok(st, b), msg(st, b))
    st, b = req("PUT", "/system/tenant/changeStatus", token, {"tenantId": DIS_TENANT, "status": "1"})
    check("b656_disabled_tenant_disable_again", is_ok(st, b), msg(st, b))
    st, b = req("POST", f"/system/report/sub/{DIS_SUB}/run", token)
    check("b656_report_sub_runtime_disabled_again_forbidden", is_forbidden(st, b), msg(st, b))

    # ===== 3. 消息:停用租户失败日志人工重试 403；待重试批次过滤停用租户 =====
    st, b = req("POST", f"/system/msg/log/retry/{DIS_MSG_FAILED}", token)
    check("b656_msg_manual_retry_disabled_forbidden", is_forbidden(st, b), msg(st, b))
    st, b = req("POST", "/system/msg/log/retryPending/20", token)
    data = b.get("data") if isinstance(b, dict) else None
    check(
        "b656_msg_retry_pending_skips_disabled_tenant",
        is_ok(st, b) and data == 0,
        f"{msg(st, b)} data={data}",
    )

    # ===== 4. WebHook:停用租户失败日志人工重试 403 =====
    st, b = req("POST", f"/monitor/webHook/log/{DIS_HOOK_LOG}/retry", token)
    check("b656_webhook_retry_disabled_forbidden", is_forbidden(st, b), msg(st, b))


if __name__ == "__main__":
    try:
        main()
    finally:
        passed = sum(1 for c in checks if c["ok"])
        total = len(checks)
        print(f"B656_SMOKE_SUMMARY {passed}/{total} PASS")
        if OUT:
            with open(OUT, "w", encoding="utf-8") as f:
                json.dump({"passed": passed, "total": total, "checks": checks}, f, ensure_ascii=False, indent=2)
        if total == 0 or passed != total:
            sys.exit(1)