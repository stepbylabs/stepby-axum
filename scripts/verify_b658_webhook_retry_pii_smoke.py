# -*- coding: utf-8 -*-
"""b658 独立运行态探针（仅指向隔离探针库/独立端口，禁止对主库或 8080 执行）。

覆盖：
1. 存量库启动时 ledger 兜底/迁移新列（retry_count/max_retry_count/next_retry_time/
   payload_truncated/dead_letter）与索引；列表 API 透出字段并支持 retryCount 排序；
2. 真实登录事件触发 WebHook 首次 500 落失败行 → 排期 30s → 模拟到期 →
   内置调度任务 webhook_retry_due 自动就地重试成功（同 payload、同签名、不新增日志行）；
3. 截断载荷行人工重试 fail-closed（count=0 不生成子行）；
4. 短信发送失败日志只输出脱敏手机号/邮箱（完整地址不得进入服务日志）。
"""
import datetime
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18088").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
RUN = Path(os.environ.get("STEPBY_B658_PROBE_RUN", r"D:\Projects\stepby\_logs\b658_probe_run"))
DB_PATH = Path(os.environ.get("STEPBY_B658_PROBE_DB", str(RUN / "data" / "b658_probe.db")))
LOG_PATH = Path(os.environ.get("STEPBY_B658_PROBE_LOG", r"D:\Projects\stepby\_logs\b658_probe_stdout.log"))
OUT = os.environ.get("STEPBY_SMOKE_OUT", r"D:\Projects\stepby\_logs\b658_smoke.json")

HOOK_PORT = 18089
HOOK_ID = 6580001
TRUNC_LOG_ID = 6580099
RAW_PHONE = "13812345678"
MASK_PHONE = "138****5678"
RAW_EMAIL = "alice@example.com"
MASK_EMAIL = "a***@example.com"

checks = []
hits = []
hits_lock = threading.Lock()


def req(method, path, token=None, data=None, timeout=50):
    payload = None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        payload = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(BASE + path, data=payload, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            try:
                return resp.status, json.loads(raw.decode("utf-8"))
            except Exception:
                return resp.status, {"_raw": raw[:300].decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw.decode("utf-8"))
        except Exception:
            return e.code, {"_raw": raw[:300].decode("utf-8", "replace")}


def check(name, cond, detail=""):
    checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:700]})
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    return bool(cond)


def is_ok(st, b):
    return st == 200 and isinstance(b, dict) and b.get("code") == 200


def db_rows(sql, params=()):
    c = sqlite3.connect(str(DB_PATH), timeout=15)
    try:
        return c.execute(sql, params).fetchall()
    finally:
        c.close()


def wait_for(fn, timeout=15.0, interval=0.5):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:
            last = f"err:{e}"
        time.sleep(interval)
    return None


class HookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        with hits_lock:
            hits.append({
                "path": self.path,
                "signature": self.headers.get("X-Webhook-Signature", ""),
                "body": body.decode("utf-8", "replace"),
            })
            attempt = len(hits)
        code = 500 if attempt == 1 else 200
        resp = b"b658-fail" if code == 500 else b"b658-ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", HOOK_PORT), HookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 1) 启动后 schema 新列 + 索引（存量库由 ledger 兜底）
        cols = {r[1] for r in db_rows("PRAGMA table_info(sys_web_hook_log)")}
        need = {"retry_count", "max_retry_count", "next_retry_time", "payload_truncated", "dead_letter"}
        check("b658_runtime_schema_columns", need.issubset(cols), f"cols={sorted(cols)}")
        idxs = {r[1] for r in db_rows("PRAGMA index_list(sys_web_hook_log)")}
        check("b658_runtime_retry_index", "idx_webhook_log_retry_due" in idxs, f"idxs={sorted(idxs)}")

        st, health = req("GET", "/health")
        check("b658_health_ok", st == 200, f"http={st}")

        # 2) 登录触发 login.success 事件 -> 首次投递 500 落失败行并排期
        st, b = req("POST", "/login", data={"username": ADMIN_USER, "password": ADMIN_PASSWORD})
        token = b.get("token") if isinstance(b, dict) else None
        check("b658_admin_login_ok", is_ok(st, b) and bool(token), f"http={st} code={b.get('code') if isinstance(b, dict) else b}")

        row = wait_for(lambda: db_rows(
            "SELECT id, status, retry_count, max_retry_count, next_retry_time, dead_letter, "
            "payload_truncated, source FROM sys_web_hook_log WHERE hook_id=? AND status='1' ORDER BY id DESC LIMIT 1",
            (HOOK_ID,)), timeout=15)
        check("b658_first_delivery_failed_row", bool(row) and row[0][1] == "1", f"row={row}")
        if not row:
            raise RuntimeError("首次投递失败日志未生成，无法继续自动重试验证")
        log_id, _, retry_count, max_retry, next_retry, dead, truncated, source = row[0]
        check("b658_first_delivery_retry_meta",
              retry_count == 0 and max_retry == 3 and bool(next_retry) and dead == 0 and truncated == 0,
              f"row={row[0]}")
        check("b658_first_delivery_real_hit",
              bool(wait_for(lambda: len(hits) >= 1, 5)),
              f"hits={len(hits)}")
        check("b658_first_delivery_signature",
              bool(hits) and hits[0]["signature"].lower().startswith("sha256="),
              f"sig={hits[0]['signature'] if hits else ''}")

        # 3) 把排期改到过去，等待内置调度任务（每分钟 tick）真实自动重试成功
        past = (datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
        c = sqlite3.connect(str(DB_PATH), timeout=15)
        c.execute("UPDATE sys_web_hook_log SET next_retry_time=? WHERE id=?", (past, log_id))
        c.commit()
        c.close()
        done = wait_for(lambda: db_rows(
            "SELECT status, retry_count, next_retry_time, dead_letter, status_code "
            "FROM sys_web_hook_log WHERE id=?", (log_id,))[0]
            if db_rows("SELECT status FROM sys_web_hook_log WHERE id=?", (log_id,))[0][0] == "0" else None,
            timeout=95.0, interval=1.0)
        check("b658_scheduler_auto_retry_succeeded", done is not None,
              f"final={db_rows('SELECT status,retry_count,next_retry_time,dead_letter,status_code,error_msg FROM sys_web_hook_log WHERE id=?', (log_id,))}")
        if done:
            st0, rc, nrt, dl, code = done
            check("b658_auto_retry_row_updated", st0 == "0" and rc == 1 and nrt is None and dl == 0 and code == 200,
                  f"row={done}")
        check("b658_auto_retry_real_second_hit", len(hits) >= 2, f"hits={len(hits)}")
        if len(hits) >= 2:
            check("b658_auto_retry_same_payload", hits[1]["body"] == hits[0]["body"],
                  f"first_len={len(hits[0]['body'])} second_len={len(hits[1]['body'])}")
            check("b658_auto_retry_signature_recomputed",
                  hits[1]["signature"].lower().startswith("sha256="), f"sig={hits[1]['signature']}")
        rows = db_rows("SELECT COUNT(*) FROM sys_web_hook_log WHERE hook_id=?", (HOOK_ID,))[0][0]
        check("b658_auto_retry_updates_same_row", rows == 1, f"count={rows}")

        # 4) 列表 API 字段与排序
        st, lb = req("GET", f"/monitor/webHook/log/list?pageNum=1&pageSize=10&hookId={HOOK_ID}"
                            "&orderByColumn=retryCount&isAsc=desc", token)
        rows_api = ((lb or {}).get("rows") or []) if isinstance(lb, dict) else []
        first = rows_api[0] if rows_api else {}
        check("b658_list_api_ok", is_ok(st, lb), f"http={st} code={lb.get('code') if isinstance(lb, dict) else lb}")
        check("b658_list_api_retry_fields",
              first.get("retryCount") == 1 and first.get("maxRetryCount") == 3 and
              first.get("nextRetryTime") is None and first.get("deadLetter") is False and
              first.get("payloadTruncated") is False,
              f"row={first}")

        # 5) 截断载荷行：人工重试 fail-closed
        c = sqlite3.connect(str(DB_PATH), timeout=15)
        c.execute("DELETE FROM sys_web_hook_log WHERE id=?", (TRUNC_LOG_ID,))
        c.execute(
            "INSERT INTO sys_web_hook_log (tenant_id, id, hook_id, hook_name, event_type, target_url, payload, "
            "status, status_code, response, error_msg, cost_ms, source, create_time, retry_count, max_retry_count, "
            "next_retry_time, payload_truncated, dead_letter) VALUES "
            "(0, ?, ?, 'b658-hook', 'login.success', 'http://127.0.0.1:18089/b658/hook', '{\"x\":1', "
            "'1', 500, NULL, 'truncated-seed', 1, 'dispatch', '2026-12-20 00:00:00', 0, 3, NULL, 1, 1)",
            (TRUNC_LOG_ID, HOOK_ID),
        )
        c.commit()
        c.close()
        st, rb = req("POST", f"/monitor/webHook/log/{TRUNC_LOG_ID}/retry", token)
        cnt = ((rb.get("data") or {}).get("count") if isinstance(rb, dict) else None)
        check("b658_truncated_manual_retry_rejected", is_ok(st, rb) and cnt == 0, f"http={st} body={rb}")
        child = db_rows("SELECT COUNT(*) FROM sys_web_hook_log WHERE hook_id=? AND id<>? AND id<>?",
                        (HOOK_ID, log_id, TRUNC_LOG_ID))[0][0]
        check("b658_truncated_no_child_log", child == 0, f"child={child}")
        c = sqlite3.connect(str(DB_PATH), timeout=15)
        c.execute("DELETE FROM sys_web_hook_log WHERE id=?", (TRUNC_LOG_ID,))
        c.commit()
        c.close()

        # 6) 通知发送失败日志 PII 脱敏（手机号 + 邮箱）
        for addr in (RAW_PHONE, RAW_EMAIL):
            st, sb = req("POST", "/system/msg/send", token, {
                "templateCode": "b658_tpl",
                "channelCode": "b658_sms",
                "toAddr": addr,
                "params": {"code": "B658"},
            })
            check(f"b658_msg_send_{addr.split('@')[0][:3]}_envelope",
                  is_ok(st, sb), f"http={st} code={sb.get('code') if isinstance(sb, dict) else sb}")
        log_ok = wait_for(lambda: LOG_PATH.exists() and MASK_PHONE in LOG_PATH.read_text(encoding="utf-8", errors="replace")
                          and MASK_EMAIL in LOG_PATH.read_text(encoding="utf-8", errors="replace"), timeout=10)
        text = LOG_PATH.read_text(encoding="utf-8", errors="replace") if LOG_PATH.exists() else ""
        check("b658_log_masked_phone_present", MASK_PHONE in text, "expected masked phone in service log")
        check("b658_log_masked_email_present", MASK_EMAIL in text, "expected masked email in service log")
        check("b658_log_raw_phone_absent", RAW_PHONE not in text, "raw phone leaked into service log")
        check("b658_log_raw_email_absent", RAW_EMAIL not in text, "raw email leaked into service log")
        _ = log_ok

        # 恢复种子行不影响隔离库后续复用
    finally:
        srv.shutdown()
        srv.server_close()
        summary = {"passed": sum(1 for x in checks if x["ok"]), "total": len(checks), "checks": checks}
        Path(OUT).write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"B658_SMOKE {summary['passed']}/{summary['total']}")
        if summary["passed"] != summary["total"]:
            sys.exit(1)


if __name__ == "__main__":
    main()