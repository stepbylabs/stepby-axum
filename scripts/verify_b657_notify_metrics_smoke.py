# -*- coding: utf-8 -*-
"""b657 独立 HTTP 冒烟（仅用于隔离探针库，禁止指向生产或主库）。

前置：_logs/b657_probe_prep.py 已准备 _logs/b657_probe_run（独立 config/data/certs），
探针服务从该目录启动在 18086（禁用验证码，SMTP=127.0.0.1:18026 隐式 TLS，custom_ca）。

覆盖：
1. 租户门禁脱敏指标：报表订阅/任务/消息/WebHook 的拒绝与跳过后，
   /metrics 出现 stepby_tenant_runtime_gate_decisions_total{channel,decision,reason} 且不含租户 id/邮箱；
2. WebHook 本地收件桩：真实重试投递、HMAC 签名与事件头校验；首次 500 落失败行，二次 200 落成功行；
3. SMTP 本地 TLS 收件桩：真实 /system/msg/send 送达并解析主题/正文；RCPT 550 失败后人工重试
   在 max_retry_count 边界从 status=2 转终态 1；
4. 出站指标：mail/webhook 的成功与失败计数真实累加。
"""
import email
import email.header
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import ssl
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

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18086").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
RUN = Path(os.environ.get("STEPBY_B657_PROBE_RUN", r"D:\Projects\stepby\_logs\b657_probe_run"))
DB_PATH = RUN / "data" / "b657_probe.db"
CERT = RUN / "certs" / "server.crt"
KEY = RUN / "certs" / "server.key"
OUT = os.environ.get("STEPBY_SMOKE_OUT")
checks = []

WEBHOOK_PORT = 18087
SMTP_PORT = 18026
WEBHOOK_SECRET = "b657-secret"
DIS_TENANT = 657001
ACT_TENANT = 657002
GRACE_TENANT = 657003
DIS_SUB = 6570011
ACT_SUB = 6570021
GRACE_SUB = 6570031
DIS_JOB = 6570001
ACT_JOB = 6570002
DIS_MSG_FAILED = 6570001
DIS_MSG_PENDING = 6570003
DIS_HOOK_LOG = 6570001
ACT_HOOK = 6570001
ACT_HOOK_LOG = 6570002

webhook_hits = []
webhook_lock = threading.Lock()
smtp_messages = []
smtp_rcpts = []
smtp_lock = threading.Lock()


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
    checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:600]})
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


def db_rows(sql, params=()):
    c = sqlite3.connect(str(DB_PATH), timeout=10)
    try:
        return c.execute(sql, params).fetchall()
    finally:
        c.close()


def latest_hook_log():
    rows = db_rows(
        "SELECT id, status, status_code, error_msg, source FROM sys_web_hook_log "
        "WHERE hook_id=? ORDER BY id DESC LIMIT 1",
        (ACT_HOOK,),
    )
    return rows[0] if rows else None


class WebhookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        with webhook_lock:
            webhook_hits.append({
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("utf-8", "replace"),
                "body_bytes": body,
            })
            attempt = len(webhook_hits)
        # 第一次 500（验证失败边界），第二次起 200（验证重试成功）
        code = 500 if attempt == 1 else 200
        resp = b"b657-fail" if code == 500 else b"b657-ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def start_webhook_stub():
    srv = ThreadingHTTPServer(("127.0.0.1", WEBHOOK_PORT), WebhookHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def smtp_handle(conn):
    f = conn.makefile("rwb", buffering=0)

    def send(line):
        f.write(line)

    send(b"220 localhost ESMTP b657-stub\r\n")
    rcpt_rejected = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            with smtp_lock:
                smtp_rcpts.append(cmd)
            if up.startswith("EHLO") or up.startswith("HELO"):
                send(b"250-localhost\r\n250 OK\r\n")
            elif up.startswith("MAIL FROM"):
                send(b"250 OK\r\n")
            elif up.startswith("RCPT TO"):
                if "fail@" in cmd.lower():
                    rcpt_rejected = True
                    send(b"550 5.1.1 mailbox unavailable\r\n")
                else:
                    send(b"250 OK\r\n")
            elif up.startswith("DATA"):
                if rcpt_rejected:
                    send(b"503 bad sequence\r\n")
                    continue
                send(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                raw_lines = []
                while True:
                    dl = f.readline()
                    if not dl:
                        break
                    if dl.strip() == b".":
                        break
                    if dl.startswith(b".."):
                        dl = dl[1:]
                    raw_lines.append(dl)
                with smtp_lock:
                    smtp_messages.append(b"".join(raw_lines))
                send(b"250 OK queued\r\n")
            elif up.startswith("QUIT"):
                send(b"221 Bye\r\n")
                break
            elif up.startswith("RSET") or up.startswith("NOOP"):
                send(b"250 OK\r\n")
            else:
                send(b"250 OK\r\n")
    except Exception as e:
        print("SMTP_HANDLE_ERR", e)
    finally:
        try:
            f.close()
        except Exception:
            pass


def start_smtp_stub():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT), str(KEY))

    def loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", SMTP_PORT))
        srv.listen(16)
        srv.settimeout(0.5)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
            except Exception as e:
                print("SMTP_TLS_ERR", e)
                conn.close()
                continue
            threading.Thread(target=smtp_handle, args=(tls,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()


def parse_mail(raw_bytes):
    msg = email.message_from_bytes(raw_bytes)
    subj = str(email.header.make_header(email.header.decode_header(msg.get("Subject", ""))))
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            payload = part.get_payload(decode=True)
            if payload:
                body += payload.decode("utf-8", "replace")
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body = payload.decode("utf-8", "replace")
    return subj, body


def metric_counts(text, family="stepby_tenant_runtime_gate_decisions_total"):
    out = {}
    for line in text.splitlines():
        if line.startswith(family + "{"):
            labels = line[line.find("{") + 1: line.rfind("}")]
            val = line.rsplit(" ", 1)[-1]
            out[labels] = int(float(val))
    return out


def wait_for(pred, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.05)
    return False


def main():
    start_webhook_stub()
    start_smtp_stub()
    time.sleep(0.2)
    token, st, b = login(ADMIN_USER, ADMIN_PASSWORD)
    if not check("b657_platform_login", bool(token), msg(st, b)):
        return

    # ===== 1. 门禁拒绝/跳过，生成脱敏指标 =====
    st, b = req("POST", f"/system/report/sub/{DIS_SUB}/run", token)
    check("b657_report_disabled_rejected", is_forbidden(st, b), msg(st, b))
    st, b = req("POST", f"/system/report/sub/{GRACE_SUB}/run", token)
    check("b657_report_grace_rejected", is_forbidden(st, b), msg(st, b))
    st, b = req("POST", f"/system/report/sub/{ACT_SUB}/run", token)
    check("b657_report_active_allowed", is_ok(st, b), msg(st, b))

    st, b = req("PUT", "/monitor/job/run", token, {"jobId": DIS_JOB, "jobGroup": "DEFAULT"})
    check("b657_job_disabled_rejected", st == 400 or (isinstance(b, dict) and b.get("code") == 400), msg(st, b))
    st, b = req("PUT", "/monitor/job/run", token, {"jobId": ACT_JOB, "jobGroup": "DEFAULT"})
    check("b657_job_active_allowed", is_ok(st, b), msg(st, b))

    st, b = req("POST", f"/system/msg/log/retry/{DIS_MSG_FAILED}", token)
    check("b657_msg_manual_retry_disabled_rejected", is_forbidden(st, b), msg(st, b))
    st, b = req("POST", "/system/msg/log/retryPending/20", token)
    data = b.get("data") if isinstance(b, dict) else None
    check("b657_msg_retry_pending_skips_disabled", is_ok(st, b) and data == 0, f"{msg(st, b)} data={data}")

    st, b = req("POST", f"/monitor/webHook/log/{DIS_HOOK_LOG}/retry", token)
    check("b657_webhook_retry_disabled_rejected", is_forbidden(st, b), msg(st, b))

    # ===== 2. WebHook 本地收件桩：首次 500、二次 200 + 签名/事件头 =====
    st, b = req("POST", f"/monitor/webHook/log/{ACT_HOOK_LOG}/retry", token)
    check("b657_webhook_retry_first_call_ok_envelope", is_ok(st, b), msg(st, b))
    check("b657_webhook_stub_got_first_hit", wait_for(lambda: len(webhook_hits) >= 1), f"hits={len(webhook_hits)}")
    if webhook_hits:
        h1 = webhook_hits[0]
        sig1 = h1["headers"].get("x-webhook-signature", "")
        expect1 = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), h1["body_bytes"], hashlib.sha256).hexdigest()
        check("b657_webhook_first_signature_valid", sig1 == expect1, f"got={sig1} expect={expect1}")
        check(
            "b657_webhook_first_event_header",
            h1["headers"].get("x-webhook-event") == "user.created",
            f"headers={h1['headers']}",
        )
        check(
            "b657_webhook_first_body_preserved",
            "b657" in h1["body"] and "retry" in h1["body"],
            f"body={h1['body'][:200]}",
        )
    row1 = wait_for(lambda: (latest_hook_log() or [None, None])[1] == "1") and latest_hook_log()
    check(
        "b657_webhook_first_failure_row_logged",
        bool(row1) and row1[1] == "1" and row1[2] == 500 and bool(row1[3]),
        f"row={row1}",
    )

    st, b = req("POST", f"/monitor/webHook/log/{ACT_HOOK_LOG}/retry", token)
    cnt = (b.get("data") or {}).get("count") if isinstance(b, dict) else None
    check("b657_webhook_retry_second_success_count", is_ok(st, b) and cnt == 1, f"{msg(st, b)} count={cnt}")
    check("b657_webhook_stub_got_second_hit", wait_for(lambda: len(webhook_hits) >= 2), f"hits={len(webhook_hits)}")
    if len(webhook_hits) >= 2:
        h2 = webhook_hits[1]
        sig2 = h2["headers"].get("x-webhook-signature", "")
        expect2 = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), h2["body_bytes"], hashlib.sha256).hexdigest()
        check("b657_webhook_retry_signature_valid", sig2 == expect2, f"got={sig2} expect={expect2}")
    row2 = wait_for(lambda: (latest_hook_log() or [None, None])[1] == "0") and latest_hook_log()
    check(
        "b657_webhook_second_success_row_logged",
        bool(row2) and row2[1] == "0" and row2[2] == 200,
        f"row={row2}",
    )

    # ===== 3. SMTP 本地 TLS 收件桩：真实 /system/msg/send 送达 + 失败重试边界 =====
    st, b = req("POST", "/system/msg/send", token, {
        "templateCode": "b657_tpl",
        "channelCode": "b657_email",
        "toAddr": "b657@example.com",
        "params": {"code": "B657CODE"},
    })
    check("b657_msg_send_email_ok", is_ok(st, b), msg(st, b))
    check("b657_smtp_stub_received_mail", wait_for(lambda: len(smtp_messages) >= 1), f"n={len(smtp_messages)}")
    if smtp_messages:
        subj, body = parse_mail(smtp_messages[0])
        check("b657_smtp_subject_decoded", "b657 通知主题" in subj, f"subject={subj}")
        check(
            "b657_smtp_body_rendered",
            "b657 邮件正文 B657CODE" in body,
            f"body={body[:300]}",
        )
    rows = db_rows(
        "SELECT log_id, status, send_time FROM sys_msg_send_log WHERE to_addr=? ORDER BY log_id DESC LIMIT 1",
        ("b657@example.com",),
    )
    check(
        "b657_msg_success_log_recorded",
        bool(rows) and rows[0][1] == "0" and bool(rows[0][2]),
        f"rows={rows}",
    )

    st, b = req("POST", "/system/msg/send", token, {
        "templateCode": "b657_tpl",
        "channelCode": "b657_email",
        "toAddr": "fail@example.com",
        "params": {"code": "FAILCODE"},
    })
    check("b657_msg_send_failure_envelope_ok", is_ok(st, b), msg(st, b))
    rows = db_rows(
        "SELECT log_id, status, retry_count, max_retry_count FROM sys_msg_send_log "
        "WHERE to_addr=? ORDER BY log_id DESC LIMIT 1",
        ("fail@example.com",),
    )
    check(
        "b657_msg_failure_log_status_pending",
        bool(rows) and rows[0][1] == "2" and rows[0][2] == 0 and rows[0][3] == 3,
        f"rows={rows}",
    )
    fail_log_id = rows[0][0] if rows else 0
    rcpt_before = sum(1 for r in smtp_rcpts if "fail@" in r.lower())
    check("b657_smtp_fail_rcpt_attempted", rcpt_before >= 1, f"rcpts={smtp_rcpts}")

    expected = [(1, "2"), (2, "2"), (3, "1")]
    for idx, (want_retry, want_status) in enumerate(expected, start=1):
        st, b = req("POST", f"/system/msg/log/retry/{fail_log_id}", token)
        data = b.get("data") if isinstance(b, dict) else None
        check(
            f"b657_msg_retry_{idx}_processed",
            is_ok(st, b) and data == 1,
            f"{msg(st, b)} data={data}",
        )
        row = db_rows(
            "SELECT status, retry_count, max_retry_count FROM sys_msg_send_log WHERE log_id=?",
            (fail_log_id,),
        )
        check(
            f"b657_msg_retry_{idx}_state_boundary",
            bool(row) and row[0][0] == want_status and row[0][1] == want_retry,
            f"want=({want_status},{want_retry}) row={row}",
        )
    rcpt_after = sum(1 for r in smtp_rcpts if "fail@" in r.lower())
    check("b657_smtp_fail_rcpt_retried_until_terminal", rcpt_after >= rcpt_before + 3, f"before={rcpt_before} after={rcpt_after}")

    # ===== 4. /metrics 脱敏门禁指标 + 出站健康度 =====
    st, body_bytes, _ = req("GET", "/metrics", token, raw=True)
    if st != 200:
        st, body_bytes, _ = req("GET", "/metrics", None, raw=True)
    metrics_text = body_bytes.decode("utf-8", "replace")
    check("b657_metrics_endpoint_ok", st == 200 and "stepby_tenant_runtime_gate_decisions_total" in metrics_text, f"http={st}")
    counts = metric_counts(metrics_text)
    print("GATE_METRICS", json.dumps(counts, ensure_ascii=False, sort_keys=True))

    def has(channel, decision, reason):
        key = f'channel="{channel}",decision="{decision}",reason="{reason}"'
        return counts.get(key, 0) >= 1

    for label, args in [
        ("report_disabled_rejected", ("report_subscription", "rejected", "disabled")),
        ("report_grace_rejected", ("report_subscription", "rejected", "grace")),
        ("report_active_allowed", ("report_subscription", "allowed", "active")),
        ("job_disabled_rejected", ("scheduler_job", "rejected", "disabled")),
        ("job_active_allowed", ("scheduler_job", "allowed", "active")),
        ("msg_disabled_rejected", ("msg_retry", "rejected", "disabled")),
        ("msg_list_skipped_disabled", ("msg_retry", "skipped", "disabled")),
        ("msg_list_skipped_grace", ("msg_retry", "skipped", "grace")),
        ("webhook_disabled_rejected", ("webhook_retry", "rejected", "disabled")),
        ("webhook_active_allowed", ("webhook_retry", "allowed", "active")),
    ]:
        check(f"b657_metric_{label}", has(*args), f"want={args} counts={counts}")
    gate_lines = [ln for ln in metrics_text.splitlines() if ln.startswith("stepby_tenant_runtime_gate_decisions_total")]
    check("b657_metric_labels_sanitized", not any(str(DIS_TENANT) in ln or str(ACT_TENANT) in ln or "example.com" in ln or "@" in ln for ln in gate_lines), f"lines={gate_lines[:5]}")
    check("b657_metric_header_present", "# HELP stepby_tenant_runtime_gate_decisions_total" in metrics_text and "# TYPE stepby_tenant_runtime_gate_decisions_total counter" in metrics_text, "missing HELP/TYPE")
    check(
        "b657_outbound_mail_ok_recorded",
        'stepby_outbound_requests_total{component="mail",outcome="ok"}' in metrics_text,
        "mail ok metric absent",
    )
    check(
        "b657_outbound_mail_error_recorded",
        'stepby_outbound_requests_total{component="mail",outcome="error"}' in metrics_text,
        "mail error metric absent",
    )
    check(
        "b657_outbound_webhook_ok_and_error_recorded",
        'stepby_outbound_requests_total{component="webhook",outcome="ok"}' in metrics_text
        and 'stepby_outbound_requests_total{component="webhook",outcome="error"}' in metrics_text,
        "webhook ok/error metric absent",
    )


if __name__ == "__main__":
    try:
        main()
    finally:
        passed = sum(1 for c in checks if c["ok"])
        total = len(checks)
        print(f"B657_SMOKE_SUMMARY {passed}/{total} PASS")
        if OUT:
            with open(OUT, "w", encoding="utf-8") as f:
                json.dump({"passed": passed, "total": total, "checks": checks}, f, ensure_ascii=False, indent=2)
        if total == 0 or passed != total:
            sys.exit(1)