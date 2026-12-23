# -*- coding: utf-8 -*-
"""b659 独立运行态探针（仅指向隔离探针库/独立端口，禁止对主库或 8080 执行）。

前置：_logs/b659_probe_prep.py 已准备：
- _logs/b659_probe_starttls（HTTP 18093，SMTP 127.0.0.1:18030，mail.starttls=true；18090 可能被其它 e2e 占用）
- _logs/b659_probe_implicit（HTTP 18091，SMTP 127.0.0.1:18031，mail.starttls=false 隐式 TLS）
- _logs/b659_probe_shared/certs/{server.crt,server.key,ca.pem}

覆盖：
1. STARTTLS 模式真实 /system/msg/send：明文阶段仅 EHLO/STARTTLS、升级 TLS 后 MAIL/RCPT/DATA，
   正文送达；RCPT 550 后重试 3 次到终态并累计死信指标；
2. 465 隐式 TLS 模式真实投递：TCP 建连即 TLS，无明文 SMTP 命令；成功/失败健康翻转；
3. 通知渠道 Prometheus 指标：deliveries_total/health/consecutive_failures/dead_letters_total
   的 HELP/TYPE、固定 channel_type 标签（不含邮箱/URL/密钥）、连续失败归零与死信计数；
4. WebHook 渠道：失败（死信）→ 健康 0、死信 +1；人工重试成功 → 健康 1、连续失败归零。
"""
import email
import email.header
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

LOGS = Path(r"D:\Projects\stepby\_logs")
RUN_STARTTLS = LOGS / "b659_probe_starttls"
RUN_IMPLICIT = LOGS / "b659_probe_implicit"
CERTS = LOGS / "b659_probe_shared" / "certs"
CERT = CERTS / "server.crt"
KEY = CERTS / "server.key"

BASE_STARTTLS = os.environ.get("STEPBY_SMOKE_STARTTLS_BASE", "http://127.0.0.1:18093").rstrip("/")
BASE_IMPLICIT = os.environ.get("STEPBY_SMOKE_IMPLICIT_BASE", "http://127.0.0.1:18091").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
OUT = os.environ.get("STEPBY_SMOKE_OUT", str(LOGS / "b659_smoke.json"))

SMTP_STARTTLS_PORT = 18030
SMTP_IMPLICIT_PORT = 18031
WEBHOOK_PORT = 18089
HOOK_ID = 6590001
HOOK_LOG_ID = 6590002

checks = []
lock = threading.Lock()
starttls_events = {"plain": [], "tls": [], "messages": []}
implicit_events = {"tls": [], "messages": []}
webhook_hits = []


def req(base, method, path, token=None, data=None, raw=False, timeout=50):
    payload = None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        payload = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(base + path, data=payload, headers=hdrs, method=method)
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
        if raw:
            return e.code, b, dict(e.headers)
        try:
            return e.code, json.loads(b.decode("utf-8"))
        except Exception:
            return e.code, {"_raw": b[:300].decode("utf-8", "replace")}


def check(name, cond, detail=""):
    checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:700]})
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    return bool(cond)


def is_ok(status, body):
    return status == 200 and isinstance(body, dict) and body.get("code") == 200


def msg(status, body):
    if isinstance(body, dict):
        return f"http={status} code={body.get('code')} msg={str(body.get('msg'))[:240]}"
    return f"http={status} body={str(body)[:240]}"


def login(base, username, password):
    st, b = req(base, "POST", "/login", data={"username": username, "password": password})
    if not is_ok(st, b) or not b.get("token"):
        return None, st, b
    return b["token"], st, b


def db_rows(db_path, sql, params=()):
    c = sqlite3.connect(str(db_path), timeout=10)
    try:
        return c.execute(sql, params).fetchall()
    finally:
        c.close()


def wait_for(pred, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.05)
    return False


def parse_mail(raw_bytes):
    msg_obj = email.message_from_bytes(raw_bytes)
    subj = str(email.header.make_header(email.header.decode_header(msg_obj.get("Subject", ""))))
    body = ""
    if msg_obj.is_multipart():
        for part in msg_obj.walk():
            payload = part.get_payload(decode=True)
            if payload:
                body += payload.decode("utf-8", "replace")
    else:
        payload = msg_obj.get_payload(decode=True)
        if payload:
            body = payload.decode("utf-8", "replace")
    return subj, body


def metric_value(text, family, labels):
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    prefix = f"{family}{{{want}}} "
    for line in text.splitlines():
        if line.startswith(prefix):
            try:
                return float(line[len(prefix):].strip())
            except Exception:
                return None
    return None


def family_lines(text, family):
    return [ln for ln in text.splitlines() if ln.startswith(family)]


def smtp_session(sock, events, bucket, greeting=False):
    """在已完成（或无需）TLS 的套接字上跑 SMTP 对话；拒绝含 fail 的 RCPT。"""
    f = sock.makefile("rwb", buffering=0)

    def send(line):
        f.write(line)

    if greeting:
        # 隐式 TLS（465）握手完成后由服务端先发 220；STARTTLS 升级后不得重发 banner。
        send(b"220 localhost ESMTP b659-implicit\r\n")

    rcpt_rejected = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            with lock:
                events[bucket].append(cmd)
            if up.startswith("EHLO") or up.startswith("HELO"):
                send(b"250-localhost\r\n250 OK\r\n")
            elif up.startswith("MAIL FROM"):
                send(b"250 OK\r\n")
            elif up.startswith("RCPT TO"):
                if "fail" in cmd.lower():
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
                with lock:
                    events["messages"].append(b"".join(raw_lines))
                send(b"250 OK queued\r\n")
            elif up.startswith("QUIT"):
                send(b"221 Bye\r\n")
                break
            elif up.startswith("RSET") or up.startswith("NOOP"):
                send(b"250 OK\r\n")
            else:
                send(b"250 OK\r\n")
    finally:
        try:
            f.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


def start_smtp_stubs():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERT), str(KEY))

    def starttls_loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", SMTP_STARTTLS_PORT))
        srv.listen(16)
        srv.settimeout(0.5)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=starttls_conn, args=(conn, ctx), daemon=True).start()

    def starttls_conn(conn, ctx):
        f = conn.makefile("rwb", buffering=0)
        try:
            f.write(b"220 localhost ESMTP b659-starttls\r\n")
            while True:
                line = f.readline()
                if not line:
                    conn.close()
                    return
                cmd = line.decode("utf-8", "replace").strip()
                up = cmd.upper()
                with lock:
                    starttls_events["plain"].append(cmd)
                if up.startswith("EHLO") or up.startswith("HELO"):
                    f.write(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                elif up.startswith("STARTTLS"):
                    f.write(b"220 2.0.0 Ready to start TLS\r\n")
                    break
                elif up.startswith("QUIT"):
                    f.write(b"221 Bye\r\n")
                    conn.close()
                    return
                else:
                    f.write(b"250 OK\r\n")
            try:
                f.close()
            except Exception:
                pass
            tls = ctx.wrap_socket(conn, server_side=True)
            with lock:
                starttls_events["tls"].append("TLS_ACCEPTED")
            smtp_session(tls, starttls_events, "tls")
        except Exception as e:
            print("STARTTLS_STUB_ERR", e)
            try:
                conn.close()
            except Exception:
                pass

    def implicit_loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", SMTP_IMPLICIT_PORT))
        srv.listen(16)
        srv.settimeout(0.5)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=implicit_conn, args=(conn, ctx), daemon=True).start()

    def implicit_conn(conn, ctx):
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            with lock:
                implicit_events["tls"].append("TLS_ACCEPTED")
            smtp_session(tls, implicit_events, "tls", greeting=True)
        except Exception as e:
            print("IMPLICIT_STUB_ERR", e)
            try:
                conn.close()
            except Exception:
                pass

    threading.Thread(target=starttls_loop, daemon=True).start()
    threading.Thread(target=implicit_loop, daemon=True).start()


class WebhookHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        with lock:
            webhook_hits.append({"path": self.path, "body": body.decode("utf-8", "replace")})
            attempt = len(webhook_hits)
        code = 500 if attempt == 1 else 200
        resp = b"b659-fail" if code == 500 else b"b659-ok"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


def start_webhook_stub():
    srv = ThreadingHTTPServer(("127.0.0.1", WEBHOOK_PORT), WebhookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def fetch_metrics(base, token):
    st, body, _ = req(base, "GET", "/metrics", token, raw=True)
    if st != 200:
        st, body, _ = req(base, "GET", "/metrics", None, raw=True)
    return st, body.decode("utf-8", "replace")


def assert_metric_family_headers(text, prefix):
    for family, kind in [
        ("stepby_notify_channel_deliveries_total", "counter"),
        ("stepby_notify_channel_health", "gauge"),
        ("stepby_notify_channel_consecutive_failures", "gauge"),
        ("stepby_notify_channel_dead_letters_total", "counter"),
    ]:
        check(
            f"{prefix}_header_{family}",
            f"# HELP {family}" in text and f"# TYPE {family} {kind}" in text,
            f"missing HELP/TYPE for {family}",
        )


def assert_notify_labels_sanitized(text, prefix, forbidden):
    lines = []
    for family in (
        "stepby_notify_channel_deliveries_total",
        "stepby_notify_channel_health",
        "stepby_notify_channel_consecutive_failures",
        "stepby_notify_channel_dead_letters_total",
    ):
        lines.extend(family_lines(text, family))
    joined = "\n".join(lines)
    allowed = {"email", "sms", "site", "wecom_robot", "dingtalk_robot", "webhook", "other"}
    bad = []
    for ln in lines:
        if 'channel_type="' in ln:
            val = ln.split('channel_type="', 1)[1].split('"', 1)[0]
            if val not in allowed:
                bad.append(ln)
    check(
        f"{prefix}_labels_fixed_enum",
        not bad,
        f"non-whitelist labels: {bad[:3]}",
    )
    check(
        f"{prefix}_labels_no_pii_or_url",
        all(x not in joined for x in forbidden) and "@" not in joined and "http://" not in joined,
        f"forbidden leaked in notify metrics: {joined[:400]}",
    )


def check_alert_rule_file():
    rules_path = Path(__file__).resolve().parents[2] / "deploy" / "prometheus" / "rules.yml"
    rules_text = rules_path.read_text(encoding="utf-8")
    start = rules_text.find("- name: stepby-notify")
    notify_part = rules_text[start:] if start >= 0 else ""
    check(
        "b659_alert_rules_three_alerts",
        bool(notify_part)
        and all(
            name in notify_part
            for name in (
                "StepbyNotifyChannelConsecutiveFailures",
                "StepbyNotifyChannelFailureRate",
                "StepbyNotifyChannelDeadLetter",
            )
        ),
        f"rules={rules_path}",
    )
    start = notify_part.find("alert: StepbyNotifyChannelFailureRate")
    rate_block = notify_part[start:] if start >= 0 else ""
    if "for: 10m" in rate_block:
        rate_block = rate_block[: rate_block.index("for: 10m")]
    check(
        "b659_alert_failure_rate_uses_true_ratio_without_clamp",
        bool(rate_block)
        and "clamp_min" not in rate_block
        and 'stepby_notify_channel_deliveries_total{job="stepby",outcome="failed"}[10m]' in rate_block
        and 'rate(stepby_notify_channel_deliveries_total{job="stepby"}[10m])' in rate_block
        and 'and on(channel_type)' in rate_block
        and '> 0.05' in rate_block,
        "stepby-notify 失败率规则必须用真实总速率作分母（无 clamp_min）并保留低流量门槛",
    )


def main():
    check_alert_rule_file()
    start_smtp_stubs()
    webhook_srv = start_webhook_stub()
    time.sleep(0.2)
    db_st = RUN_STARTTLS / "data" / "b659_starttls.db"
    db_im = RUN_IMPLICIT / "data" / "b659_implicit.db"

    token_st, st, b = login(BASE_STARTTLS, ADMIN_USER, ADMIN_PASSWORD)
    if not check("b659_starttls_login", bool(token_st), msg(st, b)):
        return
    token_im, st, b = login(BASE_IMPLICIT, ADMIN_USER, ADMIN_PASSWORD)
    if not check("b659_implicit_login", bool(token_im), msg(st, b)):
        return

    # ===== 1. STARTTLS 实例：成功投递 + 真实升级证据 =====
    st, b = req(BASE_STARTTLS, "POST", "/system/msg/send", token_st, {
        "templateCode": "b659_tpl",
        "channelCode": "b659_email",
        "toAddr": "b659-starttls@example.com",
        "params": {"code": "STSTARTTLS"},
    })
    check("b659_starttls_send_ok", is_ok(st, b), msg(st, b))
    check(
        "b659_starttls_stub_received",
        wait_for(lambda: len(starttls_events["messages"]) >= 1),
        f"messages={len(starttls_events['messages'])}",
    )
    if starttls_events["messages"]:
        subj, body = parse_mail(starttls_events["messages"][0])
        check("b659_starttls_subject", "b659 主题-starttls" in subj, f"subj={subj}")
        check("b659_starttls_body", "b659 正文 STSTARTTLS" in body, f"body={body[:240]}")
    plain_joined = "\n".join(starttls_events["plain"]).upper()
    tls_joined = "\n".join(starttls_events["tls"]).upper()
    check(
        "b659_starttls_plain_phase_starttls_only",
        "STARTTLS" in plain_joined and "MAIL FROM" not in plain_joined and "RCPT TO" not in plain_joined,
        f"plain={starttls_events['plain'][:8]}",
    )
    check(
        "b659_starttls_tls_phase_delivered",
        "TLS_ACCEPTED" in tls_joined and "MAIL FROM" in tls_joined and "RCPT TO" in tls_joined,
        f"tls={starttls_events['tls'][:8]}",
    )
    rows = db_rows(
        db_st,
        "SELECT log_id, status, send_time FROM sys_msg_send_log WHERE to_addr=? ORDER BY log_id DESC LIMIT 1",
        ("b659-starttls@example.com",),
    )
    check("b659_starttls_send_log_success", bool(rows) and rows[0][1] == "0" and bool(rows[0][2]), f"rows={rows}")

    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    check("b659_starttls_metrics_http", st == 200 and "stepby_notify_channel_health" in text_st, f"http={st}")
    assert_metric_family_headers(text_st, "b659_starttls")
    assert_notify_labels_sanitized(
        text_st, "b659_starttls", ["b659-starttls@example.com", "b659-secret", "18089/b659"]
    )
    ok1 = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "ok"}) or 0
    fail1 = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "failed"}) or 0
    health1 = metric_value(text_st, "stepby_notify_channel_health", {"channel_type": "email"})
    consec1 = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_starttls_email_ok_metric", ok1 >= 1, f"ok={ok1}")
    check("b659_starttls_email_health_ok", health1 == 1 and consec1 == 0, f"health={health1} consec={consec1}")

    # ===== 2. STARTTLS 实例：RCPT 550 失败 → 3 次重试终态 → 死信指标；随后成功恢复 =====
    st, b = req(BASE_STARTTLS, "POST", "/system/msg/send", token_st, {
        "templateCode": "b659_tpl",
        "channelCode": "b659_email",
        "toAddr": "fail-starttls@example.com",
        "params": {"code": "STFAIL"},
    })
    check("b659_starttls_fail_envelope_ok", is_ok(st, b), msg(st, b))
    rows = db_rows(
        db_st,
        "SELECT log_id, status, retry_count, max_retry_count FROM sys_msg_send_log "
        "WHERE to_addr=? ORDER BY log_id DESC LIMIT 1",
        ("fail-starttls@example.com",),
    )
    check(
        "b659_starttls_fail_log_pending",
        bool(rows) and rows[0][1] == "2" and rows[0][2] == 0 and rows[0][3] == 3,
        f"rows={rows}",
    )
    fail_log_id = rows[0][0] if rows else 0
    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    ok2 = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "ok"}) or 0
    fail2 = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "failed"}) or 0
    health2 = metric_value(text_st, "stepby_notify_channel_health", {"channel_type": "email"})
    consec2 = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_starttls_fail_counter_inc", fail2 >= fail1 + 1 and ok2 >= ok1, f"ok={ok2} fail={fail2} before_fail={fail1}")
    check(
        "b659_starttls_fail_health_degraded",
        health2 == 0 and consec2 is not None and consec2 >= 1,
        f"health={health2} consec={consec2}",
    )
    for idx in range(1, 4):
        st, b = req(BASE_STARTTLS, "POST", f"/system/msg/log/retry/{fail_log_id}", token_st)
        check(f"b659_starttls_retry_{idx}_ok", is_ok(st, b), msg(st, b))
    row = db_rows(db_st, "SELECT status, retry_count FROM sys_msg_send_log WHERE log_id=?", (fail_log_id,))
    check("b659_starttls_retry_exhausted_terminal", bool(row) and row[0][0] == "1" and row[0][1] == 3, f"row={row}")
    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    dead_st = metric_value(text_st, "stepby_notify_channel_dead_letters_total", {"channel_type": "email"}) or 0
    consec3 = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_starttls_dead_letter_metric", dead_st >= 1, f"dead={dead_st}")
    check("b659_starttls_consecutive_failures_accumulate", consec3 is not None and consec3 >= 4, f"consec={consec3}")

    st, b = req(BASE_STARTTLS, "POST", "/system/msg/send", token_st, {
        "templateCode": "b659_tpl",
        "channelCode": "b659_email",
        "toAddr": "b659-recover@example.com",
        "params": {"code": "STRECOVER"},
    })
    check("b659_starttls_recover_send_ok", is_ok(st, b), msg(st, b))
    check(
        "b659_starttls_recover_stub_received",
        wait_for(lambda: len(starttls_events["messages"]) >= 2),
        f"messages={len(starttls_events['messages'])}",
    )
    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    health3 = metric_value(text_st, "stepby_notify_channel_health", {"channel_type": "email"})
    consec4 = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_starttls_health_recovers_to_zero_failures", health3 == 1 and consec4 == 0, f"health={health3} consec={consec4}")

    # ===== 3. 隐式 TLS（465）实例：成功/失败健康翻转 =====
    st, b = req(BASE_IMPLICIT, "POST", "/system/msg/send", token_im, {
        "templateCode": "b659_tpl",
        "channelCode": "b659_email",
        "toAddr": "b659-implicit@example.com",
        "params": {"code": "IMSTARTTLS"},
    })
    check("b659_implicit_send_ok", is_ok(st, b), msg(st, b))
    check(
        "b659_implicit_stub_received",
        wait_for(lambda: len(implicit_events["messages"]) >= 1),
        f"messages={len(implicit_events['messages'])}",
    )
    if implicit_events["messages"]:
        subj, body = parse_mail(implicit_events["messages"][0])
        check("b659_implicit_subject", "b659 主题-implicit" in subj, f"subj={subj}")
        check("b659_implicit_body", "b659 正文 IMSTARTTLS" in body, f"body={body[:240]}")
    im_tls_joined = "\n".join(implicit_events["tls"]).upper()
    check(
        "b659_implicit_tls_only",
        im_tls_joined.startswith("TLS_ACCEPTED") and "MAIL FROM" in im_tls_joined,
        f"tls={implicit_events['tls'][:8]}",
    )
    st, text_im = fetch_metrics(BASE_IMPLICIT, token_im)
    check("b659_implicit_metrics_http", st == 200 and "stepby_notify_channel_health" in text_im, f"http={st}")
    assert_metric_family_headers(text_im, "b659_implicit")
    assert_notify_labels_sanitized(text_im, "b659_implicit", ["b659-implicit@example.com", "b659@example.com"])
    im_ok = metric_value(text_im, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "ok"}) or 0
    im_health = metric_value(text_im, "stepby_notify_channel_health", {"channel_type": "email"})
    im_consec = metric_value(text_im, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_implicit_ok_metric", im_ok >= 1 and im_health == 1 and im_consec == 0, f"ok={im_ok} health={im_health} consec={im_consec}")

    st, b = req(BASE_IMPLICIT, "POST", "/system/msg/send", token_im, {
        "templateCode": "b659_tpl",
        "channelCode": "b659_email",
        "toAddr": "fail-implicit@example.com",
        "params": {"code": "IMFAIL"},
    })
    check("b659_implicit_fail_envelope_ok", is_ok(st, b), msg(st, b))
    st, text_im = fetch_metrics(BASE_IMPLICIT, token_im)
    im_fail = metric_value(text_im, "stepby_notify_channel_deliveries_total", {"channel_type": "email", "outcome": "failed"}) or 0
    im_health2 = metric_value(text_im, "stepby_notify_channel_health", {"channel_type": "email"})
    im_consec2 = metric_value(text_im, "stepby_notify_channel_consecutive_failures", {"channel_type": "email"})
    check("b659_implicit_fail_metric_degraded", im_fail >= 1 and im_health2 == 0 and (im_consec2 or 0) >= 1, f"fail={im_fail} health={im_health2} consec={im_consec2}")

    # ===== 4. WebHook 渠道健康/死信：失败(500) → 健康0 + 死信；再次人工重试成功 → 健康1 =====
    st, b = req(BASE_STARTTLS, "POST", f"/monitor/webHook/log/{HOOK_LOG_ID}/retry", token_st)
    check("b659_webhook_retry1_envelope_ok", is_ok(st, b), msg(st, b))
    check("b659_webhook_stub_hit1", wait_for(lambda: len(webhook_hits) >= 1), f"hits={len(webhook_hits)}")
    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    wh_fail = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "webhook", "outcome": "failed"}) or 0
    wh_ok = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "webhook", "outcome": "ok"}) or 0
    wh_health = metric_value(text_st, "stepby_notify_channel_health", {"channel_type": "webhook"})
    wh_dead = metric_value(text_st, "stepby_notify_channel_dead_letters_total", {"channel_type": "webhook"}) or 0
    wh_consec = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "webhook"})
    check(
        "b659_webhook_fail_health_and_dead_letter",
        wh_fail >= 1 and wh_health == 0 and wh_dead >= 1 and (wh_consec or 0) >= 1,
        f"ok={wh_ok} fail={wh_fail} health={wh_health} dead={wh_dead} consec={wh_consec}",
    )
    st, b = req(BASE_STARTTLS, "POST", f"/monitor/webHook/log/{HOOK_LOG_ID}/retry", token_st)
    check("b659_webhook_retry2_envelope_ok", is_ok(st, b), msg(st, b))
    check("b659_webhook_stub_hit2", wait_for(lambda: len(webhook_hits) >= 2), f"hits={len(webhook_hits)}")
    st, text_st = fetch_metrics(BASE_STARTTLS, token_st)
    wh_ok2 = metric_value(text_st, "stepby_notify_channel_deliveries_total", {"channel_type": "webhook", "outcome": "ok"}) or 0
    wh_health2 = metric_value(text_st, "stepby_notify_channel_health", {"channel_type": "webhook"})
    wh_consec2 = metric_value(text_st, "stepby_notify_channel_consecutive_failures", {"channel_type": "webhook"})
    check(
        "b659_webhook_success_recovers_health",
        wh_ok2 >= 1 and wh_health2 == 1 and wh_consec2 == 0,
        f"ok={wh_ok2} health={wh_health2} consec={wh_consec2}",
    )
    assert_notify_labels_sanitized(
        text_st, "b659_starttls_final", ["b659-starttls@example.com", "b659-secret", "18089/b659", "b659-hook"]
    )
    # WebHook 死信行至少新增一条成功/失败子日志，原死信行仍保留
    rows = db_rows(
        db_st,
        "SELECT status FROM sys_web_hook_log WHERE hook_id=? ORDER BY id DESC LIMIT 2",
        (HOOK_ID,),
    )
    check("b659_webhook_logs_persisted", len(rows) >= 2, f"rows={rows}")
    webhook_srv.shutdown()


if __name__ == "__main__":
    try:
        main()
    finally:
        passed = sum(1 for c in checks if c["ok"])
        total = len(checks)
        print(f"B659_SMOKE_SUMMARY {passed}/{total} PASS")
        if OUT:
            with open(OUT, "w", encoding="utf-8") as f:
                json.dump({"passed": passed, "total": total, "checks": checks}, f, ensure_ascii=False, indent=2)
        if total == 0 or passed != total:
            sys.exit(1)