# -*- coding: utf-8 -*-
"""b667 独立运行态探针（只指向隔离探针库/独立端口 18094，不触碰主库与 8080）。

前置：`_logs/b667_probe_prep.py` 已准备 `_logs/b667_probe_run`（DB 快照 + config.toml
[mail] 指向 127.0.0.1:18032 STARTTLS + 本地 CA + 平台 WebHook `b667_hook` 种子）。

覆盖「自动重试 → 死信 → 告警」闭环（全链路真实数据，不 mock 产品逻辑）：
1. 启停夹具：本进程起真实 STARTTLS SMTP 桩（收 `fail*` 的 RCPT 返回 550）与 WebHook 收件桩；
2. 通过真实 HTTP API 创建 2 个消息渠道（email/site）、2 个消息模板、3 条告警规则
   （`notify_failed_5m` / `notify_dead_letter_5m` / `notify_consecutive_failures`，均挂站内信渠道）；
3. 负向基线：无失败时 `notify_dead_letter_5m` / `notify_consecutive_failures` 评估 fired=false、metricValue=0；
4. `/system/msg/send` 真实经 SMTP 投递失败 → `notify_failed_5m` 规则触发 → 站内信 + alert.triggered WebHook；
5. 人工重试 3 次耗尽（status='1'、retry_count=3）→ 死信事件 → `notify_dead_letter_5m` 规则触发；
6. 连续失败累积至 ≥4 → `notify_consecutive_failures` 规则触发；
7. 静默期内二次评估 fired=false 且不重复发站内信 / 不重复派 WebHook；
8. `/metrics` 通知渠道指标包含 email 失败/死信/连续失败且不含收件人 / secret 泄漏；
9. 后端日志无 panic、无 JWT secret 泄漏。
"""
import json
import os
import pathlib
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

LOGS = pathlib.Path(r"D:\Projects\stepby\_logs")
RUN = LOGS / "b667_probe_run"
LOG = RUN / "backend.log"
DB = RUN / "data" / "b667_probe.db"
CERTS = RUN / "certs"
API = "http://127.0.0.1:18094"
SMTP_PORT = 18032
HOOK_PORT = 18096
JWT_SECRET = "b667-probe-jwt-secret-0123456789abcdef"
EXE = r"D:\Projects\stepby\stepby-axum\target\debug\stepby-axum.exe"
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
OUT = LOGS / "b667_http_probe.json"

results = []
lock = threading.Lock()
smtp_events = {"plain": [], "tls": [], "rcpt_rejected": []}
hook_posts = []


def check(name, cond, detail=""):
    results.append({"name": name, "ok": bool(cond), "detail": str(detail)[:700]})
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"), flush=True)
    return bool(cond)


def req_raw(method, path, body=None, token=None, timeout=30):
    h = {}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        h["Content-Type"] = "application/json"
    if token is not None:
        h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(API + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def req_json(method, path, body=None, token=None):
    st, raw = req_raw(method, path, body=body, token=token)
    try:
        js = json.loads(raw.decode("utf-8"))
    except Exception:
        js = {"_raw": raw[:300].decode("utf-8", "replace")}
    return st, js


def req_text(method, path, token=None):
    st, raw = req_raw(method, path, token=token)
    return st, raw.decode("utf-8", "replace")


def is_ok(st, js):
    return st == 200 and isinstance(js, dict) and js.get("code") == 200


def data_of(js):
    return js.get("data") if isinstance(js, dict) else None


def db_rows(sql, args=()):
    conn = sqlite3.connect(str(DB), timeout=15)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def db_one(sql, args=()):
    rows = db_rows(sql, args)
    return rows[0][0] if rows else None


def poll_until(fn, timeout=20.0, interval=0.25):
    deadline = time.time() + timeout
    while True:
        val = fn()
        if val:
            return val
        if time.time() >= deadline:
            return val
        time.sleep(interval)


# ---------------- 真实 STARTTLS SMTP 桩（同 b659 口径） ----------------


def smtp_session(sock, bucket):
    f = sock.makefile("rwb", buffering=0)
    rcpt_rejected = False
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            with lock:
                smtp_events[bucket].append(cmd)
            if up.startswith("EHLO") or up.startswith("HELO"):
                f.write(b"250-localhost\r\n250 OK\r\n")
            elif up.startswith("MAIL FROM"):
                f.write(b"250 OK\r\n")
            elif up.startswith("RCPT TO"):
                if "fail" in cmd.lower():
                    rcpt_rejected = True
                    with lock:
                        smtp_events["rcpt_rejected"].append(cmd)
                    f.write(b"550 5.1.1 mailbox unavailable\r\n")
                else:
                    f.write(b"250 OK\r\n")
            elif up.startswith("DATA"):
                if rcpt_rejected:
                    f.write(b"503 bad sequence\r\n")
                    continue
                f.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                while True:
                    dl = f.readline()
                    if not dl or dl.strip() == b".":
                        break
                f.write(b"250 OK queued\r\n")
            elif up.startswith("QUIT"):
                f.write(b"221 Bye\r\n")
                break
            else:
                f.write(b"250 OK\r\n")
    finally:
        try:
            f.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


def start_smtp_stub():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(CERTS / "server.crt"), str(CERTS / "server.key"))

    def loop():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", SMTP_PORT))
        srv.listen(16)
        srv.settimeout(0.3)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=conn_thread, args=(conn, ctx), daemon=True).start()

    def conn_thread(conn, ctx):
        f = conn.makefile("rwb", buffering=0)
        try:
            f.write(b"220 localhost ESMTP b667-starttls\r\n")
            while True:
                line = f.readline()
                if not line:
                    conn.close()
                    return
                cmd = line.decode("utf-8", "replace").strip()
                up = cmd.upper()
                with lock:
                    smtp_events["plain"].append(cmd)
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
                smtp_events["tls"].append("TLS_ACCEPTED")
            smtp_session(tls, "tls")
        except Exception as e:
            print("SMTP_STUB_ERR", e, flush=True)
            try:
                conn.close()
            except Exception:
                pass

    threading.Thread(target=loop, daemon=True).start()


class HookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            body = None
        with lock:
            hook_posts.append(
                {
                    "path": self.path,
                    "body": body,
                    "sig": self.headers.get("X-Webhook-Signature", ""),
                    "event": self.headers.get("X-Webhook-Event", ""),
                }
            )
        resp = b'{"code":200,"msg":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, *args):
        pass


def start_hook_stub():
    srv = ThreadingHTTPServer(("127.0.0.1", HOOK_PORT), HookHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ---------------- 后端启动/停止 ----------------


def launch():
    env = os.environ.copy()
    env.update(
        {
            "DATABASE_URL": "sqlite://./data/b667_probe.db?mode=rwc",
            "REDIS_URL": "",
            "SERVER_HOST": "127.0.0.1",
            "SERVER_PORT": "18094",
            "JWT_SECRET": JWT_SECRET,
        }
    )
    with open(LOG, "ab") as f:
        proc = subprocess.Popen([EXE], cwd=str(RUN), env=env, stdout=f, stderr=subprocess.STDOUT)
    for _ in range(120):
        if proc.poll() is not None:
            raise SystemExit(f"backend exited early rc={proc.returncode} (log={LOG})")
        try:
            with urllib.request.urlopen(API + "/health", timeout=2) as r:
                if r.status == 200:
                    return proc
        except Exception:
            time.sleep(1)
    proc.terminate()
    raise SystemExit("health not ready")


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


# ---------------- 断言辅助 ----------------


def site_log(rule_name):
    return db_rows(
        "select log_id, template_code, channel_code, to_addr, subject, content, status "
        "from sys_msg_send_log where template_code='b667_alert' and content like ? "
        "order by log_id desc limit 1",
        (f"%{rule_name}%",),
    )


def hook_posts_for(rule_id):
    with lock:
        return [p for p in hook_posts if isinstance(p["body"], dict) and p["body"].get("ruleId") == rule_id]


def hook_log_for(rule_metric):
    return db_rows(
        "select id, event_type, status, status_code, payload from sys_web_hook_log "
        "where hook_name='b667_hook' and event_type='alert.triggered' and payload like ? "
        "order by id desc limit 1",
        (f"%{rule_metric}%",),
    )


def ensure_rule_fires(token, rule_id, rule_name, metric, min_value, timeout=70.0):
    """评估规则直至 fired=true，或调度器抢先触发（站内信 + WebHook 均落地）。
    返回 (ok, max_metric_value, last_detail)。静默期内手动评估返回 fired=false 但 metricValue 仍会带出当前值。"""
    deadline = time.time() + timeout
    max_val = 0.0
    last = None
    ok = False
    while True:
        st, js = req_json("POST", f"/monitor/alert/{rule_id}/evaluate", {}, token=token)
        d = data_of(js) or {}
        last = {"http": st, "body": js}
        try:
            max_val = max(max_val, float(d.get("metricValue") or 0))
        except Exception:
            pass
        if st == 200 and d.get("fired") is True:
            ok = True
            break
        if site_log(rule_name) and hook_posts_for(rule_id):
            ok = True
            break
        if time.time() >= deadline:
            break
        time.sleep(0.8)
    return ok and max_val >= min_value, max_val, last


def verify_alert_delivery(prefix, rule_id, rule_name, metric, min_value, max_val):
    rows = poll_until(lambda: site_log(rule_name), timeout=15.0)
    check(
        f"{prefix}_site_message_delivered",
        bool(rows)
        and rows[0][1] == "b667_alert"
        and rows[0][2] == "b667_site"
        and rows[0][3] == "1"
        and rows[0][6] == "0"
        and rule_name in (rows[0][5] or "")
        and metric in (rows[0][5] or ""),
        f"row={rows}",
    )
    posts = poll_until(lambda: hook_posts_for(rule_id), timeout=15.0)
    post = posts[-1] if posts else None
    body = post["body"] if post and isinstance(post["body"], dict) else {}
    check(
        f"{prefix}_webhook_alert_triggered_payload",
        bool(post)
        and post["path"] == "/hook"
        and (post["sig"] or "").startswith("sha256=")
        and post["event"] == "alert.triggered"
        and body.get("eventKey") == "alert.triggered"
        and body.get("ruleId") == rule_id
        and body.get("ruleName") == rule_name
        and body.get("metric") == metric
        and float(body.get("value") or 0) >= min_value
        and body.get("notifyStatus") == "delivered"
        and body.get("tenantId") == 0
        and bool(body.get("time")),
        f"post={post}",
    )
    logs = poll_until(lambda: hook_log_for(metric), timeout=15.0)
    check(
        f"{prefix}_webhook_log_success",
        bool(logs) and logs[0][2] == "0" and str(logs[0][3]) == "200" and metric in (logs[0][4] or ""),
        f"row={logs}",
    )
    fired_at = db_one("select last_fired_at from sys_alert_rule where id=?", (rule_id,))
    check(f"{prefix}_rule_last_fired_at_set", bool(fired_at), f"last_fired_at={fired_at}")


def main():
    smtp_ok = []
    start_smtp_stub()
    hook_srv = start_hook_stub()
    time.sleep(0.2)
    proc = launch()
    try:
        # 登录（真实管理员）
        st, js = req_json("POST", "/login", {"username": ADMIN_USER, "password": ADMIN_PASSWORD})
        token = js.get("token") if isinstance(js, dict) else None
        if not check("admin_login_ok", is_ok(st, js) and bool(token), f"http={st} body={str(js)[:200]}"):
            return
        token = token or ""

        # 夹具：渠道 / 模板（真实 API）
        st, js = req_json(
            "POST",
            "/system/msg/channel",
            {
                "channelName": "b667 邮件渠道",
                "channelCode": "b667_email",
                "channelType": "email",
                "configJson": None,
                "status": "0",
                "remark": "b667 probe",
            },
            token=token,
        )
        st_site, js_site = req_json(
            "POST",
            "/system/msg/channel",
            {
                "channelName": "b667 站内信渠道",
                "channelCode": "b667_site",
                "channelType": "site",
                "configJson": None,
                "status": "0",
                "remark": "b667 probe",
            },
            token=token,
        )
        email_channel_id = db_one("select channel_id from sys_msg_channel where channel_code='b667_email' and tenant_id=0")
        site_channel_id = db_one("select channel_id from sys_msg_channel where channel_code='b667_site' and tenant_id=0")
        check(
            "create_channels_200",
            is_ok(st, js) and is_ok(st_site, js_site) and email_channel_id and site_channel_id,
            f"email={st} {str(js)[:120]} site={st_site} {str(js_site)[:120]}",
        )

        st_t, js_t = req_json(
            "POST",
            "/system/msg/template",
            {
                "templateName": "b667 失败投递模板",
                "templateCode": "b667_tpl",
                "channelCode": "b667_email",
                "templateSubject": "b667 主题-失败",
                "templateContent": "b667 正文 {{code}}",
                "status": "0",
                "remark": "b667 probe",
            },
            token=token,
        )
        st_a, js_a = req_json(
            "POST",
            "/system/msg/template",
            {
                "templateName": "b667 告警模板",
                "templateCode": "b667_alert",
                "channelCode": "b667_site",
                "templateSubject": "告警：{{rule_name}}",
                "templateContent": "规则 {{rule_name}} 指标 {{metric}} 当前值 {{value}} 阈值 {{comparator}} {{threshold}}",
                "status": "0",
                "remark": "b667 probe",
            },
            token=token,
        )
        alert_template_id = db_one("select template_id from sys_msg_template where template_code='b667_alert' and tenant_id=0")
        check(
            "create_templates_200",
            is_ok(st_t, js_t) and is_ok(st_a, js_a) and bool(alert_template_id),
            f"tpl={st_t} {str(js_t)[:120]} alert={st_a} {str(js_a)[:120]}",
        )

        # 三条规则（真实 API 校验 + 落库）
        def make_rule(name, metric, comparator, threshold):
            body = {
                "name": name,
                "metric": metric,
                "comparator": comparator,
                "threshold": threshold,
                "silentMinutes": 30,
                "notifyChannelId": site_channel_id,
                "notifyTemplateId": alert_template_id,
                "enabled": "1",
            }
            st_, js_ = req_json("POST", "/monitor/alert", body, token=token)
            rid = db_one("select id from sys_alert_rule where name=?", (name,))
            return st_, js_, rid

        st1, js1, rule_failed = make_rule("b667_rule_failed", "notify_failed_5m", "gt", 0)
        st2, js2, rule_dead = make_rule("b667_rule_dead", "notify_dead_letter_5m", "gt", 0)
        st3, js3, rule_consec = make_rule("b667_rule_consec", "notify_consecutive_failures", "ge", 3)
        check(
            "three_notify_metric_rules_accepted_by_api",
            all(x == 200 and is_ok(x, y) for x, y in ((st1, js1), (st2, js2), (st3, js3)))
            and all([rule_failed, rule_dead, rule_consec]),
            f"statuses={(st1, st2, st3)} ids={(rule_failed, rule_dead, rule_consec)} bodies={(str(js1)[:100], str(js2)[:100], str(js3)[:100])}",
        )
        persisted = db_rows(
            "select name, metric, comparator, threshold, notify_channel_id, notify_template_id, enabled "
            "from sys_alert_rule where name like 'b667_%' order by id"
        )
        check(
            "three_notify_metrics_persisted_exactly",
            [r[1] for r in persisted]
            == ["notify_failed_5m", "notify_dead_letter_5m", "notify_consecutive_failures"]
            and all(r[4] == site_channel_id and r[5] == alert_template_id and r[6] == "1" for r in persisted),
            f"rows={persisted}",
        )

        # 负向基线：尚未有任何通知失败 → 死信/连续失败规则不应触发
        st, js = req_json("POST", f"/monitor/alert/{rule_dead}/evaluate", {}, token=token)
        d = data_of(js) or {}
        check(
            "dead_letter_rule_baseline_zero_not_fired",
            st == 200 and d.get("metricValue") == 0 and d.get("fired") is False,
            f"http={st} body={str(js)[:220]}",
        )
        st, js = req_json("POST", f"/monitor/alert/{rule_consec}/evaluate", {}, token=token)
        d = data_of(js) or {}
        check(
            "consecutive_rule_baseline_zero_not_fired",
            st == 200 and d.get("metricValue") == 0 and d.get("fired") is False,
            f"http={st} body={str(js)[:220]}",
        )

        # 1) 真实 SMTP 投递失败（RCPT 550）→ 失败指标 → notify_failed_5m 规则触发
        st, js = req_json(
            "POST",
            "/system/msg/send",
            {
                "templateCode": "b667_tpl",
                "channelCode": "b667_email",
                "toAddr": "fail-b667@example.com",
                "params": {"code": "FAIL1"},
            },
            token=token,
        )
        check("send_fail_envelope_ok", is_ok(st, js), f"http={st} body={str(js)[:220]}")
        rows = poll_until(
            lambda: db_rows(
                "select log_id, status, retry_count, max_retry_count from sys_msg_send_log "
                "where to_addr='fail-b667@example.com' order by log_id desc limit 1"
            ),
            timeout=10.0,
        )
        check(
            "send_fail_log_pending_retry",
            bool(rows) and rows[0][1] == "2" and rows[0][2] == 0 and rows[0][3] == 3,
            f"rows={rows}",
        )
        fail_log_id = rows[0][0] if rows else 0
        check(
            "smtp_stub_rejected_fail_rcpt",
            poll_until(lambda: bool(smtp_events["rcpt_rejected"]), timeout=8.0),
            f"events={smtp_events['rcpt_rejected'][:2]}",
        )

        ok_f, max_f, last_f = ensure_rule_fires(token, rule_failed, "b667_rule_failed", "notify_failed_5m", 1)
        check(
            "notify_failed_rule_fires_from_real_smtp_failure",
            ok_f,
            f"max_value={max_f} last={str(last_f)[:260]}",
        )
        verify_alert_delivery(
            "notify_failed", rule_failed, "b667_rule_failed", "notify_failed_5m", 1, max_f
        )

        # 2) 重试 3 次耗尽 → status='1' 终态 → 死信事件 → notify_dead_letter_5m 规则触发
        for idx in range(1, 4):
            st, js = req_json("POST", f"/system/msg/log/retry/{fail_log_id}", {}, token=token)
            check(f"msg_retry_{idx}_ok", is_ok(st, js), f"http={st} body={str(js)[:180]}")
            poll_until(
                lambda n=idx: db_rows(
                    "select retry_count from sys_msg_send_log where log_id=?", (fail_log_id,)
                )
                and db_rows("select retry_count from sys_msg_send_log where log_id=?", (fail_log_id,))[0][0] >= n,
                timeout=10.0,
            )
        final_row = db_rows(
            "select status, retry_count from sys_msg_send_log where log_id=?", (fail_log_id,)
        )
        check(
            "msg_retry_exhausted_terminal_dead_letter",
            bool(final_row) and final_row[0][0] == "1" and final_row[0][1] == 3,
            f"row={final_row}",
        )

        ok_d, max_d, last_d = ensure_rule_fires(token, rule_dead, "b667_rule_dead", "notify_dead_letter_5m", 1)
        check(
            "notify_dead_letter_rule_fires_after_retry_exhausted",
            ok_d,
            f"max_value={max_d} last={str(last_d)[:260]}",
        )
        verify_alert_delivery(
            "notify_dead_letter", rule_dead, "b667_rule_dead", "notify_dead_letter_5m", 1, max_d
        )

        # 3) 连续失败（初始 1 次 + 3 次重试 = 4 次）→ notify_consecutive_failures 规则触发
        ok_c, max_c, last_c = ensure_rule_fires(token, rule_consec, "b667_rule_consec", "notify_consecutive_failures", 4)
        check(
            "notify_consecutive_rule_fires_ge_3",
            ok_c,
            f"max_value={max_c} last={str(last_c)[:260]}",
        )
        verify_alert_delivery(
            "notify_consecutive", rule_consec, "b667_rule_consec", "notify_consecutive_failures", 4, max_c
        )

        # 4) 静默期：二次评估不得重复触发/重复派发
        msg_before = db_one("select count(*) from sys_msg_send_log where template_code='b667_alert'")
        post_before = len(hook_posts_for(rule_dead))
        st, js = req_json("POST", f"/monitor/alert/{rule_dead}/evaluate", {}, token=token)
        d2 = data_of(js) or {}
        msg_after = db_one("select count(*) from sys_msg_send_log where template_code='b667_alert'")
        post_after = len(hook_posts_for(rule_dead))
        check(
            "silent_period_second_evaluate_not_fired_no_duplicate",
            st == 200 and d2.get("fired") is False and msg_after == msg_before and post_after == post_before,
            f"http={st} fired={d2.get('fired')} msgs={msg_before}->{msg_after} posts={post_before}->{post_after} body={str(js)[:200]}",
        )

        # 5) Prometheus 指标口径：email 失败/死信/连续失败被计量，且无收件人/secret 泄漏
        st, text = req_text("GET", "/metrics")
        email_failed = 0
        email_dead = 0
        email_consec = 0
        for line in text.splitlines():
            if line.startswith('stepby_notify_channel_deliveries_total{channel_type="email",outcome="failed"} '):
                email_failed = float(line.split()[-1])
            elif line.startswith('stepby_notify_channel_dead_letters_total{channel_type="email"} '):
                email_dead = float(line.split()[-1])
            elif line.startswith('stepby_notify_channel_consecutive_failures{channel_type="email"} '):
                email_consec = float(line.split()[-1])
        check(
            "metrics_email_failures_dead_letters_consecutive",
            st == 200 and email_failed >= 4 and email_dead >= 1 and email_consec >= 4,
            f"failed={email_failed} dead={email_dead} consec={email_consec}",
        )
        check(
            "metrics_no_recipient_or_secret_leak",
            "fail-b667@example.com" not in text and "b667_probe_secret" not in text and "b667_hook" not in text,
            "notify metrics leaked business values",
        )

        # 6) SMTP 明文/加密阶段证据（真实 STARTTLS 升级）
        plain = "\n".join(smtp_events["plain"]).upper()
        tls = "\n".join(smtp_events["tls"]).upper()
        check(
            "smtp_starttls_upgrade_observed",
            "STARTTLS" in plain and "TLS_ACCEPTED" in tls and ("RCPT TO" in tls or "MAIL FROM" in tls),
            f"plain={smtp_events['plain'][:6]} tls={smtp_events['tls'][:6]}",
        )
    finally:
        stop(proc)
        hook_srv.shutdown()

    log_text = LOG.read_text(encoding="utf-8", errors="replace") if LOG.exists() else ""
    check("backend_log_no_panic", "panicked at" not in log_text, "panic in backend log")
    check("backend_log_no_jwt_secret", JWT_SECRET not in log_text, "JWT secret leaked in backend log")
    check(
        "final_alert_logs_count",
        db_one("select count(*) from sys_msg_send_log where template_code='b667_alert' and status='0'") >= 3,
        "expected >=3 delivered alert site messages",
    )

    passed = sum(1 for r in results if r["ok"])
    total = len(results)
    print(f"B667_SMOKE_SUMMARY {passed}/{total} PASS", flush=True)
    OUT.write_text(
        json.dumps({"passed": passed, "total": total, "checks": results}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    if total == 0 or passed != total:
        sys.exit(1)


if __name__ == "__main__":
    main()