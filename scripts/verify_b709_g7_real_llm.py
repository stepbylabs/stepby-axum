# -*- coding: utf-8 -*-
"""b709 G7：真实 LLM（本机 Qwen2.5-1.5B GGUF + node-llama-cpp 推理）端到端问数冒烟。
不 mock LLM：真实模型生成 → 后端提取 SQL → 守卫 → SQLite 执行 → 历史落库 → SSE 流式。
"""
import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

REPO = Path(__file__).resolve().parents[2]
AXUM = REPO / "stepby-axum"
RUN = REPO / "_logs" / "b709_g7_run"
DB = RUN / "data" / "b709_g7.db"
LOG = REPO / "_logs" / "b709_g7_backend.log"
EXE = REPO / "stepby-axum" / "target" / "debug" / "stepby-axum.exe"
API = "http://127.0.0.1:18109"
LLM = "http://127.0.0.1:18090"
LLM_KEY = "local-real-llm-key"
LLM_MODEL = "qwen2.5-1.5b-instruct"
OUT = REPO / "_logs" / "b709_g7_results.json"

results = []
data_out = {}


def check(name, cond, detail=""):
    results.append({"name": name, "pass": bool(cond), "detail": str(detail)[:1500]})
    print(("PASS " if cond else "FAIL ") + name + (f" :: {detail}" if detail and not cond else ""))


def req_raw(method, path, body=None, token=None, timeout=120, headers=None):
    h = {"Accept": "application/json"}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(API + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def req_json(method, path, body=None, token=None, timeout=120):
    st, raw, hdr = req_raw(method, path, body=body, token=token, timeout=timeout)
    text = raw.decode("utf-8", "replace")
    try:
        js = json.loads(text)
    except Exception:
        js = {}
    return st, js, text, hdr


def rewrite_section(text, section, values):
    pat = re.compile(rf"(?ms)^\[{re.escape(section)}\]\s*\n(.*?)(?=^\[|\Z)")
    m = pat.search(text)
    if not m:
        return text.rstrip() + "\n\n[" + section + "]\n" + "\n".join(f"{k} = {v}" for k, v in values.items()) + "\n"
    body = m.group(1)
    seen = set()
    out = []
    for line in body.splitlines():
        mm = re.match(r"^(\s*)([A-Za-z0-9_]+)\s*=", line)
        if mm and mm.group(2) in values:
            k = mm.group(2)
            out.append(f"{k} = {values[k]}")
            seen.add(k)
        else:
            out.append(line)
    for k, v in values.items():
        if k not in seen:
            out.append(f"{k} = {v}")
    return text[:m.start(1)] + "\n".join(out) + "\n" + text[m.end(1):]


def base_env():
    env = os.environ.copy()
    env.pop("REDIS_URL", None)
    env_file = AXUM / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", line)
            if not m:
                continue
            name = m.group(1)
            if name == "REDIS_URL":
                continue
            env[name] = m.group(2).strip().strip('"').strip("'")
    return env


def seal_dev_config_value(plaintext, master_key):
    """按生产 enc3:k1 信封格式封装测试 api_key（PBKDF2-HMAC-SHA256 + AES-256-GCM）。

    仅用于把隔离测试库预置成“已保存密钥”状态，避免为本地 127.0.0.1 端点放宽
    生产 PUT /system/aiConfig 的 SSRF 校验；真实保存路径由 R4 探针以公网 URL 覆盖。
    """
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", master_key.encode("utf-8"), salt, 50_000, 32)
    node_script = r"""
const crypto = require('crypto');
const chunks = [];
process.stdin.on('data', c => chunks.push(c));
process.stdin.on('end', () => {
  const { key, nonce, plaintext } = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), Buffer.from(nonce, 'hex'));
  const out = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  process.stdout.write(Buffer.concat([out, tag]).toString('base64'));
});
"""
    payload = json.dumps({"key": key.hex(), "nonce": nonce.hex(), "plaintext": plaintext}).encode("utf-8")
    p = subprocess.run(
        ["node", "-e", node_script], input=payload, capture_output=True, timeout=30, check=True,
    )
    combined = salt + nonce + base64.b64decode(p.stdout.decode("ascii").strip())
    return "enc3:k1:" + base64.b64encode(combined).decode("ascii")


def prepare_run_dir():
    """准备隔离运行目录：复制主 SQLite + 生成独立 config.toml（不触碰开发库/生产配置）。"""
    if RUN.exists():
        shutil.rmtree(RUN)
    for sub in ("data", "config", "uploads", "backups", "logs"):
        (RUN / sub).mkdir(parents=True, exist_ok=True)
    src_path = AXUM / "data" / "stepby.db"
    if not src_path.is_file():
        raise SystemExit(f"缺少开发库 {src_path}（需先启动过一次后端完成迁移与种子数据）")
    env = base_env()
    enc_key = env.get("CONFIG_ENC_KEY", "").strip()
    if not enc_key:
        raise SystemExit("缺少 CONFIG_ENC_KEY（需 stepby-axum/.env 提供开发密钥以封装隔离库 api_key）")
    sealed_key = seal_dev_config_value(LLM_KEY, enc_key)
    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=15)
    dst = sqlite3.connect(str(DB), timeout=15)
    src.backup(dst)
    src.close()
    c = dst.cursor()
    for key, value in (
        ("sys.ai.enabled", "true"),
        ("sys.ai.provider", "openai"),
        ("sys.ai.base_url", LLM + "/v1"),
        ("sys.ai.model", LLM_MODEL),
        # 预置为生产同格式信封密文：启动后 GET 必须解密/掩码成功且不回显明文
        ("sys.ai.api_key", sealed_key),
        ("sys.account.captchaEnabled", "false"),
    ):
        c.execute("UPDATE sys_config SET config_value=? WHERE config_key=?", (value, key))
    dst.commit()
    dst.close()

    text = (AXUM / "config" / "config.toml").read_text(encoding="utf-8")
    text = rewrite_section(text, "database", {"url": '"sqlite://./data/b709_g7.db?mode=rwc"'})
    text = rewrite_section(text, "server", {"host": '"127.0.0.1"', "port": "18109"})
    text = rewrite_section(text, "ai", {
        "enabled": "true",
        "provider": '"openai"',
        "base_url": f'"{LLM}/v1"',
        "api_key": f'"{LLM_KEY}"',
        "model": f'"{LLM_MODEL}"',
    })
    (RUN / "config" / "config.toml").write_text(text, encoding="utf-8")


def launch():
    env = base_env()
    env.update({
        "DATABASE_URL": "sqlite://./data/b709_g7.db?mode=rwc",
        "REDIS_URL": "",
        "STEPBY_BACKEND_LOG": str(LOG),
    })
    if LOG.exists():
        LOG.unlink()
    with open(LOG, "ab") as f:
        proc = subprocess.Popen([str(EXE)], cwd=str(RUN), env=env, stdout=f, stderr=subprocess.STDOUT)
    for _ in range(120):
        if proc.poll() is not None:
            tail = LOG.read_text(encoding="utf-8", errors="replace")[-3000:] if LOG.exists() else ""
            raise SystemExit(f"backend exited early rc={proc.returncode}: {tail}")
        try:
            with urllib.request.urlopen(API + "/health", timeout=3) as r:
                if r.status == 200:
                    return proc
        except Exception:
            pass
        time.sleep(0.5)
    proc.terminate()
    raise SystemExit("backend health timeout")


def parse_sse(raw: bytes):
    events = []
    event_name = None
    data_lines = []
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("event:"):
            event_name = line.split(":", 1)[1].strip()
        elif line.startswith("data:"):
            data_lines.append(line.split(":", 1)[1].lstrip())
        elif line == "":
            if data_lines or event_name:
                payload = "\n".join(data_lines)
                try:
                    parsed = json.loads(payload) if payload else None
                except Exception:
                    parsed = payload
                events.append({"event": event_name or "message", "data": parsed})
            event_name = None
            data_lines = []
    return events


def main():
    # LLM real server must be up and answer health with real_inference=true
    try:
        with urllib.request.urlopen(LLM + "/health", timeout=3) as r:
            hdoc = json.loads(r.read().decode("utf-8"))
        check("g7_llm_server_real_inference_available", hdoc.get("real_inference") is True and hdoc.get("status") == "ok", hdoc)
    except Exception as e:
        check("g7_llm_server_real_inference_available", False, str(e))
        return finish()

    prepare_run_dir()
    proc = launch()
    try:
        st, js, text, _ = req_json("POST", "/login", {"username": "admin", "password": "admin123", "code": "", "uuid": ""})
        token = js.get("token", "") if isinstance(js, dict) else ""
        check("admin_login", st == 200 and bool(token), f"http={st} body={text[:300]}")
        if not token:
            return finish()
        st, js, text, _ = req_json("GET", "/getInfo", token=token)
        check("getinfo_ok", st == 200 and isinstance(js, dict) and js.get("code") == 200, f"http={st} body={text[:300]}")

        # 隔离库 api_key 必须为生产格式信封密文（不以放宽 SSRF 的方式经 PUT 注入本机端点）
        con = sqlite3.connect(str(DB), timeout=10)
        sealed_val = con.execute(
            "select config_value from sys_config where config_key='sys.ai.api_key'"
        ).fetchone()[0] or ""
        con.close()
        check(
            "db_api_key_sealed_envelope_not_plaintext",
            sealed_val.startswith(("enc3:", "enc4:")) and LLM_KEY not in sealed_val,
            f"prefix={sealed_val[:24]!r} len={len(sealed_val)}",
        )

        # Config read (should show local endpoint and masked key)
        st, js, text, _ = req_json("GET", "/system/aiConfig", token=token)
        cfg = js.get("data") if isinstance(js, dict) else None
        check("ai_config_read_effective_local", st == 200 and isinstance(cfg, dict) and cfg.get("enabled") is True and cfg.get("baseUrl") == LLM + "/v1" and cfg.get("model") == LLM_MODEL and cfg.get("hasApiKey") is True and isinstance(cfg.get("apiKeyMasked"), str) and LLM_KEY not in text and not cfg.get("apiKeyMasked", "").startswith("enc"), f"http={st} cfg={cfg}")

        # Config test with stored values (draft blank => stored fallback)
        draft = {"enabled": True, "provider": "openai", "baseUrl": "", "apiKey": "", "model": "", "allowedTables": []}
        st, js, text, _ = req_json("POST", "/system/aiConfig/test", draft, token=token)
        check("ai_config_test_real_provider", st == 200 and isinstance(js, dict) and js.get("code") == 200, f"http={st} body={text[:400]}")
        data_out["config_test"] = js.get("msg") if isinstance(js, dict) else None

        # Tables schema
        st, js, text, _ = req_json("GET", "/ai/tables", token=token)
        tables = js.get("data") if isinstance(js, dict) else None
        table_names = [t.get("table") for t in tables] if isinstance(tables, list) else []
        check("ai_tables_schema_available", st == 200 and "sys_post" in table_names and "sys_user" in table_names, f"http={st} tables={table_names[:15]}")

        # Non-stream real LLM NL2SQL
        question = "统计岗位信息表（sys_post）一共有多少个岗位，结果列命名为 total"
        t0 = time.time()
        st, js, text, _ = req_json("POST", "/ai/chat", {"question": question}, token=token, timeout=180)
        elapsed_ms = int((time.time() - t0) * 1000)
        d = js.get("data") if isinstance(js, dict) else None
        data_out["chat"] = {"http": st, "elapsed_ms": elapsed_ms, "response": js if isinstance(js, dict) else text[:1500]}
        check("chat_http_200_code_200", st == 200 and isinstance(js, dict) and js.get("code") == 200, f"http={st} elapsed={elapsed_ms} body={text[:800]}")
        if isinstance(d, dict):
            rows = d.get("rows") or []
            usage = d.get("tokenUsage") or {}
            data_out["chat_summary"] = {"sql": d.get("sql"), "answer": d.get("answer"), "tables": d.get("tables"), "columns": d.get("columns"), "rows": rows, "rowCount": d.get("rowCount"), "tokenUsage": usage, "elapsed_ms": elapsed_ms}
            check("chat_real_sql_extracted", isinstance(d.get("sql"), str) and "sys_post" in d["sql"].lower() and "select" in d["sql"].lower(), d.get("sql"))
            check("chat_guard_and_execute_rows", isinstance(rows, list) and len(rows) >= 1 and float(next(iter(rows[0].values()))) == 5.0, rows)
            check("chat_tables_columns_metadata", "sys_post" in (d.get("tables") or []) and "total" in [c.lower() for c in (d.get("columns") or [])], f"tables={d.get('tables')} columns={d.get('columns')}")
            check("chat_real_token_usage_positive", all(int(usage.get(k, 0)) > 0 for k in ("promptTokens", "completionTokens", "totalTokens")), usage)
            check("chat_answer_has_sql_fence", "```sql" in (d.get("answer") or "").lower() or "```sql" in (d.get("answer") or ""), (d.get("answer") or "")[:200])
            data_out["chat_sql"] = d.get("sql")
            data_out["chat_rows"] = rows
            data_out["chat_usage"] = usage

        # History persistence check (await spawned async write)
        hist_item = None
        for _ in range(20):
            st, js, text, _ = req_json("GET", "/system/ai/history?page=1&size=5", token=token)
            items = (js.get("data") or {}).get("items") if isinstance(js, dict) else None
            if isinstance(items, list) and items:
                # match latest question
                for it in items:
                    if it.get("question") == question:
                        hist_item = it
                        break
                if hist_item:
                    break
            time.sleep(0.25)
        check("history_persisted_with_sql_and_tokens", isinstance(hist_item, dict) and hist_item.get("success") is True and hist_item.get("sql") == data_out.get("chat_sql") and int(hist_item.get("rowsCount") or 0) >= 1, hist_item)
        data_out["history"] = hist_item

        # SSE streaming real LLM
        q2 = "统计岗位信息表（sys_post）的记录总数，输出 total 一列"
        t0 = time.time()
        st, raw, hdr = req_raw("POST", "/ai/chat/stream", {"question": q2}, token=token, timeout=180)
        sse_ms = int((time.time() - t0) * 1000)
        events = parse_sse(raw)
        ev_names = [e["event"] for e in events]
        deltas = [e["data"].get("text") if isinstance(e.get("data"), dict) else "" for e in events if e["event"] == "delta"]
        delta_text = "".join(deltas)
        final = next((e["data"] for e in events if e["event"] == "result"), None)
        errs = [e["data"] for e in events if e["event"] == "error"]
        data_out["stream"] = {"http": st, "elapsed_ms": sse_ms, "events": ev_names, "delta_chars": len(delta_text), "delta_text": delta_text[:1500], "result": final, "errors": errs}
        check("stream_http_200_sse", st == 200 and "text/event-stream" in (hdr.get("Content-Type") or hdr.get("content-type") or "").lower(), f"http={st} ct={hdr.get('Content-Type')} raw={raw[:300]!r}")
        check("stream_stage_delta_result_ordering", "stage" in ev_names and "delta" in ev_names and "result" in ev_names and not errs and ev_names[-1] == "result", f"events={ev_names} errors={errs}")
        check("stream_real_delta_fenced_sql", "```sql" in delta_text.lower() and "sys_post" in delta_text.lower(), delta_text[:300])
        if isinstance(final, dict):
            frows = final.get("rows") or []
            fusage = final.get("tokenUsage") or {}
            check("stream_final_rows_and_tokens", isinstance(frows, list) and len(frows) >= 1 and float(next(iter(frows[0].values()))) == 5.0 and all(int(fusage.get(k, 0)) > 0 for k in ("promptTokens", "completionTokens", "totalTokens")), f"rows={frows} usage={fusage}")
            data_out["stream_sql"] = final.get("sql")
            data_out["stream_rows"] = frows
            data_out["stream_usage"] = fusage

        # Cross-check DB: history rows for this user have SQL/tokens and no sensitive leakage
        con = sqlite3.connect(str(DB), timeout=10)
        try:
            rows = con.execute("select id, question, sql_text, tables_used, rows_count, success, total_tokens, prompt_tokens, completion_tokens from ai_chat_history where tenant_id=0 and user_id=1 order by id desc limit 4").fetchall()
            data_out["db_history_rows"] = [list(r) for r in rows]
            check("db_history_two_real_rows", len(rows) >= 2 and sum(1 for r in rows if str(r[5]).lower() in ("1", "true") and int(r[6] or 0) > 0) >= 2, rows[:4])
        finally:
            con.close()
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    return finish()


def finish():
    passed = sum(1 for r in results if r["pass"])
    doc = {"passed": passed, "total": len(results), "results": results, "data": data_out}
    OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"G7_RESULT {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
