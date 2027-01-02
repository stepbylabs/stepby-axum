# -*- coding: utf-8 -*-
"""b709 R4：官方 HashiCorp Vault 2.2.3 真实服务 + KV v2 + TLS custom_ca + token_file 验证。
真实验证 stepby [secrets].provider=vault 外部密钥解析、信封加密往返、失败 fail-closed。
"""
import json
import os
import re
import secrets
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
RUN = REPO / "_logs" / "b709_r4_run"
DB = RUN / "data" / "b709_r4.db"
EXE = REPO / "stepby-axum" / "target" / "debug" / "stepby-axum.exe"
VAULT = REPO / "_logs" / "b709_tools" / "vault" / "bin" / "vault.exe"
TLS_DIR = REPO / "_logs" / "b709_tools" / "run" / "vault-tls"
CA = TLS_DIR / "vault-ca.pem"
TOKEN_FILE = REPO / "_logs" / "b709_tools" / "run" / "vault-token.txt"
OUT = REPO / "_logs" / "b709_r4_results.json"

VAULT_ADDR = "https://127.0.0.1:18200"
ROOT_TOKEN = "root-b709"
ORIG_ENC_KEY = "stepby_local_dev_config_enc_key_0123456789abcdef"
ORIG_BACKUP_KEY = "stepby_local_dev_backup_key_0123456789abcdef"
# 测试值运行时生成（或由调用方 env 注入），源码不内嵌高熵凭据字面量（避免 gitleaks 误报真实密钥）；
# 前缀/长度保持与掩码断言一致（sk-b709 开头、足够长度以触发掩码保留首尾）。
WRONG_ENC_KEY = os.environ.get("STEPBY_B709_R4_WRONG_ENC_KEY", "").strip() or (
    "b709_wrong_vault_key_" + secrets.token_hex(10) + "_rotated"
)
API_KEY_PLAINTEXT = os.environ.get("STEPBY_B709_R4_API_KEY", "").strip() or (
    "sk-b709-vault-roundtrip-" + secrets.token_hex(9)
)

results = []
data_out = {}


def check(name, cond, detail=""):
    results.append({"name": name, "pass": bool(cond), "detail": str(detail)[:1600]})
    print(("PASS " if cond else "FAIL ") + name + (f" :: {detail}" if detail and not cond else ""))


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
    for k in ("CONFIG_ENC_KEY", "CONFIG_ENC_KEY_PREVIOUS", "BACKUP_ENCRYPTION_KEY", "BACKUP_ENCRYPTION_KEY_PREVIOUS", "VAULT_TOKEN", "VAULT_TOKEN_FILE", "VAULT_ADDR", "VAULT_CACERT", "REDIS_URL"):
        env.pop(k, None)
    env_file = AXUM / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", line)
            if not m:
                continue
            name = m.group(1)
            if name in ("CONFIG_ENC_KEY", "CONFIG_ENC_KEY_PREVIOUS", "BACKUP_ENCRYPTION_KEY", "BACKUP_ENCRYPTION_KEY_PREVIOUS", "REDIS_URL"):
                continue
            env[name] = m.group(2).strip().strip('"').strip("'")
    return env


def write_token_file(token):
    TOKEN_FILE.write_text(token + "\n", encoding="utf-8")


def vault_kv_put(enc_key, backup_key=ORIG_BACKUP_KEY):
    venv = os.environ.copy()
    venv.update({"VAULT_ADDR": VAULT_ADDR, "VAULT_CACERT": str(CA), "VAULT_TOKEN": ROOT_TOKEN})
    p = subprocess.run(
        [str(VAULT), "kv", "put", "-mount=secret", "stepby", f"config_enc_key={enc_key}", f"backup_encryption_key={backup_key}"],
        env=venv, capture_output=True, text=True, timeout=30,
    )
    if p.returncode != 0:
        raise RuntimeError(f"vault kv put failed: {p.stderr[:500]}")


def write_config(port, *, mode="custom_ca", ca_file=None, vault_addr=VAULT_ADDR, token_file=TOKEN_FILE, token="", timeout=5):
    text = (AXUM / "config" / "config.toml").read_text(encoding="utf-8")
    text = rewrite_section(text, "database", {"url": '"sqlite://./data/b709_r4.db?mode=rwc"'})
    text = rewrite_section(text, "server", {"host": '"127.0.0.1"', "port": str(port)})
    text = rewrite_section(text, "secrets", {
        "provider": '"vault"',
        "file_dir": '""',
        "vault_addr": f'"{vault_addr}"',
        "vault_token": f'"{token}"',
        "vault_token_file": f'"{token_file.as_posix() if token_file else ""}"',
        "vault_namespace": '""',
        "vault_mount": '"secret"',
        "vault_path": '"stepby"',
        "vault_timeout_secs": str(timeout),
    })
    text = rewrite_section(text, "egress_tls", {
        "mode": f'"{mode}"',
        "ca_file": f'"{ca_file.as_posix() if ca_file else ""}"',
        "client_cert_file": '""',
        "client_key_file": '""',
    })
    (RUN / "config" / "config.toml").write_text(text, encoding="utf-8")


def launch(port, log_path, *, env_extra=None):
    env = base_env()
    env.update({
        "DATABASE_URL": "sqlite://./data/b709_r4.db?mode=rwc",
        "REDIS_URL": "",
        "STEPBY_BACKEND_LOG": str(log_path),
    })
    if env_extra:
        env.update(env_extra)
    if log_path.exists():
        log_path.unlink()
    f = open(log_path, "ab")
    proc = subprocess.Popen([str(EXE)], cwd=str(RUN), env=env, stdout=f, stderr=subprocess.STDOUT)
    return proc, f


def wait_health(port, proc, timeout=75):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False, proc.returncode
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                if r.status == 200:
                    return True, 0
        except Exception:
            pass
        time.sleep(0.3)
    return False, None


def wait_exit(proc, timeout=45):
    deadline = time.time() + timeout
    while time.time() < deadline:
        rc = proc.poll()
        if rc is not None:
            return rc
        time.sleep(0.25)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    return None


def stop_proc(proc, f):
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        f.close()
    except Exception:
        pass


def req_json(method, path, body=None, token=None, port=18110, timeout=30):
    h = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                js = json.loads(raw)
            except Exception:
                js = {}
            return resp.status, js, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            js = json.loads(raw)
        except Exception:
            js = {}
        return e.code, js, raw


def login(port):
    st, js, raw = req_json("POST", "/login", {"username": "admin", "password": "admin123", "code": "", "uuid": ""}, port=port)
    return (js.get("token", "") if isinstance(js, dict) else ""), st, raw


def start_positive(tag, port, log_path):
    write_config(port, mode="custom_ca", ca_file=CA, token_file=TOKEN_FILE)
    proc, f = launch(port, log_path)
    ok, rc = wait_health(port, proc)
    log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    return proc, f, ok, rc, log


def main():
    if RUN.exists():
        shutil.rmtree(RUN)
    for sub in ("data", "config", "uploads", "backups", "logs"):
        (RUN / sub).mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{AXUM / 'data' / 'stepby.db'}?mode=ro", uri=True, timeout=15)
    dst = sqlite3.connect(str(DB), timeout=15)
    src.backup(dst)
    src.close()
    c = dst.cursor()
    # clear existing AI secret so update seals a fresh value under Vault-provided key
    c.execute("update sys_config set config_value='' where config_key='sys.ai.api_key'")
    c.execute("update sys_config set config_value='false' where config_key='sys.account.captchaEnabled'")
    dst.commit()
    dst.close()

    # Real Vault server must be live
    try:
        venv = os.environ.copy(); venv.update({"VAULT_ADDR": VAULT_ADDR, "VAULT_CACERT": str(CA), "VAULT_TOKEN": ROOT_TOKEN})
        p = subprocess.run([str(VAULT), "status", "-format=json"], env=venv, capture_output=True, text=True, timeout=15)
        st = json.loads(p.stdout) if p.returncode == 0 else {}
        check("real_vault_server_unsealed_https", p.returncode == 0 and st.get("initialized") is True and st.get("sealed") is False, f"rc={p.returncode} st={st} err={p.stderr[:200]}")
        data_out["vault_version"] = subprocess.run([str(VAULT), "version"], capture_output=True, text=True, timeout=10).stdout.strip()
        data_out["vault_status_cluster"] = st.get("cluster_name")
    except Exception as e:
        check("real_vault_server_unsealed_https", False, str(e))
        return finish()

    # Put secrets + token file
    vault_kv_put(ORIG_ENC_KEY)
    write_token_file(ROOT_TOKEN)

    # 1) Positive startup via real Vault KV v2 + TLS custom_ca + token_file
    proc, f, ok, rc, log = start_positive("positive", 18110, REPO / "_logs" / "b709_r4_backend_positive1.log")
    check("vault_provider_startup_health", ok, f"rc={rc} log_tail={log[-1200:]}")
    check("startup_logs_resolved_secret_key_names", "config_enc_key" in log and "backup_encryption_key" in log and ORIG_ENC_KEY not in log and "root-b709" not in log, log[-1500:])
    data_out["startup_resolved_log"] = [ln.strip() for ln in log.splitlines() if "resolved_keys" in ln or "外部密钥" in ln][:5]
    token = ""
    if ok:
        token, st, raw = login(18110)
        check("admin_login_with_vault_booted_server", bool(token), f"http={st} raw={raw[:300]}")
        if token:
            # Seal fresh API key with Vault-provided config_enc_key
            payload = {
                "enabled": False, "provider": "openai", "baseUrl": "https://api.openai.com/v1",
                "apiKey": API_KEY_PLAINTEXT, "model": "gpt-4o-mini", "allowedTables": ["sys_user"],
            }
            st, js, raw = req_json("PUT", "/system/aiConfig", payload, token=token)
            check("save_ai_config_seals_api_key", st == 200 and isinstance(js, dict) and js.get("code") == 200, f"http={st} raw={raw[:500]}")
            con = sqlite3.connect(str(DB), timeout=10)
            val = con.execute("select config_value from sys_config where config_key='sys.ai.api_key'").fetchone()[0] or ""
            con.close()
            data_out["sealed_api_key_prefix"] = val[:18]
            check("db_api_key_is_envelope_not_plaintext", (val.startswith("enc3:") or val.startswith("enc4:") or val.startswith("enc2:")) and API_KEY_PLAINTEXT not in val, f"val_prefix={val[:24]!r} len={len(val)}")
            st, js, raw = req_json("GET", "/system/aiConfig", token=token)
            cfg = js.get("data") if isinstance(js, dict) else {}
            check("same_boot_can_unseal_and_mask", st == 200 and cfg.get("hasApiKey") is True and isinstance(cfg.get("apiKeyMasked"), str) and "sk-b709" not in raw and API_KEY_PLAINTEXT not in raw, f"cfg={cfg}")
    stop_proc(proc, f)

    # 2) Restart with same Vault key: sealed value must still decrypt (proves runtime key applied)
    proc, f, ok, rc, log = start_positive("restart_same", 18110, REPO / "_logs" / "b709_r4_backend_positive2.log")
    check("restart_with_same_vault_key_healthy", ok, f"rc={rc} log_tail={log[-1200:]}")
    if ok:
        token, st, raw = login(18110)
        check("restart_login_ok", bool(token), f"http={st}")
        if token:
            st, js, raw = req_json("GET", "/system/aiConfig", token=token)
            cfg = js.get("data") if isinstance(js, dict) else {}
            check("restart_decrypts_envelope_saved_under_vault_key", st == 200 and cfg.get("hasApiKey") is True and "sk-b709" not in raw and API_KEY_PLAINTEXT not in raw, f"http={st} cfg={cfg}")
            data_out["masked_after_restart"] = cfg.get("apiKeyMasked")
    stop_proc(proc, f)

    # 3) Rotate Vault secret to a wrong key: restart must NOT decrypt old envelope (proves Vault value drives crypto)
    vault_kv_put(WRONG_ENC_KEY)
    proc, f, ok, rc, log = start_positive("wrong_key", 18110, REPO / "_logs" / "b709_r4_backend_wrongkey.log")
    check("wrong_vault_key_boot_still_healthy_but_decrypt_fails", ok, f"rc={rc} log_tail={log[-1000:]}")
    if ok:
        token, st, raw = login(18110)
        if token:
            st, js, raw = req_json("GET", "/system/aiConfig", token=token)
            cfg = js.get("data") if isinstance(js, dict) else {}
            check("wrong_vault_key_does_not_expose_old_secret", cfg.get("hasApiKey") is False and API_KEY_PLAINTEXT not in raw and not (cfg.get("apiKeyMasked") or "").startswith(("sk-", "enc")) and cfg.get("apiKeyMasked") in ("", None), f"http={st} cfg={cfg} raw={raw[:300]}")
    stop_proc(proc, f)
    vault_kv_put(ORIG_ENC_KEY)

    # 4) Fail-closed negative cases
    # 4a invalid token against real Vault -> HTTP 403
    bad_token_file = RUN / "bad-token.txt"
    bad_token_file.write_text("invalid-b709-token\n", encoding="utf-8")
    write_config(18110, mode="custom_ca", ca_file=CA, token_file=bad_token_file, timeout=5)
    proc, f = launch(18110, REPO / "_logs" / "b709_r4_backend_badtoken.log")
    rc = wait_exit(proc, 45)
    stop_proc(proc, f)
    log = (REPO / "_logs" / "b709_r4_backend_badtoken.log").read_text(encoding="utf-8", errors="replace")
    check("invalid_token_fails_closed_http_403", rc not in (0, None) and "HTTP 403" in log, f"rc={rc} tail={log[-500:]}")

    # 4b wrong CA mode system against self-signed Vault -> TLS failure fail-closed
    write_config(18110, mode="system", ca_file="", token_file=TOKEN_FILE, timeout=4)
    proc, f = launch(18110, REPO / "_logs" / "b709_r4_backend_badca.log")
    rc = wait_exit(proc, 45)
    stop_proc(proc, f)
    log = (REPO / "_logs" / "b709_r4_backend_badca.log").read_text(encoding="utf-8", errors="replace")
    check("untrusted_vault_ca_fails_closed", rc not in (0, None) and "读取 Vault 密钥失败" in log, f"rc={rc} tail={log[-500:]}")

    # 4c Vault unreachable -> network failure fail-closed
    write_config(18110, mode="custom_ca", ca_file=CA, token_file=TOKEN_FILE, vault_addr="https://127.0.0.1:18299", timeout=2)
    proc, f = launch(18110, REPO / "_logs" / "b709_r4_backend_unreachable.log")
    rc = wait_exit(proc, 45)
    stop_proc(proc, f)
    log = (REPO / "_logs" / "b709_r4_backend_unreachable.log").read_text(encoding="utf-8", errors="replace")
    check("unreachable_vault_fails_closed", rc not in (0, None) and ("读取 Vault 密钥失败" in log or "读取 Vault 密钥超时" in log), f"rc={rc} tail={log[-500:]}")

    return finish()


def finish():
    passed = sum(1 for r in results if r["pass"])
    doc = {"passed": passed, "total": len(results), "results": results, "data": data_out}
    OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"R4_RESULT {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
