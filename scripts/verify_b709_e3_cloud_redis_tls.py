#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""b709 E3：云托管 Redis TLS 真实握手与鉴权探针（不在本机伪造云 CA 通过）。

用于在业务方/运维提供**真实云托管 Redis TLS 实例与 CA** 后，一条命令完成：
1) Python 侧真实 TLS 握手（按 `STEPBY_REDIS_TLS_IT_*` 约定校验 CA/SNI/证书链）；
2) 真实 Redis AUTH + PING + SET/GET/DEL 往返（与 Rust `#[ignore]` 集成测试同口径）；
3) 可选 `--run-rust-test` 直接执行生产 `init_redis` 链路的
   `db::redis::tests::redis_tls_it_real_handshake`。

环境变量约定（与 `stepby-axum/src/db/redis.rs` 测试完全一致）：
- `STEPBY_REDIS_TLS_IT_URL`：`rediss://[user:password@]host:port[/db]`（必填）；
- `STEPBY_REDIS_TLS_IT_MODE`：`verify_full`（默认）| `url` | `disable`；
- `STEPBY_REDIS_TLS_IT_CA_FILE` / `_CERT_FILE` / `_KEY_FILE`：PEM 路径（可空）；
- `STEPBY_REDIS_TLS_IT_EXPECT`：`ok`（默认）| `reject`；
- `STEPBY_REDIS_TLS_IT_EXPECT_REASON` / `_EXPECT_MAX_MS`：reject 时透传给 Rust 测试断言。

安全：不打印连接串密码、AUTH 内容或完整 URL；报告只输出脱敏后的 host:port 与证书摘要。
退出码：0 = 真实握手/往返 OK；1 = 真实调用 FAIL；2 = 缺环境变量（BLOCKED）。
"""
import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

REPO = Path(__file__).resolve().parents[2]
AXUM = REPO / "stepby-axum"


def redact_url(raw):
    try:
        u = urllib.parse.urlsplit(raw)
        host = u.hostname or "?"
        port = u.port or 6379
        return f"{u.scheme}://{host}:{port}"
    except Exception:
        return "<unparsed-redis-url>"


def resp_cmd(*parts):
    out = [f"*{len(parts)}\r\n".encode()]
    for p in parts:
        b = str(p).encode("utf-8")
        out.append(f"${len(b)}\r\n".encode() + b + b"\r\n")
    return b"".join(out)


def read_reply(sock_file):
    line = sock_file.readline()
    if not line:
        raise RuntimeError("连接被关闭（空响应）")
    prefix, payload = line[:1], line[1:].strip()
    if prefix == b"+":
        return payload.decode("utf-8", "replace")
    if prefix == b"-":
        raise RuntimeError("Redis 返回错误: " + payload.decode("utf-8", "replace")[:200])
    if prefix == b":":
        return int(payload)
    if prefix == b"$":
        n = int(payload)
        if n < 0:
            return None
        data = sock_file.read(n + 2)
        return data[:n].decode("utf-8", "replace")
    if prefix == b"*":
        n = int(payload)
        if n < 0:
            return None
        return [read_reply(sock_file) for _ in range(n)]
    raise RuntimeError(f"未知 RESP 前缀: {prefix!r}")


def cert_summary(der):
    if not der:
        return {}
    try:
        import tempfile

        # Python stdlib 无直接解析 DER 的 API；用临时 PEM 交给 ssl._ssl._test_decode_cert（仅取公开证书字段）
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as f:
            f.write(pem)
            path = f.name
        try:
            info = ssl._ssl._test_decode_cert(path)
            return {
                "subject": info.get("subject"),
                "issuer": info.get("issuer"),
                "subjectAltName": info.get("subjectAltName"),
                "notAfter": info.get("notAfter"),
            }
        finally:
            os.unlink(path)
    except Exception as e:
        return {"decode_error": type(e).__name__}


def probe(args):
    url = os.environ.get("STEPBY_REDIS_TLS_IT_URL", "").strip()
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mode": os.environ.get("STEPBY_REDIS_TLS_IT_MODE", "verify_full").strip() or "verify_full",
        "expect": os.environ.get("STEPBY_REDIS_TLS_IT_EXPECT", "ok").strip() or "ok",
        "url": redact_url(url) if url else "",
        "checks": [],
    }

    def add(name, ok, detail=""):
        report["checks"].append({"name": name, "ok": bool(ok), "detail": str(detail)[:800]})
        print(("PASS " if ok else "FAIL ") + name + (f" :: {detail}" if detail and not ok else ""))

    if not url:
        print("[BLOCKED] 缺少 STEPBY_REDIS_TLS_IT_URL（需真实云托管 Redis TLS 连接串，例如 rediss://:password@host:port）")
        print("E3_SUMMARY status=BLOCKED ok=0 fail=0")
        report["status"] = "BLOCKED"
        report["checks"].append({"name": "env_url", "ok": False, "detail": "missing STEPBY_REDIS_TLS_IT_URL"})
        if args.out:
            Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return 2

    expect_reject = report["expect"] == "reject"
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    port = parsed.port or 6379
    username = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    db = (parsed.path or "").lstrip("/").split("/")[0]
    use_tls = parsed.scheme == "rediss"
    add("url_shape_valid", bool(host) and parsed.scheme in ("rediss", "redis") and (use_tls or report["mode"] == "disable"),
        f"scheme={parsed.scheme} host_present={bool(host)} mode={report['mode']}")

    if report["mode"] != "disable" and not use_tls:
        add("tls_scheme_required", False, "verify_full/url 模式必须使用 rediss:// 连接串")
        report["status"] = "FAIL"
        if args.out:
            Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1

    ca_file = os.environ.get("STEPBY_REDIS_TLS_IT_CA_FILE", "").strip()
    cert_file = os.environ.get("STEPBY_REDIS_TLS_IT_CERT_FILE", "").strip()
    key_file = os.environ.get("STEPBY_REDIS_TLS_IT_KEY_FILE", "").strip()
    for name, path in (("ca_file", ca_file), ("cert_file", cert_file), ("key_file", key_file)):
        if path:
            add(f"{name}_exists", Path(path).is_file(), path)
    if any(not c["ok"] for c in report["checks"]):
        report["status"] = "FAIL"
        if args.out:
            Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return 1

    started = time.time()
    raw_sock = None
    conn = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=args.timeout)
        if use_tls and report["mode"] != "disable":
            if report["mode"] == "disable":
                ctx = ssl._create_unverified_context()
            else:
                ctx = ssl.create_default_context(cafile=ca_file or None)
                ctx.check_hostname = True
                ctx.verify_mode = ssl.CERT_REQUIRED
                # 云托管 Redis 常见入口用 IP 或主机名；用连接时的 host 做 SNI/主机名校验
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                if cert_file or key_file:
                    if not (cert_file and key_file):
                        raise RuntimeError("mTLS 模式必须同时提供 STEPBY_REDIS_TLS_IT_CERT_FILE 与 _KEY_FILE")
                    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
            conn = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_ms = int((time.time() - started) * 1000)
            add("tls_handshake_ok", True, f"{tls_ms}ms")
            report["tls"] = {
                "version": conn.version(),
                "cipher": (conn.cipher() or [None])[0],
                "peer_cert": cert_summary(conn.getpeercert(binary_form=True)),
                "handshake_ms": tls_ms,
            }
        else:
            add("tls_handshake_ok", True, "mode=disable/redis:// 明文（仅测试环境）")
            conn = raw_sock

        f = conn.makefile("rb")
        if password:
            auth_cmd = ("AUTH", username, password) if username else ("AUTH", password)
            conn.sendall(resp_cmd(*auth_cmd))
            add("redis_auth_ok", read_reply(f) == "OK", "AUTH 返回非 OK")
        conn.sendall(resp_cmd("PING"))
        pong = read_reply(f)
        add("redis_ping_pong", pong == "PONG", f"reply={pong!r}")
        if db:
            conn.sendall(resp_cmd("SELECT", db))
            add("redis_select_db", read_reply(f) == "OK", "SELECT 返回非 OK")

        key = f"stepby:b709:e3:probe:{os.getpid()}"
        conn.sendall(resp_cmd("SET", key, "ok", "EX", "30"))
        add("redis_set_ok", read_reply(f) == "OK", "SET 返回非 OK")
        conn.sendall(resp_cmd("GET", key))
        add("redis_get_ok", read_reply(f) == "ok", "GET 回读不一致")
        conn.sendall(resp_cmd("DEL", key))
        add("redis_del_ok", int(read_reply(f) or 0) == 1, "DEL 删除计数不为 1")
        if expect_reject:
            add("expected_reject_observed", False, "EXPECT=reject 但真实 TLS/PING 成功（拒绝场景未按预期失败）")
            report["status"] = "FAIL"
        else:
            report["status"] = "OK" if all(c["ok"] for c in report["checks"]) else "FAIL"
    except Exception as e:
        elapsed_ms = int((time.time() - started) * 1000)
        if expect_reject:
            add("expected_reject_observed", True, f"{type(e).__name__}: {e} ({elapsed_ms}ms)")
            # 稳定诊断码/时延是 Rust 生产实现的口径：由 --run-rust-test 的
            # redis_tls_it_real_handshake 断言；Python 侧只确认确实拒绝，不伪造 Rust 错误码。
            max_ms = os.environ.get("STEPBY_REDIS_TLS_IT_EXPECT_MAX_MS", "").strip()
            max_ok = not max_ms.isdigit() or elapsed_ms <= int(max_ms)
            add("reject_within_budget", max_ok, f"elapsed_ms={elapsed_ms} max_ms={max_ms}")
            report["status"] = "OK" if max_ok else "FAIL"
        else:
            add("tls_or_redis_probe", False, f"{type(e).__name__}: {e} ({elapsed_ms}ms)")
            report["status"] = "FAIL"
    finally:
        for obj in (conn, raw_sock):
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                pass

    if args.run_rust_test:
        env = os.environ.copy()
        try:
            p = subprocess.run(
                [
                    "cargo", "test", "--locked", "--offline", "--lib",
                    "db::redis::tests::redis_tls_it_real_handshake", "--", "--ignored", "--nocapture",
                ],
                cwd=str(AXUM), env=env, timeout=args.rust_timeout,
            )
            add("rust_production_init_redis_test", p.returncode == 0, f"cargo_exit={p.returncode}")
            if p.returncode != 0:
                report["status"] = "FAIL"
        except subprocess.TimeoutExpired:
            # 冷编译/链接测试二进制可能超过预算；超时要落成可复核 FAIL，而不是未捕获堆栈
            add(
                "rust_production_init_redis_test",
                False,
                f"cargo_timeout={args.rust_timeout}s（可增大 --rust-timeout，冷编译通常需 5–10 分钟）",
            )
            report["status"] = "FAIL"

    ok = sum(1 for c in report["checks"] if c["ok"])
    fail = sum(1 for c in report["checks"] if not c["ok"])
    print(f"E3_SUMMARY status={report['status']} ok={ok} fail={fail}")
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if report["status"] == "OK" else 1


def main():
    parser = argparse.ArgumentParser(description="b709 E3 real managed Redis TLS handshake/auth probe")
    parser.add_argument("--timeout", type=float, default=8.0, help="TLS/Redis 连接超时秒（默认 8s）")
    parser.add_argument("--run-rust-test", action="store_true", help="额外执行生产 init_redis 的 Rust #[ignore] 集成测试")
    parser.add_argument("--rust-timeout", type=int, default=600, help="--run-rust-test 的 cargo 超时秒（默认 600s，覆盖冷编译链接）")
    parser.add_argument("--out", default="", help="可选 JSON 报告路径")
    args = parser.parse_args()
    return probe(args)


if __name__ == "__main__":
    sys.exit(main())
