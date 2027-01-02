# -*- coding: utf-8 -*-
"""E2b 外部通道凭据就绪探针（真实出站调用，仅用于一次企业验收/试点准入）。

覆盖当前已实现/待企业凭据验收的通道：
- 企业微信 OAuth/应用（gettoken，可选 agent/get）：STEPBY_E2B_WECOM_CORP_ID / STEPBY_E2B_WECOM_CORP_SECRET / STEPBY_E2B_WECOM_AGENT_ID
- 企业微信群机器人：STEPBY_E2B_WECOM_ROBOT_WEBHOOK（加 --send-test-message 才真实发送）
- 飞书自建应用：STEPBY_E2B_FEISHU_APP_ID / STEPBY_E2B_FEISHU_APP_SECRET
- 钉钉应用：STEPBY_E2B_DINGTALK_CLIENT_ID（或 APP_KEY）/ STEPBY_E2B_DINGTALK_CLIENT_SECRET（或 APP_SECRET）
- 钉钉群机器人：STEPBY_E2B_DINGTALK_ROBOT_WEBHOOK / STEPBY_E2B_DINGTALK_ROBOT_SECRET（加 --send-test-message 才真实发送）
- 微信公众号：STEPBY_E2B_WECHAT_APP_ID / STEPBY_E2B_WECHAT_APP_SECRET
- 企业 OIDC IdP：STEPBY_E2B_OIDC_ISSUER（可选 CLIENT_ID/CLIENT_SECRET 只做配置完整性记录）
- 试点用户：STEPBY_E2B_PILOT_USERS（逗号分隔的 5–10 个账号/标识，仅核对规模，不登录用户）

官方公开测试凭据：--wecom-official-test 使用微信开放文档固定测试企业 corpid/secret
（企业微信小程序开发文档，仅用于 gettoken 连通验证；不能替代企业应用与消息发送验收）。

不输出任何 token/secret/webhook 明文；真实调用失败即 FAIL，缺凭据/缺动作标记 BLOCKED/SKIPPED。
退出码：0 = 至少一项真实 OK 且无 FAIL；1 = 存在 FAIL；2 = 无真实 OK（全部阻塞/跳过）。
"""
import argparse
import base64
import hashlib
import hmac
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

# 微信开放文档《企业微信小程序开发》固定测试企业账号（仅用于 code2session 调试等价 gettoken 连通验证）
WECOM_OFFICIAL_TEST_CORP_ID = "ww17f8d10783494584"
WECOM_OFFICIAL_TEST_SECRET = "i5t-rh8bXeNCgihcYPrG9ZPpWkivzPJ69sv570osk6I"

probes = []


def add(name, status, detail, **extra):
    row = {"name": name, "status": status, "detail": detail}
    row.update(extra)
    probes.append(row)
    print(f"[{status}] {name}: {detail}")


def http_json(method, url, payload=None, timeout=20):
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        status = e.code
    try:
        js = json.loads(raw)
    except Exception:
        js = {}
    return status, js, raw


def mask_len(val):
    return f"len={len(val)}" if isinstance(val, str) and val else "missing"


def check_wecom(args):
    corp_id = os.environ.get("STEPBY_E2B_WECOM_CORP_ID", "").strip()
    secret = os.environ.get("STEPBY_E2B_WECOM_CORP_SECRET", "").strip()
    agent_id = os.environ.get("STEPBY_E2B_WECOM_AGENT_ID", "").strip()
    scope = "enterprise"
    if not corp_id and not secret and args.wecom_official_test:
        corp_id, secret = WECOM_OFFICIAL_TEST_CORP_ID, WECOM_OFFICIAL_TEST_SECRET
        scope = "vendor_public_test_credential"
    if not corp_id or not secret:
        add("wecom_oauth_token", "BLOCKED", "缺少 STEPBY_E2B_WECOM_CORP_ID/STEPBY_E2B_WECOM_CORP_SECRET（可用 --wecom-official-test 做厂商公开测试连通）")
        return
    url = "https://qyapi.weixin.qq.com/cgi-bin/gettoken?" + urllib.parse.urlencode({"corpid": corp_id, "corpsecret": secret})
    try:
        status, js, raw = http_json("GET", url)
    except Exception as e:
        add("wecom_oauth_token", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("errcode") == 0 and js.get("access_token"):
        add("wecom_oauth_token", "OK", f"gettoken 成功 errcode=0 expires_in={js.get('expires_in')} token_{mask_len(js.get('access_token'))}", scope=scope)
        if agent_id and scope == "enterprise":
            aurl = "https://qyapi.weixin.qq.com/cgi-bin/agent/get?" + urllib.parse.urlencode({"access_token": js["access_token"], "agentid": agent_id})
            ast, ajs, _ = http_json("GET", aurl)
            if ast == 200 and ajs.get("errcode") == 0:
                add("wecom_agent_get", "OK", f"agent/get 成功 agentid={agent_id}")
            else:
                add("wecom_agent_get", "FAIL", f"agent/get 失败 http={ast} errcode={ajs.get('errcode')} errmsg={ajs.get('errmsg')}")
    else:
        add("wecom_oauth_token", "FAIL", f"gettoken 失败 http={status} errcode={js.get('errcode')} errmsg={js.get('errmsg')}")


def check_wecom_robot(args):
    webhook = os.environ.get("STEPBY_E2B_WECOM_ROBOT_WEBHOOK", "").strip()
    if not webhook:
        add("wecom_robot_webhook", "BLOCKED", "缺少 STEPBY_E2B_WECOM_ROBOT_WEBHOOK（群机器人 webhook）")
        return
    if not args.send_test_message:
        add("wecom_robot_webhook", "SKIPPED", "webhook 已配置；真实发送需显式加 --send-test-message（会产生群消息）")
        return
    try:
        status, js, _ = http_json("POST", webhook, {"msgtype": "text", "text": {"content": "stepby E2b 外部通道探测（b709）"}})
    except Exception as e:
        add("wecom_robot_webhook", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("errcode") == 0:
        add("wecom_robot_webhook", "OK", "企微群机器人真实发送成功 errcode=0")
    else:
        add("wecom_robot_webhook", "FAIL", f"企微群机器人发送失败 http={status} errcode={js.get('errcode')} errmsg={js.get('errmsg')}")


def check_feishu():
    app_id = os.environ.get("STEPBY_E2B_FEISHU_APP_ID", "").strip()
    app_secret = os.environ.get("STEPBY_E2B_FEISHU_APP_SECRET", "").strip()
    if not app_id or not app_secret:
        add("feishu_tenant_token", "BLOCKED", "缺少 STEPBY_E2B_FEISHU_APP_ID/STEPBY_E2B_FEISHU_APP_SECRET的飞书自建应用凭据")
        return
    try:
        status, js, _ = http_json("POST", "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal", {"app_id": app_id, "app_secret": app_secret})
    except Exception as e:
        add("feishu_tenant_token", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("code") == 0 and js.get("tenant_access_token"):
        add("feishu_tenant_token", "OK", f"tenant_access_token 成功 code=0 expire={js.get('expire')} token_{mask_len(js.get('tenant_access_token'))}")
    else:
        add("feishu_tenant_token", "FAIL", f"失败 http={status} code={js.get('code')} msg={js.get('msg')}")


def check_dingtalk():
    client_id = os.environ.get("STEPBY_E2B_DINGTALK_CLIENT_ID", "").strip() or os.environ.get("STEPBY_E2B_DINGTALK_APP_KEY", "").strip()
    client_secret = os.environ.get("STEPBY_E2B_DINGTALK_CLIENT_SECRET", "").strip() or os.environ.get("STEPBY_E2B_DINGTALK_APP_SECRET", "").strip()
    if not client_id or not client_secret:
        add("dingtalk_access_token", "BLOCKED", "缺少 STEPBY_E2B_DINGTALK_CLIENT_ID/CLIENT_SECRET（或 APP_KEY/APP_SECRET）")
        return
    try:
        status, js, _ = http_json("POST", "https://api.dingtalk.com/v1.0/oauth2/accessToken", {"appKey": client_id, "appSecret": client_secret})
    except Exception as e:
        add("dingtalk_access_token", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("accessToken"):
        add("dingtalk_access_token", "OK", f"accessToken 成功 expireIn={js.get('expireIn')} token_{mask_len(js.get('accessToken'))}")
    else:
        add("dingtalk_access_token", "FAIL", f"失败 http={status} code={js.get('code')} message={js.get('message')}")


def check_dingtalk_robot(args):
    webhook = os.environ.get("STEPBY_E2B_DINGTALK_ROBOT_WEBHOOK", "").strip()
    secret = os.environ.get("STEPBY_E2B_DINGTALK_ROBOT_SECRET", "").strip()
    if not webhook:
        add("dingtalk_robot_webhook", "BLOCKED", "缺少 STEPBY_E2B_DINGTALK_ROBOT_WEBHOOK（群机器人 webhook）")
        return
    if not args.send_test_message:
        add("dingtalk_robot_webhook", "SKIPPED", "webhook 已配置；真实发送需显式加 --send-test-message（会产生群消息）")
        return
    url = webhook
    if secret:
        ts = str(int(time.time() * 1000))
        string_to_sign = f"{ts}\n{secret}".encode("utf-8")
        sign = base64.b64encode(hmac.new(secret.encode("utf-8"), string_to_sign, hashlib.sha256).digest()).decode("utf-8")
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}timestamp={ts}&sign={urllib.parse.quote_plus(sign)}"
    try:
        status, js, _ = http_json("POST", url, {"msgtype": "text", "text": {"content": "stepby E2b 外部通道探测（b709）"}})
    except Exception as e:
        add("dingtalk_robot_webhook", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("errcode") == 0:
        add("dingtalk_robot_webhook", "OK", "钉钉群机器人真实发送成功 errcode=0")
    else:
        add("dingtalk_robot_webhook", "FAIL", f"钉钉群机器人发送失败 http={status} errcode={js.get('errcode')} errmsg={js.get('errmsg')}")


def check_wechat():
    app_id = os.environ.get("STEPBY_E2B_WECHAT_APP_ID", "").strip()
    app_secret = os.environ.get("STEPBY_E2B_WECHAT_APP_SECRET", "").strip()
    if not app_id or not app_secret:
        add("wechat_stable_token", "BLOCKED", "缺少 STEPBY_E2B_WECHAT_APP_ID/STEPBY_E2B_WECHAT_APP_SECRET（微信公众号）")
        return
    try:
        status, js, _ = http_json("POST", "https://api.weixin.qq.com/cgi-bin/stable_token", {"grant_type": "client_credential", "appid": app_id, "secret": app_secret, "force_refresh": False})
    except Exception as e:
        add("wechat_stable_token", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    if status == 200 and js.get("access_token"):
        add("wechat_stable_token", "OK", f"stable_token 成功 expires_in={js.get('expires_in')} token_{mask_len(js.get('access_token'))}")
    else:
        add("wechat_stable_token", "FAIL", f"失败 http={status} errcode={js.get('errcode')} errmsg={js.get('errmsg')}")


def check_oidc():
    issuer = os.environ.get("STEPBY_E2B_OIDC_ISSUER", "").strip().rstrip("/")
    if not issuer:
        add("oidc_discovery", "BLOCKED", "缺少 STEPBY_E2B_OIDC_ISSUER（真实企业 IdP）")
        return
    client_id = os.environ.get("STEPBY_E2B_OIDC_CLIENT_ID", "").strip()
    client_secret = os.environ.get("STEPBY_E2B_OIDC_CLIENT_SECRET", "").strip()
    try:
        status, js, _ = http_json("GET", issuer + "/.well-known/openid-configuration")
    except Exception as e:
        add("oidc_discovery", "FAIL", f"网络错误: {type(e).__name__}: {e}")
        return
    needed = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    missing = [k for k in needed if not isinstance(js.get(k), str) or not js.get(k)]
    bad_https = [k for k in needed if k != "issuer" and isinstance(js.get(k), str) and js.get(k) and not js.get(k).startswith("https://")]
    if status == 200 and not missing and not bad_https:
        add("oidc_discovery", "OK", f"discovery 成功 issuer={js.get('issuer')} endpoints_https=true client_creds_configured={bool(client_id and client_secret)}")
    else:
        add("oidc_discovery", "FAIL", f"discovery 失败 http={status} missing={missing} non_https={bad_https}")


def check_pilot():
    raw = os.environ.get("STEPBY_E2B_PILOT_USERS", "").strip()
    users = [u.strip() for u in raw.split(",") if u.strip()] if raw else []
    if len(users) >= 5:
        add("pilot_roster", "OK", f"试点名单已提供人数={len(users)}（仅核对规模，不代表已完成真实试点验收）", count=len(users))
    else:
        add("pilot_roster", "BLOCKED", f"试点用户不足：当前 {len(users)} 人，要求 5–10 名真实试点用户账号/标识与验收窗口")


def main():
    parser = argparse.ArgumentParser(description="stepby E2b external channel credential readiness probe")
    parser.add_argument("--wecom-official-test", action="store_true", help="使用微信开放文档公开固定测试企业凭据做企微 gettoken 连通验证")
    parser.add_argument("--send-test-message", action="store_true", help="允许向已配置的企微/钉钉群机器人真实发送一条测试消息")
    parser.add_argument("--out", default="", help="可选：写 JSON 报告路径")
    args = parser.parse_args()

    check_wecom(args)
    check_wecom_robot(args)
    check_feishu()
    check_dingtalk()
    check_dingtalk_robot(args)
    check_wechat()
    check_oidc()
    check_pilot()

    ok = sum(1 for p in probes if p["status"] == "OK")
    fail = sum(1 for p in probes if p["status"] == "FAIL")
    blocked = sum(1 for p in probes if p["status"] == "BLOCKED")
    skipped = sum(1 for p in probes if p["status"] == "SKIPPED")
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "summary": {"ok": ok, "fail": fail, "blocked": blocked, "skipped": skipped},
        "probes": probes,
    }
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"E2B_SUMMARY ok={ok} fail={fail} blocked={blocked} skipped={skipped}")
    if fail:
        return 1
    if ok == 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
