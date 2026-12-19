# -*- coding: utf-8 -*-
"""独立写链路冒烟 + 租户隔离探针（仅用于一次性隔离库，禁止指向生产或主库）。

覆盖：岗位 CRUD→回收站恢复→彻底删除、公告 CRUD、参数 CRUD 与配置键读取、
异步导出→下载→公开分享链接→公开下载→撤销、租户创建→租户管理员登录→
跨租户读隔离（岗位/公告/用户/租户列表）→租户私有配置 CRUD→平台专属端点 403。
所有断言均为真实 HTTP 请求与响应，不使用 mock。

环境变量：
- STEPBY_SMOKE_BASE（默认 http://127.0.0.1:18083）
- STEPBY_SMOKE_ADMIN_USER / STEPBY_SMOKE_ADMIN_PASSWORD（默认 admin / admin123）
- STEPBY_SMOKE_TAG（默认当前时间 HHMMSS，用于避免重复运行撞业务键）
- STEPBY_SMOKE_OUT（可选；设置后把逐项结果写入 JSON 文件）
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18083").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
TAG = os.environ.get("STEPBY_SMOKE_TAG") or time.strftime("%H%M%S")
OUT = os.environ.get("STEPBY_SMOKE_OUT")
checks = []
created = {"post_ids": [], "notice_ids": [], "config_ids": [], "task_ids": [], "tenant_ids": [], "user_ids": []}

POST_CODE = f"b652_smoke_{TAG}"
ISO_CODE = f"b652_iso_{TAG}"
POST_NAME = f"b652冒烟岗位{TAG}"
POST_NAME_UPDATED = POST_NAME + "改"
ISO_POST_NAME = f"b652隔离岗位{TAG}"
NOTICE_TITLE = f"b652冒烟公告{TAG}"
NOTICE_TITLE_UPDATED = NOTICE_TITLE + "改"
CFG_KEY = f"b652.smoke.{TAG}.key"
TENANT_KEY = f"b652.tenant.{TAG}.key"
TENANT_CODE = f"b652smoke{TAG}"
TENANT_NAME = f"b652冒烟租户{TAG}"


def req(method, path, token=None, data=None, raw=False, timeout=20):
    body = None
    headers = {"Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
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
    checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:500]})
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f" :: {detail}"))
    return bool(cond)


def is_ok(status, body):
    return status == 200 and isinstance(body, dict) and body.get("code") == 200


def msg(status, body):
    if isinstance(body, dict):
        return f"http={status} code={body.get('code')} msg={str(body.get('msg'))[:120]}"
    return f"http={status} body={str(body)[:120]}"


def login(username, password):
    st, b = req("POST", "/login", data={"username": username, "password": password})
    if not is_ok(st, b) or not b.get("token"):
        return None, st, b
    return b["token"], st, b


def rows_of(body):
    if isinstance(body, dict):
        if isinstance(body.get("rows"), list):
            return body["rows"]
        d = body.get("data")
        if isinstance(d, dict) and isinstance(d.get("rows"), list):
            return d["rows"]
        if isinstance(d, list):
            return d
    return []


def find_by(rows, key, value):
    for r in rows:
        if str(r.get(key)) == str(value):
            return r
    return None


def get_post(token, post_id):
    return req("GET", f"/system/post/{post_id}", token)


def recycle_rows(token, table, keyword):
    st, b = req("GET", f"/system/recycle/list?table={table}&keyword={urllib.parse.quote(keyword)}&pageNum=1&pageSize=50", token)
    return st, b, rows_of(b)


def main():
    # 0. 平台管理员登录
    token, st, b = login(ADMIN_USER, ADMIN_PASSWORD)
    if not check("platform_login", bool(token), msg(st, b)):
        return
    st, info = req("GET", "/getInfo", token)
    check("platform_getInfo", is_ok(st, info) and info.get("user", {}).get("userName") == ADMIN_USER, msg(st, info))

    # 1. 岗位 CRUD -> 软删 -> 回收站恢复 -> 再删 -> 彻底删除
    post_code = POST_CODE
    st, b = req("POST", "/system/post", token, {
        "postCode": post_code, "postName": POST_NAME, "postSort": 99,
        "status": "0", "remark": "b652 write smoke",
    })
    check("post_create", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/post/list?postCode={post_code}&pageNum=1&pageSize=20", token)
    post = find_by(rows_of(b), "postCode", post_code)
    post_id = post.get("postId") if post else None
    check("post_list_after_create", bool(post_id), msg(st, b))
    if post_id:
        created["post_ids"].append(post_id)
    st, b = req("GET", f"/system/post/{post_id}", token)
    check("post_get", is_ok(st, b) and b.get("data", {}).get("postName") == POST_NAME, msg(st, b))
    st, b = req("PUT", "/system/post", token, {
        "postId": post_id, "postCode": post_code, "postName": POST_NAME_UPDATED,
        "postSort": 98, "status": "0", "remark": "b652 updated",
    })
    check("post_update", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/post/{post_id}", token)
    check("post_get_after_update", is_ok(st, b) and b.get("data", {}).get("postName") == POST_NAME_UPDATED
          and b.get("data", {}).get("postSort") == 98, msg(st, b))
    st, b = req("DELETE", f"/system/post/{post_id}", token)
    check("post_soft_delete", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/post/{post_id}", token)
    check("post_get_after_delete_not_found", not is_ok(st, b), msg(st, b))
    st, b, rrows = recycle_rows(token, "sys_post", POST_NAME_UPDATED)
    check("post_in_recycle", is_ok(st, b) and any(int(r.get("id", -1)) == int(post_id) for r in rrows), msg(st, b) + f" rows={rrows[:2]}")
    st, b = req("POST", "/system/recycle/restore", token, {"table": "sys_post", "ids": [post_id]})
    rep = b.get("data", {}) if isinstance(b, dict) else {}
    check("post_recycle_restore", is_ok(st, b) and rep.get("restored") == 1, msg(st, b))
    st, b = req("GET", f"/system/post/{post_id}", token)
    check("post_get_after_restore", is_ok(st, b) and b.get("data", {}).get("postName") == POST_NAME_UPDATED, msg(st, b))
    st, b = req("DELETE", f"/system/post/{post_id}", token)
    check("post_soft_delete_again", is_ok(st, b), msg(st, b))
    st, b = req("POST", "/system/recycle/purge", token, {"table": "sys_post", "ids": [post_id]})
    check("post_recycle_purge", is_ok(st, b) and (b.get("data") or 0) >= 1, msg(st, b))
    st, b = req("GET", f"/system/post/{post_id}", token)
    check("post_get_after_purge_not_found", not is_ok(st, b), msg(st, b))

    # 1b. 隔离用平台岗位（租户管理员不可见/不可取）
    iso_code = ISO_CODE
    st, b = req("POST", "/system/post", token, {
        "postCode": iso_code, "postName": ISO_POST_NAME, "postSort": 1, "status": "0", "remark": "b652 isolation",
    })
    check("iso_post_create", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/post/list?postCode={iso_code}&pageNum=1&pageSize=20", token)
    iso_post = find_by(rows_of(b), "postCode", iso_code)
    iso_post_id = iso_post.get("postId") if iso_post else None
    if iso_post_id:
        created["post_ids"].append(iso_post_id)
    check("iso_post_list", bool(iso_post_id), msg(st, b))

    # 2. 公告 CRUD
    title = NOTICE_TITLE
    st, b = req("POST", "/system/notice", token, {
        "noticeTitle": title, "noticeType": "1", "noticeContent": "b652 smoke notice content", "status": "0",
    })
    check("notice_create", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/notice/list?noticeTitle={urllib.parse.quote(title)}&pageNum=1&pageSize=20", token)
    notice = find_by(rows_of(b), "noticeTitle", title)
    notice_id = notice.get("noticeId") if notice else None
    if notice_id:
        created["notice_ids"].append(notice_id)
    check("notice_list_after_create", bool(notice_id), msg(st, b))
    st, b = req("GET", f"/system/notice/{notice_id}", token)
    check("notice_get", is_ok(st, b) and b.get("data", {}).get("noticeTitle") == title, msg(st, b))
    st, b = req("PUT", "/system/notice", token, {
        "noticeId": notice_id, "noticeTitle": title + "改", "noticeType": "2",
        "noticeContent": "updated content", "status": "0",
    })
    check("notice_update", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/notice/{notice_id}", token)
    check("notice_get_after_update", is_ok(st, b) and b.get("data", {}).get("noticeTitle") == title + "改"
          and b.get("data", {}).get("status") == "0", msg(st, b))

    # 3. 参数 CRUD + configKey 读取（平台公告/参数在租户隔离校验期间保持启用存活，避免用已删行做隔离断言）
    cfg_key = CFG_KEY
    st, b = req("POST", "/system/config", token, {
        "configName": "b652冒烟参数", "configKey": cfg_key, "configValue": "v1",
        "configType": "N", "remark": "b652 smoke config",
    })
    check("config_create", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/config/list?configKey={cfg_key}&pageNum=1&pageSize=20", token)
    cfg = find_by(rows_of(b), "configKey", cfg_key)
    cfg_id = cfg.get("configId") if cfg else None
    if cfg_id:
        created["config_ids"].append(cfg_id)
    check("config_list_after_create", bool(cfg_id), msg(st, b))
    st, b = req("GET", f"/system/config/configKey/{urllib.parse.quote(cfg_key)}", token)
    check("config_get_key_v1", is_ok(st, b) and b.get("data") == "v1", msg(st, b))
    st, b = req("PUT", "/system/config", token, {
        "configId": cfg_id, "configName": "b652冒烟参数改", "configKey": cfg_key,
        "configValue": "v2", "configType": "N", "remark": "b652 updated",
    })
    check("config_update", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/config/configKey/{urllib.parse.quote(cfg_key)}", token)
    check("config_get_key_v2", is_ok(st, b) and b.get("data") == "v2", msg(st, b))

    # 4. 异步导出 -> 完成 -> 下载 -> 分享 -> 公开下载 -> 撤销
    st, b = req("POST", "/system/async-task/submit", token, {
        "module": "operlog", "filters": {"pageNum": 1, "pageSize": 10},
    })
    task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
    check("async_export_submit", is_ok(st, b) and bool(task_id), msg(st, b))
    if task_id:
        created["task_ids"].append(task_id)
    task = None
    deadline = time.monotonic() + 30
    while task_id and time.monotonic() < deadline:
        st, b = req("GET", f"/system/task/{task_id}", token)
        task = b.get("data") if isinstance(b, dict) else None
        if task and task.get("status") in ("success", "failed", "cancelled"):
            break
        time.sleep(0.3)
    check("async_export_reaches_success", bool(task) and task.get("status") == "success", f"task={task}")
    st, raw, hdrs = req("GET", f"/system/async-task/{task_id}/download", token, raw=True)
    check("async_export_download", st == 200 and len(raw) > 100, f"http={st} bytes={len(raw) if raw else 0}")
    st, b = req("POST", "/system/profile/download-shares", token, {
        "taskId": task_id, "expireMinutes": 60, "maxDownloads": 2,
    })
    share_data = b.get("data") if isinstance(b, dict) else None
    token_plain = share_data.get("token") if share_data else None
    share_id = (share_data.get("share") or {}).get("id") if share_data else None
    share_path = share_data.get("sharePath") if share_data else None
    check("download_share_create", is_ok(st, b) and bool(token_plain) and bool(share_id), msg(st, b))
    if share_path:
        st, raw, hdrs = req("GET", share_path, raw=True)
        check("download_share_public_download", st == 200 and len(raw) > 100, f"http={st} bytes={len(raw) if raw else 0}")
    st, b = req("DELETE", f"/system/profile/download-shares/{share_id}", token)
    check("download_share_revoke", is_ok(st, b), msg(st, b))
    if share_path:
        st, raw, hdrs = req("GET", share_path, raw=True)
        check("download_share_after_revoke_denied", st != 200, f"http={st} body={raw[:100]}")

    # 5. 创建租户 + 租户管理员登录 + 隔离
    tcode = TENANT_CODE
    st, b = req("POST", "/system/tenant", token, {
        "tenantName": TENANT_NAME, "tenantCode": tcode, "packageId": 1,
        "contactName": "b652", "contactEmail": f"{TENANT_CODE}@example.com", "status": "0",
    })
    tdata = b.get("data") if isinstance(b, dict) else None
    tenant_id = tdata.get("tenantId") if tdata else None
    tadmin = tdata.get("adminUserName") if tdata else None
    tpass = tdata.get("adminInitPassword") if tdata else None
    check("tenant_create", is_ok(st, b) and bool(tenant_id) and bool(tadmin) and bool(tpass), msg(st, b))
    if tenant_id:
        created["tenant_ids"].append(tenant_id)
    ttoken = None
    if tadmin and tpass:
        ttoken, tst, tb = login(tadmin, tpass)
        check("tenant_admin_login", bool(ttoken), msg(tst, tb))
    if ttoken:
        st, b = req("GET", "/getInfo", ttoken)
        check("tenant_admin_getInfo", is_ok(st, b) and b.get("user", {}).get("userName") == tadmin, msg(st, b))
        # 租户管理员默认角色具备 list/query 权限
        st, b = req("GET", "/system/post/list?pageNum=1&pageSize=100", ttoken)
        tposts = rows_of(b)
        check("tenant_post_list_scope", is_ok(st, b) and find_by(tposts, "postCode", iso_code) is None,
              f"count={len(tposts)} has_platform={find_by(tposts, 'postCode', iso_code) is not None}")
        st, b = req("GET", f"/system/post/{iso_post_id}", ttoken)
        check("tenant_cannot_get_platform_post", not is_ok(st, b), msg(st, b))
        st, b = req("GET", "/system/user/list?pageNum=1&pageSize=100", ttoken)
        urows = rows_of(b)
        check("tenant_user_list_scope", is_ok(st, b) and find_by(urows, "userName", ADMIN_USER) is None and len(urows) == 1,
              f"rows={[u.get('userName') for u in urows]}")
        st, b = req("GET", "/system/user/1", ttoken)
        check("tenant_cannot_get_platform_admin", not is_ok(st, b), msg(st, b))
        st, b = req("GET", "/system/notice/list?pageNum=1&pageSize=100", ttoken)
        check("tenant_notice_list_excludes_platform", is_ok(st, b) and find_by(rows_of(b), "noticeTitle", title + "改") is None, msg(st, b))
        st, b = req("GET", "/system/tenant/list?pageNum=1&pageSize=20", ttoken)
        trows = rows_of(b)
        check("tenant_list_scope_self_only", is_ok(st, b) and len(trows) == 1 and str(trows[0].get("tenantId")) == str(tenant_id),
              f"rows={[(r.get('tenantId'), r.get('tenantCode')) for r in trows]} total={b.get('total') if isinstance(b, dict) else '?'}")
        st, b = req("GET", "/system/tenant/package/options", ttoken)
        check("tenant_platform_only_endpoint_denied", not is_ok(st, b), msg(st, b))
        # 租户自助参数 CRUD（TENANT_SELF_SERVICE_PERMS 应已授予）
        tkey = TENANT_KEY
        st, b = req("POST", "/system/config", ttoken, {
            "configName": "b652租户参数", "configKey": tkey, "configValue": "tv1",
            "configType": "N", "remark": "tenant self-service",
        })
        check("tenant_config_create", is_ok(st, b), msg(st, b))
        st, b = req("GET", f"/system/config/list?configKey={tkey}&pageNum=1&pageSize=20", ttoken)
        tcfg = find_by(rows_of(b), "configKey", tkey)
        tcfg_id = tcfg.get("configId") if tcfg else None
        check("tenant_config_list_own", bool(tcfg_id), msg(st, b))
        st, b = req("GET", f"/system/config/{cfg_id}", ttoken)
        check("tenant_cannot_get_platform_private_config", not is_ok(st, b), msg(st, b))
        if tcfg_id:
            st, b = req("PUT", "/system/config", ttoken, {
                "configId": tcfg_id, "configName": "b652租户参数改", "configKey": tkey,
                "configValue": "tv2", "configType": "N", "remark": "tenant update",
            })
            check("tenant_config_update", is_ok(st, b), msg(st, b))
            st, b = req("DELETE", f"/system/config/{tcfg_id}", ttoken)
            check("tenant_config_delete", is_ok(st, b), msg(st, b))

    # 平台公告/参数在租户隔离校验完成后再删除，确保隔离断言面对的是存活平台数据
    st, b = req("DELETE", f"/system/notice/{notice_id}", token)
    check("notice_delete", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/notice/{notice_id}", token)
    check("notice_get_after_delete_not_found", not is_ok(st, b), msg(st, b))
    st, b = req("DELETE", f"/system/config/{cfg_id}", token)
    check("config_delete", is_ok(st, b), msg(st, b))
    st, b = req("GET", f"/system/config/{cfg_id}", token)
    check("config_get_after_delete_not_found", not is_ok(st, b), msg(st, b))

    # 清理隔离岗位（物理删走回收站 purge）
    if iso_post_id:
        st, b = req("DELETE", f"/system/post/{iso_post_id}", token)
        st, b = req("POST", "/system/recycle/purge", token, {"table": "sys_post", "ids": [iso_post_id]})
        check("cleanup_iso_post", is_ok(st, b), msg(st, b))

    passed = sum(1 for c in checks if c["ok"])
    total = len(checks)
    if OUT:
        Path(OUT).write_text(json.dumps({"passed": passed, "total": total, "checks": checks}, ensure_ascii=False, indent=2),
                             encoding="utf-8")
    print(f"SUMMARY passed={passed}/{total}")
    if passed != total:
        sys.exit(1)


if __name__ == "__main__":
    main()