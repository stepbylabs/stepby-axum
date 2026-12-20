# -*- coding: utf-8 -*-
"""b653 独立写链路冒烟（仅用于一次隔离 SQLite 探针，禁止指向生产或主库）。

在 b652 基础上扩展真实 HTTP 写链路：
- 异步导入模板字段元数据 / 模板子集下载（form-urlencoded）/ 模板字段偏好保存与清除；
- 异步导入预检（合法+失败行）→ 提交 → 任务轮询 → 失败报告下载 → 导入落库 → 覆盖更新导入；
- 导出模板保存/同名覆盖/共享更新/共享列表排除本人/自定义目标校验；
- 导出订阅保存/立即运行 → 异步导出成功 → 站内信通知状态回写；
- 并发提交大导出制造 pending 窗口 → 取消 → 幂等取消 → 重试 → 幂等重试同一子任务 →
  子任务成功 → 成功任务重试 409 → running 取消 409；
- 字典类型+字典数据父子联动软删 → 回收站列表 → 子行单独恢复被上级阻断 →
  先恢复父再恢复子 → 二次删除并逐表彻底删除。
所有断言均来自真实 HTTP 响应与落库结果，不使用 mock。

环境变量：
- STEPBY_SMOKE_BASE（默认 http://127.0.0.1:18084）
- STEPBY_SMOKE_ADMIN_USER / STEPBY_SMOKE_ADMIN_PASSWORD（默认 admin / admin123）
- STEPBY_SMOKE_TAG（默认当前时间 HHMMSS，用于避免重复运行撞业务键）
- STEPBY_SMOKE_OUT（可选；设置后把逐项结果写入 JSON 文件）
"""
import concurrent.futures
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18084").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
TAG = os.environ.get("STEPBY_SMOKE_TAG") or time.strftime("%H%M%S")
OUT = os.environ.get("STEPBY_SMOKE_OUT")
checks = []
created = {
    "task_ids": [],
    "post_ids": [],
    "dict_type_ids": [],
    "dict_data_ids": [],
    "template_ids": [],
    "subscription_ids": [],
}

POST_CODE = f"b653s{TAG}"
POST_NAME = f"b653冒烟岗位{TAG}"
POST_NAME_UPDATED = POST_NAME + "更新"
DICT_TYPE = f"b653d{TAG}"
DICT_NAME = f"b653字典{TAG}"
DICT_LABEL = f"b653项{TAG}"
DICT_VALUE = f"b653v{TAG}"
TEMPLATE_NAME = f"b653模板{TAG}"
TEMPLATE_NAME_UPDATED = TEMPLATE_NAME + "改"
SUBSCRIPTION_NAME = f"b653订阅{TAG}"


def req(method, path, token=None, data=None, form=None, body=None, headers=None, raw=False, timeout=40):
    payload = body
    hdrs = {"Accept": "application/json"}
    if data is not None:
        payload = json.dumps(data).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if form is not None:
        payload = urllib.parse.urlencode(form).encode("utf-8")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    if headers:
        hdrs.update(headers)
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    # 敏感写端点有独立限流；被 429 拒绝说明请求未生效，按 Retry-After 重试是真实客户端语义。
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


def msg(status, body):
    if isinstance(body, dict):
        return f"http={status} code={body.get('code')} msg={str(body.get('msg'))[:160]}"
    return f"http={status} body={str(body)[:160]}"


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


def login(username, password):
    st, b = req("POST", "/login", data={"username": username, "password": password})
    if not is_ok(st, b) or not b.get("token"):
        return None, st, b
    return b["token"], st, b


def multipart(fields, files):
    boundary = "----b653" + uuid.uuid4().hex
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode("utf-8"))
    for k, (fn, content) in files.items():
        out.write(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fn}"\r\n'
                "Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet\r\n\r\n"
            ).encode("utf-8")
        )
        out.write(content)
        out.write(b"\r\n")
    out.write(f"--{boundary}--\r\n".encode("utf-8"))
    return out.getvalue(), {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def make_xlsx(rows):
    def col(n):
        s = ""
        while n:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s

    xml_rows = []
    for ri, row in enumerate(rows, 1):
        cells = []
        for ci, val in enumerate(row, 1):
            ref = f"{col(ci)}{ri}"
            cells.append(f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{escape(str(val))}</t></is></c>')
        xml_rows.append(f'<row r="{ri}">' + "".join(cells) + "</row>")
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        + "".join(xml_rows)
        + "</sheetData></worksheet>"
    )
    wb = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    wbrels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/></Relationships>'
    )
    ct = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/_rels/workbook.xml.rels", wbrels)
        z.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def task_status_of(token, task_id, retries=5):
    """读取任务状态；SQLite 并发写入偶发 5xx/空 data 时短退避重试，避免把瞬时抖动当失败。"""
    for attempt in range(retries):
        st, b = req("GET", f"/system/task/{task_id}", token)
        status = (b.get("data") or {}).get("status") if isinstance(b, dict) else None
        if status:
            return status
        if attempt + 1 < retries:
            time.sleep(0.15)
    return None


def wait_task(token, task_id, timeout=60):
    deadline = time.monotonic() + timeout
    task = None
    while task_id and time.monotonic() < deadline:
        st, b = req("GET", f"/system/task/{task_id}", token)
        task = b.get("data") if isinstance(b, dict) else None
        if task and task.get("status") in ("success", "failed", "cancelled"):
            return task
        time.sleep(0.2)
    return task


def cleanup(token):
    # 业务数据清理：岗位、字典父子、模板/订阅、任务
    for post_id in created["post_ids"]:
        req("DELETE", f"/system/post/{post_id}", token)
        req("POST", "/system/recycle/purge", token, {"table": "sys_post", "ids": [post_id]})
    for did in created["dict_data_ids"]:
        req("POST", "/system/recycle/purge", token, {"table": "sys_dict_data", "ids": [did]})
    for tid in created["dict_type_ids"]:
        req("POST", "/system/recycle/purge", token, {"table": "sys_dict_type", "ids": [tid]})
    for sid in created["subscription_ids"]:
        req("DELETE", f"/system/profile/export-subscriptions/{sid}", token)
    for tid in created["template_ids"]:
        req("DELETE", f"/system/profile/export-templates/{tid}", token)
    if created["task_ids"]:
        ids = ",".join(str(x) for x in sorted(set(created["task_ids"])))
        req("DELETE", f"/system/task/{ids}", token)


def main():
    token, st, b = login(ADMIN_USER, ADMIN_PASSWORD)
    if not check("platform_login", bool(token), msg(st, b)):
        return
    try:
        st, info = req("GET", "/getInfo", token)
        admin_id = ((info.get("user") or {}).get("userId")) if isinstance(info, dict) else None
        check("platform_getInfo", is_ok(st, info) and admin_id is not None, msg(st, info))

        # ===== 1. 模板字段元数据 / 模板下载 / 偏好 =====
        st, b = req("GET", "/system/async-import/post/template-fields", token)
        fields = ((b.get("data") or {}).get("fields")) if isinstance(b, dict) else []
        field_keys = [f.get("key") for f in fields]
        post_code_field = next((f for f in fields if f.get("key") == "postCode"), {})
        check(
            "template_fields_post",
            is_ok(st, b) and "postCode" in field_keys and "postName" in field_keys and post_code_field.get("required") is True,
            msg(st, b),
        )
        st, b = req("GET", "/system/async-import/config/template-fields", token)
        cfg_keys = [f.get("key") for f in ((b.get("data") or {}).get("fields") or [])] if isinstance(b, dict) else []
        check("template_fields_config", is_ok(st, b) and "configKey" in cfg_keys and "configValue" in cfg_keys, msg(st, b))

        st, raw, hdrs = req(
            "POST",
            "/system/async-import/post/template",
            token,
            form={"fields": "postCode,postName,remark"},
            raw=True,
        )
        check(
            "template_download_subset",
            st == 200
            and isinstance(raw, bytes)
            and raw[:2] == b"PK"
            and len(raw) > 1000
            and "spreadsheetml" in (hdrs.get("content-type") or "").lower()
            and "post_import_template.xlsx" in (hdrs.get("content-disposition") or ""),
            f"http={st} bytes={len(raw) if isinstance(raw, bytes) else 0} hdrs={hdrs}",
        )
        st, b = req("POST", "/system/async-import/post/template", token, form={"fields": "postCode,unknownField"})
        check("template_download_unknown_field_400", st == 400 or (isinstance(b, dict) and b.get("code") == 400), msg(st, b))

        st, b = req("PUT", "/system/profile/import-template-prefs/post", token, {"fields": ["postName", "postCode"]})
        prefs = ((b.get("data") or {}).get("prefs") or {}) if isinstance(b, dict) else {}
        check("template_pref_save", is_ok(st, b) and prefs.get("post") == ["postName", "postCode"], msg(st, b))
        st, b = req("GET", "/system/profile/import-template-prefs", token)
        prefs = ((b.get("data") or {}).get("prefs") or {}) if isinstance(b, dict) else {}
        check("template_pref_get", is_ok(st, b) and prefs.get("post") == ["postName", "postCode"], msg(st, b))
        st, b = req("PUT", "/system/profile/import-template-prefs/post", token, {"fields": ["postCode", "nope"]})
        check("template_pref_unknown_field_400", st == 400 or (isinstance(b, dict) and b.get("code") == 400), msg(st, b))
        st, b = req("PUT", "/system/profile/import-template-prefs/post", token, {"fields": []})
        prefs = ((b.get("data") or {}).get("prefs") or {}) if isinstance(b, dict) else {}
        check("template_pref_clear", is_ok(st, b) and "post" not in prefs, msg(st, b))

        # ===== 2. 异步导入：预检（1 合法 + 1 失败）→ 提交 → 报告 → 覆盖更新 =====
        xlsx_rows = [
            ["岗位编码", "岗位名称", "显示顺序", "状态", "备注"],
            [POST_CODE, POST_NAME, "5", "正常", "b653 import ok"],
            ["", "缺编码" + TAG, "5", "正常", "b653 import bad"],
        ]
        body, hdr = multipart({"updateSupport": "false"}, {"file": ("post_import.xlsx", make_xlsx(xlsx_rows))})
        st, b = req("POST", "/system/async-import/post/precheck", token, body=body, headers=hdr)
        data = (b.get("data") or {}) if isinstance(b, dict) else {}
        err_list = data.get("errorList") or []
        check(
            "async_import_precheck",
            is_ok(st, b)
            and data.get("totalRows") == 2
            and data.get("validRows") == 1
            and data.get("invalidRows") == 1
            and len(err_list) == 1
            and err_list[0].get("rowNum") == 3
            and "岗位编码" in str(err_list[0].get("error")),
            msg(st, b) + f" data={data}",
        )
        st, b = req("POST", "/system/async-import/post/submit", token, body=body, headers=hdr)
        import_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        check("async_import_submit", is_ok(st, b) and bool(import_task_id), msg(st, b))
        if import_task_id:
            created["task_ids"].append(import_task_id)
        import_task = wait_task(token, import_task_id, timeout=45)
        check(
            "async_import_task_success",
            bool(import_task)
            and import_task.get("status") == "success"
            and import_task.get("progress") == 100
            and "成功导入 1 条" in str(import_task.get("resultMsg") or ""),
            f"task={import_task}",
        )
        st, raw, hdrs = req("GET", f"/system/async-import/report/{import_task_id}", token, raw=True)
        check(
            "async_import_report_download",
            st == 200
            and isinstance(raw, bytes)
            and raw[:2] == b"PK"
            and len(raw) > 1000
            and "report.xlsx" in (hdrs.get("content-disposition") or ""),
            f"http={st} bytes={len(raw) if isinstance(raw, bytes) else 0} hdrs={hdrs}",
        )
        st, b = req("GET", f"/system/post/list?postCode={POST_CODE}&pageNum=1&pageSize=20", token)
        imported_post = next((r for r in rows_of(b) if r.get("postCode") == POST_CODE), None)
        imported_post_id = imported_post.get("postId") if imported_post else None
        if imported_post_id:
            created["post_ids"].append(imported_post_id)
        check(
            "async_import_post_persisted",
            bool(imported_post_id) and imported_post.get("postName") == POST_NAME,
            msg(st, b),
        )

        # 覆盖更新导入：同一 postCode 改岗位名称，updateSupport=true
        update_rows = [
            ["岗位编码", "岗位名称", "显示顺序", "状态", "备注"],
            [POST_CODE, POST_NAME_UPDATED, "6", "正常", "b653 update ok"],
        ]
        ubody, uhdr = multipart({"updateSupport": "true"}, {"file": ("post_update.xlsx", make_xlsx(update_rows))})
        st, b = req("POST", "/system/async-import/post/precheck", token, body=ubody, headers=uhdr)
        udata = (b.get("data") or {}) if isinstance(b, dict) else {}
        check(
            "async_import_precheck_update",
            is_ok(st, b) and udata.get("totalRows") == 1 and udata.get("validRows") == 1 and udata.get("invalidRows") == 0,
            msg(st, b),
        )
        st, b = req("POST", "/system/async-import/post/submit", token, body=ubody, headers=uhdr)
        update_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        check("async_import_submit_update", is_ok(st, b) and bool(update_task_id), msg(st, b))
        if update_task_id:
            created["task_ids"].append(update_task_id)
        update_task = wait_task(token, update_task_id, timeout=45)
        check(
            "async_import_update_task_success",
            bool(update_task) and update_task.get("status") == "success",
            f"task={update_task}",
        )
        st, b = req("GET", f"/system/post/{imported_post_id}", token) if imported_post_id else (404, {})
        check(
            "async_import_update_persisted",
            is_ok(st, b)
            and (b.get("data") or {}).get("postName") == POST_NAME_UPDATED
            and (b.get("data") or {}).get("postSort") == 6,
            msg(st, b),
        )

        # ===== 3. 导出模板与导出订阅 =====
        st, b = req(
            "POST",
            "/system/profile/export-templates",
            token,
            {
                "name": TEMPLATE_NAME,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 10},
                "fields": ["title"],
                "shared": False,
            },
        )
        tpl_list = b.get("data") or [] if isinstance(b, dict) else []
        tpl = next((x for x in tpl_list if x.get("name") == TEMPLATE_NAME), None)
        tpl_id = tpl.get("id") if tpl else None
        if tpl_id:
            created["template_ids"].append(tpl_id)
        check(
            "export_template_create",
            is_ok(st, b) and bool(tpl_id) and tpl.get("fields") == ["title"] and tpl.get("shared") is False,
            msg(st, b),
        )
        # 同模块同名覆盖保存：同 id、不新增重复项
        st, b = req(
            "POST",
            "/system/profile/export-templates",
            token,
            {
                "name": TEMPLATE_NAME,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 20},
                "fields": ["title", "operId"],
                "shared": False,
            },
        )
        tpl_list = b.get("data") or [] if isinstance(b, dict) else []
        same_name = [x for x in tpl_list if x.get("name") == TEMPLATE_NAME]
        check(
            "export_template_overwrite_same_name",
            is_ok(st, b) and len(same_name) == 1 and same_name[0].get("id") == tpl_id and same_name[0].get("fields") == ["title", "operId"],
            msg(st, b),
        )
        st, b = req(
            "POST",
            "/system/profile/export-templates",
            token,
            {
                "id": tpl_id,
                "name": TEMPLATE_NAME_UPDATED,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 20},
                "fields": ["title", "operId"],
                "shared": True,
                "shareScope": "tenant",
            },
        )
        tpl_list = b.get("data") or [] if isinstance(b, dict) else []
        tpl_updated = next((x for x in tpl_list if x.get("id") == tpl_id), None)
        check(
            "export_template_update_shared",
            is_ok(st, b) and tpl_updated and tpl_updated.get("shared") is True and tpl_updated.get("ownerName") == ADMIN_USER,
            msg(st, b),
        )
        st, b = req("GET", "/system/profile/export-templates/shared", token)
        shared_tpls = b.get("data") or [] if isinstance(b, dict) else []
        check(
            "export_template_shared_list_excludes_self",
            is_ok(st, b) and all(x.get("id") != tpl_id for x in shared_tpls),
            msg(st, b),
        )
        st, b = req("GET", "/system/profile/export-presets/share-options", token)
        opts = b.get("data") or {} if isinstance(b, dict) else {}
        check(
            "export_preset_share_options",
            is_ok(st, b) and isinstance(opts.get("users"), list) and isinstance(opts.get("roles"), list)
            and all(u.get("userId") != admin_id for u in (opts.get("users") or [])),
            msg(st, b),
        )
        st, b = req(
            "POST",
            "/system/profile/export-templates",
            token,
            {
                "id": tpl_id,
                "name": TEMPLATE_NAME_UPDATED,
                "module": "operlog",
                "filters": {"pageNum": 1},
                "fields": ["title"],
                "shared": True,
                "shareScope": "custom",
                "sharedUserIds": [],
                "sharedRoleIds": [],
            },
        )
        check("export_template_custom_empty_target_400", st == 400 or (isinstance(b, dict) and b.get("code") == 400), msg(st, b))

        st, b = req(
            "POST",
            "/system/profile/export-subscriptions",
            token,
            {
                "name": SUBSCRIPTION_NAME,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 10},
                "fields": ["title"],
                "cron": "0 0 9 * * *",
                "enabled": True,
                "notifyChannels": ["site"],
                "shared": True,
                "shareScope": "tenant",
            },
        )
        subs = b.get("data") or [] if isinstance(b, dict) else []
        sub = next((x for x in subs if x.get("name") == SUBSCRIPTION_NAME), None)
        sub_id = sub.get("id") if sub else None
        if sub_id:
            created["subscription_ids"].append(sub_id)
        check(
            "export_subscription_create",
            is_ok(st, b) and bool(sub_id) and sub.get("enabled") is True and sub.get("notifyChannels") == ["site"]
            and sub.get("shared") is True,
            msg(st, b),
        )
        st, b = req("POST", f"/system/profile/export-subscriptions/{sub_id}/run", token)
        run_data = b.get("data") or {} if isinstance(b, dict) else {}
        sub_task_id = run_data.get("taskId")
        if sub_task_id:
            created["task_ids"].append(sub_task_id)
        check(
            "export_subscription_run_now",
            is_ok(st, b) and bool(sub_task_id) and (run_data.get("subscription") or {}).get("lastTaskId") == sub_task_id,
            msg(st, b),
        )
        sub_task = wait_task(token, sub_task_id, timeout=45)
        check(
            "export_subscription_task_success",
            bool(sub_task) and sub_task.get("status") == "success",
            f"task={sub_task}",
        )
        notify_ok = False
        notify_detail = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            st, b = req("GET", "/system/profile/export-subscriptions", token)
            cur = next((x for x in (b.get("data") or []) if x.get("id") == sub_id), None)
            notify_detail = cur
            if cur and cur.get("lastNotifyTaskId") == sub_task_id and cur.get("lastNotifyStatus"):
                notify_ok = cur.get("lastNotifyStatus") == "sent" and not cur.get("lastNotifyError")
                break
            time.sleep(0.2)
        check(
            "export_subscription_notify_site_sent",
            notify_ok,
            f"sub={notify_detail}",
        )
        st, b = req("GET", "/system/profile/export-subscriptions", token)
        cur = next((x for x in (b.get("data") or []) if x.get("id") == sub_id), None)
        st2, b2 = req("GET", "/system/profile/export-templates", token)
        cur_tpl = next((x for x in (b2.get("data") or []) if x.get("id") == tpl_id), None)
        check(
            "export_preset_lists_after_run",
            is_ok(st, b) and cur is not None and cur.get("lastStatus") == "submitted" and cur_tpl is not None,
            msg(st, b),
        )

        # ===== 4. 并发大导出 → pending 取消 → 重试幂等 → 成功/运行中拒绝 =====
        wave_ids = []
        wave_status = {}

        def submit_one(_idx):
            s, bb = req(
                "POST",
                "/system/async-task/submit",
                token,
                {"module": "logininfor", "filters": {"pageNum": 1, "pageSize": 10}},
            )
            tid = (bb.get("data") or {}).get("taskId") if isinstance(bb, dict) else None
            return s, tid, bb

        for _wave in range(2):
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(submit_one, range(16)))
            wave_ids = [r[1] for r in results if r[1]]
            for tid in wave_ids:
                if tid not in created["task_ids"]:
                    created["task_ids"].append(tid)
            wave_status = {}
            for tid in wave_ids:
                wave_status[tid] = task_status_of(token, tid)
            if any(v == "pending" for v in wave_status.values()) and any(v == "running" for v in wave_status.values()):
                break
        pending_ids = [tid for tid, v in wave_status.items() if v == "pending"]
        running_ids = [tid for tid, v in wave_status.items() if v == "running"]
        check(
            "concurrent_export_has_running_and_pending",
            bool(wave_ids) and bool(pending_ids) and bool(running_ids),
            f"statuses={wave_status}",
        )
        cancel_id = pending_ids[0] if pending_ids else None
        child_id = None
        if cancel_id:
            st, b = req("POST", f"/system/task/{cancel_id}/cancel", token)
            check("task_cancel_pending", is_ok(st, b) and (b.get("data") or {}).get("status") == "cancelled", msg(st, b))
            st, b = req("POST", f"/system/task/{cancel_id}/cancel", token)
            check("task_cancel_idempotent", is_ok(st, b) and (b.get("data") or {}).get("status") == "cancelled", msg(st, b))
            st, b = req("POST", f"/system/task/{cancel_id}/retry", token)
            child_id = (b.get("data") or {}).get("taskId")
            if child_id:
                created["task_ids"].append(child_id)
            check("task_retry_cancelled_creates_child", is_ok(st, b) and bool(child_id) and child_id != cancel_id, msg(st, b))
            st, b = req("POST", f"/system/task/{cancel_id}/retry", token)
            check(
                "task_retry_idempotent_same_child",
                is_ok(st, b) and (b.get("data") or {}).get("taskId") == child_id,
                msg(st, b),
            )
            child_task = wait_task(token, child_id, timeout=90)
            check(
                "task_retry_child_success",
                bool(child_task) and child_task.get("status") == "success",
                f"task={child_task}",
            )
            if child_task and child_task.get("status") == "success":
                st, b = req("POST", f"/system/task/{child_id}/retry", token)
                check(
                    "task_retry_success_task_409",
                    st == 409 or (isinstance(b, dict) and b.get("code") == 409),
                    msg(st, b),
                )
        if running_ids:
            st, b = req("POST", f"/system/task/{running_ids[0]}/cancel", token)
            check(
                "task_cancel_running_409",
                st == 409 or (isinstance(b, dict) and b.get("code") == 409),
                msg(st, b),
            )
        if cancel_id:
            # 取消后的任务再取消幂等 / 取消任务的失败报告不应可下载（无报告产物）
            st, b = req("GET", f"/system/async-import/report/{cancel_id}", token)
            check("cancelled_export_has_no_import_report", not is_ok(st, b), msg(st, b))
        # 等待本波全部落终态，避免清理时仍有 worker 在跑
        deadline = time.monotonic() + 90
        pending_left = list(wave_ids) + ([child_id] if child_id else [])
        while pending_left and time.monotonic() < deadline:
            still = []
            for tid in pending_left:
                status = task_status_of(token, tid)
                if status in ("pending", "running") or status is None:
                    still.append(tid)
            pending_left = still
            if pending_left:
                time.sleep(0.3)
        check("concurrent_wave_all_terminal", not pending_left, f"left={pending_left}")
        wave_id_str = ",".join(str(x) for x in sorted(set(wave_ids)))
        st, b = req("DELETE", f"/system/task/{wave_id_str}", token)
        check("concurrent_wave_tasks_cleanup", is_ok(st, b), msg(st, b))
        for tid in wave_ids:
            if tid in created["task_ids"]:
                created["task_ids"].remove(tid)
        if child_id and child_id in created["task_ids"]:
            created["task_ids"].remove(child_id)

        # ===== 5. 字典类型 + 字典数据父子回收站链路 =====
        st, b = req(
            "POST",
            "/system/dict/type",
            token,
            {"dictName": DICT_NAME, "dictType": DICT_TYPE, "status": "0", "remark": "b653 smoke"},
        )
        check("dict_type_create", is_ok(st, b), msg(st, b))
        st, b = req("GET", f"/system/dict/type/list?dictType={DICT_TYPE}&pageNum=1&pageSize=20", token)
        dict_type = next((r for r in rows_of(b) if r.get("dictType") == DICT_TYPE), None)
        dict_type_id = dict_type.get("dictId") if dict_type else None
        if dict_type_id:
            created["dict_type_ids"].append(dict_type_id)
        check("dict_type_list", bool(dict_type_id), msg(st, b))
        st, b = req(
            "POST",
            "/system/dict/data",
            token,
            {
                "dictSort": 1,
                "dictLabel": DICT_LABEL,
                "dictValue": DICT_VALUE,
                "dictType": DICT_TYPE,
                "status": "0",
                "remark": "b653 smoke",
            },
        )
        check("dict_data_create", is_ok(st, b), msg(st, b))
        st, b = req("GET", f"/system/dict/data/list?dictType={DICT_TYPE}&pageNum=1&pageSize=20", token)
        dict_data = next((r for r in rows_of(b) if r.get("dictValue") == DICT_VALUE), None)
        dict_data_id = dict_data.get("dictCode") if dict_data else None
        if dict_data_id:
            created["dict_data_ids"].append(dict_data_id)
        check("dict_data_list", bool(dict_data_id), msg(st, b))

        st, b = req("DELETE", f"/system/dict/type/{dict_type_id}", token) if dict_type_id else (404, {})
        check("dict_type_delete_cascades", is_ok(st, b), msg(st, b))
        st, b = req("GET", f"/system/dict/data/{dict_data_id}", token) if dict_data_id else (404, {})
        check("dict_data_hidden_after_parent_delete", not is_ok(st, b), msg(st, b))
        st, b = req(
            "GET",
            f"/system/recycle/list?table=sys_dict_data&keyword={urllib.parse.quote(DICT_LABEL)}&pageNum=1&pageSize=20",
            token,
        )
        check(
            "recycle_lists_soft_deleted_dict_data",
            is_ok(st, b) and any(int(r.get("id", -1)) == int(dict_data_id) for r in rows_of(b)),
            msg(st, b),
        )
        st, b = req(
            "GET",
            f"/system/recycle/list?table=sys_dict_type&keyword={urllib.parse.quote(DICT_NAME)}&pageNum=1&pageSize=20",
            token,
        )
        check(
            "recycle_lists_soft_deleted_dict_type",
            is_ok(st, b) and any(int(r.get("id", -1)) == int(dict_type_id) for r in rows_of(b)),
            msg(st, b),
        )
        st, b = req("POST", "/system/recycle/restore", token, {"table": "sys_dict_data", "ids": [dict_data_id]})
        rep = (b.get("data") or {}) if isinstance(b, dict) else {}
        skipped = rep.get("skipped") or []
        check(
            "recycle_restore_child_blocked_by_deleted_parent",
            is_ok(st, b)
            and rep.get("restored") == 0
            and any(int(x.get("id", -1)) == int(dict_data_id) and "上级" in str(x.get("reason") or "") for x in skipped),
            msg(st, b) + f" rep={rep}",
        )
        st, b = req("GET", f"/system/dict/data/{dict_data_id}", token)
        check("dict_data_still_hidden_after_blocked_restore", not is_ok(st, b), msg(st, b))

        st, b = req("POST", "/system/recycle/restore", token, {"table": "sys_dict_type", "ids": [dict_type_id]})
        rep = (b.get("data") or {}) if isinstance(b, dict) else {}
        check("recycle_restore_dict_type", is_ok(st, b) and rep.get("restored") == 1, msg(st, b) + f" rep={rep}")
        st, b = req("GET", f"/system/dict/type/{dict_type_id}", token)
        check(
            "dict_type_restored_original_type",
            is_ok(st, b) and (b.get("data") or {}).get("dictType") == DICT_TYPE,
            msg(st, b),
        )
        st, b = req("POST", "/system/recycle/restore", token, {"table": "sys_dict_data", "ids": [dict_data_id]})
        rep = (b.get("data") or {}) if isinstance(b, dict) else {}
        check("recycle_restore_dict_data", is_ok(st, b) and rep.get("restored") == 1, msg(st, b) + f" rep={rep}")
        st, b = req("GET", f"/system/dict/data/{dict_data_id}", token)
        check(
            "dict_data_restored_intact",
            is_ok(st, b)
            and (b.get("data") or {}).get("dictType") == DICT_TYPE
            and (b.get("data") or {}).get("dictValue") == DICT_VALUE,
            msg(st, b),
        )
        # 二次删除后逐表彻底清理（子行先删，父行 text_children 校验通过）
        st, b = req("DELETE", f"/system/dict/type/{dict_type_id}", token)
        st, b = req("POST", "/system/recycle/purge", token, {"table": "sys_dict_data", "ids": [dict_data_id]})
        check("recycle_purge_dict_data", is_ok(st, b) and (b.get("data") or 0) >= 1, msg(st, b))
        st, b = req("POST", "/system/recycle/purge", token, {"table": "sys_dict_type", "ids": [dict_type_id]})
        check("recycle_purge_dict_type", is_ok(st, b) and (b.get("data") or 0) >= 1, msg(st, b))
        st, b = req("GET", f"/system/dict/type/{dict_type_id}", token)
        check("dict_type_gone_after_purge", not is_ok(st, b), msg(st, b))
        st, b = req("GET", f"/system/dict/data/{dict_data_id}", token)
        check("dict_data_gone_after_purge", not is_ok(st, b), msg(st, b))
        created["dict_data_ids"].remove(dict_data_id)
        created["dict_type_ids"].remove(dict_type_id)

        # 删除模板与订阅（正常收尾，不等 cleanup）
        st, b = req("DELETE", f"/system/profile/export-subscriptions/{sub_id}", token)
        check("export_subscription_delete", is_ok(st, b), msg(st, b))
        if sub_id in created["subscription_ids"]:
            created["subscription_ids"].remove(sub_id)
        st, b = req("DELETE", f"/system/profile/export-templates/{tpl_id}", token)
        check("export_template_delete", is_ok(st, b), msg(st, b))
        if tpl_id in created["template_ids"]:
            created["template_ids"].remove(tpl_id)
        st, b = req("GET", "/system/profile/export-templates", token)
        check(
            "export_template_list_after_delete",
            is_ok(st, b) and all(x.get("id") != tpl_id for x in (b.get("data") or [])),
            msg(st, b),
        )
    finally:
        cleanup(token)

    # 清理后校验岗位与任务不残留
    st, b = req("GET", f"/system/post/list?postCode={POST_CODE}&pageNum=1&pageSize=20", token)
    check("cleanup_post_gone", is_ok(st, b) and find_by_code(rows_of(b), POST_CODE) is None, msg(st, b))

    passed = sum(1 for c in checks if c["ok"])
    total = len(checks)
    if OUT:
        Path(OUT).write_text(
            json.dumps({"passed": passed, "total": total, "checks": checks}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    print(f"SUMMARY passed={passed}/{total}")
    if passed != total:
        sys.exit(1)


def find_by_code(rows, code):
    for r in rows:
        if r.get("postCode") == code:
            return r
    return None


if __name__ == "__main__":
    main()