# -*- coding: utf-8 -*-
"""b654 独立写链路冒烟（仅用于一次隔离 SQLite 探针，禁止指向生产或主库）。

在 b653 基础上扩展：
- 完整租户双用户 fixture（租户管理员角色补齐测试所需写/导出权限，创建部门/角色/两用户）；
- 共享筛选方案可见性矩阵（全租户/部门含子部门/部门不含子部门/自定义角色命中与未命中）、
  分享选项排除本人、私有方案所有权转移；
- b654 修复回归：共享导出模板/订阅按调用者当前有效模块导出权限过滤，
  无权限不可见且提交 403，角色授予导出+任务菜单权限后可见并可提交，
  回收权限后再次不可见；共享列表仍排除本人；
- 公开下载分享边界：过期分钟/次数参数校验、非任务属主不可创建/列表/撤销、
  公开下载成功/次数耗尽拒绝、撤销幂等与撤销后拒绝、并发 maxDownloads=1 仅一次成功；
- dept/role/config 异步导入真实 HTTP：模板字段元数据、预检（合法+失败行）→提交→轮询→
  落库→覆盖更新→落库校验；受保护系统角色行拒绝修改；部门父行后置拓扑导入与子树更新。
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
    "dept_ids": [],
    "role_ids": [],
    "config_ids": [],
}

POST_CODE = f"b654s{TAG}"
POST_NAME = f"b654冒烟岗位{TAG}"
POST_NAME_UPDATED = POST_NAME + "更新"
DICT_TYPE = f"b654d{TAG}"
DICT_NAME = f"b654字典{TAG}"
DICT_LABEL = f"b654项{TAG}"
DICT_VALUE = f"b654v{TAG}"
TEMPLATE_NAME = f"b654模板{TAG}"
TEMPLATE_NAME_UPDATED = TEMPLATE_NAME + "改"
SUBSCRIPTION_NAME = f"b654订阅{TAG}"
TENANT_CODE = f"b654t{TAG}"
TENANT_NAME = f"b654租户{TAG}"
ALICE_USER = f"alice{TAG}"
BOB_USER = f"bob{TAG}"
ALICE_PASSWORD = "Alice@12345"
BOB_PASSWORD = "Bob@12345"
DEPT_ROOT_NAME = f"b654部A{TAG}"
DEPT_CHILD_NAME = f"b654子B{TAG}"
DEPT_GRAND_NAME = f"b654孙C{TAG}"
IMPORT_ROLE_KEY = f"b654r{TAG}"
IMPORT_ROLE_NAME = f"b654角色{TAG}"
IMPORT_ROLE_NAME_UPDATED = IMPORT_ROLE_NAME + "改"
IMPORT_CFG_KEY = f"b654.cfg.{TAG}"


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
    boundary = "----b654" + uuid.uuid4().hex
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
    for cid in list(created["config_ids"]):
        req("DELETE", f"/system/config/{cid}", token)
        req("POST", "/system/recycle/purge", token, {"table": "sys_config", "ids": [cid]})
    for rid in list(created["role_ids"]):
        req("DELETE", f"/system/role/{rid}", token)
        req("POST", "/system/recycle/purge", token, {"table": "sys_role", "ids": [rid]})
    for did in list(reversed(created["dept_ids"])):
        req("DELETE", f"/system/dept/{did}", token)
        req("POST", "/system/recycle/purge", token, {"table": "sys_dept", "ids": [did]})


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
            [POST_CODE, POST_NAME, "5", "正常", "b654 import ok"],
            ["", "缺编码" + TAG, "5", "正常", "b654 import bad"],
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
            [POST_CODE, POST_NAME_UPDATED, "6", "正常", "b654 update ok"],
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
            {"dictName": DICT_NAME, "dictType": DICT_TYPE, "status": "0", "remark": "b654 smoke"},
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
                "remark": "b654 smoke",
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

        # ===== 6. 双用户租户 fixture、共享可见性矩阵、共享导出权限过滤、公开分享边界 =====
        st, b = req(
            "POST",
            "/system/tenant",
            token,
            {
                "tenantName": TENANT_NAME,
                "tenantCode": TENANT_CODE,
                "packageId": 1,
                "contactName": "b654",
                "contactEmail": f"{TENANT_CODE}@example.com",
                "status": "0",
            },
        )
        td = (b.get("data") or {}) if isinstance(b, dict) else {}
        tenant_id = td.get("tenantId")
        tenant_root_dept = td.get("deptId")
        tadmin = td.get("adminUserName")
        tpass = td.get("adminInitPassword")
        check(
            "tenant_create_b654",
            is_ok(st, b) and bool(tenant_id) and bool(tenant_root_dept) and bool(tadmin) and bool(tpass),
            msg(st, b),
        )
        ttoken, tst, tb = login(tadmin, tpass) if tadmin and tpass else (None, 0, {})
        check("tenant_admin_login_b654", bool(ttoken), msg(tst, tb))
        admin_role_id = None
        if ttoken:
            st, b = req("GET", "/system/role/list?pageNum=1&pageSize=100", ttoken)
            t_roles = rows_of(b)
            admin_role = next((r for r in t_roles if r.get("roleKey") == "admin"), None) or (t_roles[0] if t_roles else None)
            admin_role_id = admin_role.get("roleId") if admin_role else None
        check("tenant_admin_role_found", bool(admin_role_id), f"role_id={admin_role_id}")

        st, b = req("GET", "/system/menu/list", token)
        all_menus = rows_of(b)
        menu_id_by_perm = {m.get("perms"): m.get("menuId") for m in all_menus if m.get("perms")}
        task_menu_id = menu_id_by_perm.get("system:task:list")
        operlog_export_menu_id = menu_id_by_perm.get("monitor:operlog:export")
        admin_extra_perms = [
            "system:role:add",
            "system:role:edit",
            "system:dept:add",
            "system:dept:edit",
            "system:user:add",
            "system:user:edit",
            "monitor:operlog:export",
            "monitor:logininfor:export",
            "system:user:export",
            "system:audit-change:export",
            "system:config:edit",
        ]
        admin_extra_ids = [menu_id_by_perm.get(p) for p in admin_extra_perms if menu_id_by_perm.get(p)]
        check(
            "b654_permission_menu_ids_found",
            len(admin_extra_ids) == len(admin_extra_perms) and bool(task_menu_id) and bool(operlog_export_menu_id),
            f"extra={len(admin_extra_ids)} task={task_menu_id} export={operlog_export_menu_id}",
        )
        if admin_role_id:
            st, b = req("GET", f"/system/menu/roleMenuTreeselect/{admin_role_id}", token)
            checked_keys = (b.get("checkedKeys") or []) if isinstance(b, dict) else []
            st, b = req("GET", f"/system/role/{admin_role_id}", token)
            role_old = (b.get("data") or {}) if isinstance(b, dict) else {}
            menu_ids = sorted(set(checked_keys + admin_extra_ids))
            st, b = req(
                "PUT",
                "/system/role",
                token,
                {
                    "roleId": admin_role_id,
                    "roleName": role_old.get("roleName"),
                    "roleKey": role_old.get("roleKey"),
                    "roleSort": role_old.get("roleSort"),
                    "dataScope": role_old.get("dataScope"),
                    "menuCheckStrictly": role_old.get("menuCheckStrictly"),
                    "deptCheckStrictly": role_old.get("deptCheckStrictly"),
                    "status": role_old.get("status"),
                    "remark": role_old.get("remark"),
                    "menuIds": menu_ids,
                    "deptIds": [],
                },
            )
            check("tenant_admin_role_grant_perms", is_ok(st, b), msg(st, b))
            ttoken, _, _ = login(tadmin, tpass)
        # 创建子部门 / 最小角色 / alice+bob
        st, b = req(
            "POST",
            "/system/dept",
            ttoken,
            {"parentId": tenant_root_dept, "deptName": f"子部门{TAG}", "orderNum": 1, "status": "0"},
        )
        st, b = req("GET", "/system/dept/list", ttoken)
        child_dept = next(
            (d for d in rows_of(b) if d.get("parentId") == tenant_root_dept and d.get("deptName") == f"子部门{TAG}"),
            None,
        )
        child_dept_id = child_dept.get("deptId") if child_dept else None
        check("tenant_child_dept_create", bool(child_dept_id), msg(st, b))
        min_role_key = f"min{TAG}"
        st, b = req(
            "POST",
            "/system/role",
            ttoken,
            {
                "roleName": f"最小角色{TAG}",
                "roleKey": min_role_key,
                "roleSort": 5,
                "dataScope": "1",
                "menuCheckStrictly": True,
                "deptCheckStrictly": True,
                "status": "0",
                "menuIds": [],
                "remark": "b654 min",
            },
        )
        check("tenant_min_role_create", is_ok(st, b), msg(st, b))
        st, b = req("GET", "/system/role/list?pageNum=1&pageSize=100", ttoken)
        min_role = next((r for r in rows_of(b) if r.get("roleKey") == min_role_key), None)
        min_role_id = min_role.get("roleId") if min_role else None
        alice_role_id = admin_role_id
        alice_id = bob_id = None
        for uname, nick, pwd, dept_id, rid_role in [
            (ALICE_USER, "爱丽丝", ALICE_PASSWORD, tenant_root_dept, alice_role_id),
            (BOB_USER, "鲍勃", BOB_PASSWORD, child_dept_id, min_role_id),
        ]:
            st, b = req(
                "POST",
                "/system/user",
                ttoken,
                {
                    "deptId": dept_id,
                    "userName": uname,
                    "nickName": nick,
                    "password": pwd,
                    "status": "0",
                    "roleIds": [rid_role] if rid_role else [],
                    "postIds": [],
                },
            )
            st, b = req("GET", f"/system/user/list?pageNum=1&pageSize=20&userName={uname}", ttoken)
            found = next((u for u in rows_of(b) if u.get("userName") == uname), None)
            if uname == ALICE_USER:
                alice_id = found.get("userId") if found else None
            else:
                bob_id = found.get("userId") if found else None
        check(
            "tenant_two_users_created",
            bool(min_role_id) and bool(alice_id) and bool(bob_id) and bool(child_dept_id),
            f"alice={alice_id} bob={bob_id} min_role={min_role_id} child={child_dept_id}",
        )
        atoken, ast, ab = login(ALICE_USER, ALICE_PASSWORD)
        btoken, bst, bb = login(BOB_USER, BOB_PASSWORD)
        st, ainfo = req("GET", "/getInfo", atoken) if atoken else (0, {})
        st, binfo = req("GET", "/getInfo", btoken) if btoken else (0, {})
        a_perms = ainfo.get("permissions") or [] if isinstance(ainfo, dict) else []
        b_perms = binfo.get("permissions") or [] if isinstance(binfo, dict) else []
        check(
            "b654_alice_bob_permissions",
            bool(atoken)
            and bool(btoken)
            and "monitor:operlog:export" in a_perms
            and "monitor:logininfor:export" in a_perms
            and len(b_perms) == 0,
            f"alice={len(a_perms)} bob={len(b_perms)} a_has_operlog={'monitor:operlog:export' in a_perms}",
        )
        # 共享筛选方案可见性矩阵
        def save_scheme(name, extra):
            payload = {"pageKey": "/system/user", "name": name, "query": {"userName": "x"}}
            payload.update(extra)
            return req("POST", "/system/profile/filter-schemes", atoken, payload)

        def shared_scheme_names():
            st2, b2 = req("GET", "/system/profile/filter-schemes/shared?pageKey=%2Fsystem%2Fuser", btoken)
            return [x.get("name") for x in rows_of(b2)], st2, b2

        n_tenant = f"全租户方案{TAG}"
        n_dept_sub = f"部门含子{TAG}"
        n_dept_nosub = f"部门不含子{TAG}"
        n_custom_min = f"角色指定{TAG}"
        n_custom_other = f"角色不指定{TAG}"
        save_scheme(n_tenant, {"shared": True, "shareScope": "tenant"})
        save_scheme(n_dept_sub, {"shared": True, "shareScope": "department", "includeSubDepts": True})
        save_scheme(n_dept_nosub, {"shared": True, "shareScope": "department", "includeSubDepts": False})
        save_scheme(n_custom_min, {"shared": True, "shareScope": "custom", "sharedUserIds": [], "sharedRoleIds": [min_role_id]})
        save_scheme(n_custom_other, {"shared": True, "shareScope": "custom", "sharedUserIds": [], "sharedRoleIds": [alice_role_id]})
        seen, st, b = shared_scheme_names()
        check(
            "b654_shared_scheme_visibility_matrix",
            is_ok(st, b)
            and n_tenant in seen
            and n_dept_sub in seen
            and n_dept_nosub not in seen
            and n_custom_min in seen
            and n_custom_other not in seen,
            f"seen={seen}",
        )
        st, b = req("GET", "/system/profile/filter-schemes/share-options", atoken)
        opts = (b.get("data") or {}) if isinstance(b, dict) else {}
        opt_users = [u.get("userId") for u in (opts.get("users") or [])]
        opt_roles = [r.get("roleId") for r in (opts.get("roles") or [])]
        check(
            "b654_filter_scheme_share_options",
            is_ok(st, b)
            and alice_id not in opt_users
            and bob_id in opt_users
            and min_role_id in opt_roles,
            f"users={opt_users} roles={opt_roles}",
        )
        transfer_name = f"转移方案{TAG}"
        save_scheme(transfer_name, {"shared": False})
        st, b = req("GET", "/system/profile/filter-schemes", atoken)
        priv = next((x for x in rows_of(b) if x.get("name") == transfer_name), None)
        priv_id = priv.get("id") if priv else None
        st, b = req("POST", "/system/profile/filter-schemes/transfer", atoken, {"schemeId": priv_id, "targetUserId": bob_id}) if priv_id else (404, {})
        check("b654_filter_scheme_transfer", is_ok(st, b), msg(st, b))
        st, b = req("GET", "/system/profile/filter-schemes", atoken)
        a_has_transfer = any(x.get("name") == transfer_name for x in rows_of(b))
        st, b = req("GET", "/system/profile/filter-schemes", btoken)
        b_has_transfer = any(x.get("name") == transfer_name for x in rows_of(b))
        check("b654_filter_scheme_transfer_owner_switched", (not a_has_transfer) and b_has_transfer, f"alice={a_has_transfer} bob={b_has_transfer}")

        # 共享导出模板/订阅：无权限不可见且提交 403；授予后可见并可提交；回收后再次不可见
        a_tpl_name = f"b654共享模板{TAG}"
        a_sub_name = f"b654共享订阅{TAG}"
        st, b = req(
            "POST",
            "/system/profile/export-templates",
            atoken,
            {
                "name": a_tpl_name,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 10},
                "fields": ["operId", "title"],
                "shared": True,
                "shareScope": "tenant",
            },
        )
        a_tpl_id = next((x.get("id") for x in rows_of(b) if x.get("name") == a_tpl_name), None)
        check("b654_alice_shared_template_create", is_ok(st, b) and bool(a_tpl_id), msg(st, b))
        st, b = req(
            "POST",
            "/system/profile/export-subscriptions",
            atoken,
            {
                "name": a_sub_name,
                "module": "operlog",
                "filters": {"pageNum": 1, "pageSize": 10},
                "fields": ["operId"],
                "cron": "0 0 9 * * *",
                "enabled": False,
                "notifyChannels": [],
                "shared": True,
                "shareScope": "tenant",
            },
        )
        a_sub_id = next((x.get("id") for x in rows_of(b) if x.get("name") == a_sub_name), None)
        check("b654_alice_shared_subscription_create", is_ok(st, b) and bool(a_sub_id), msg(st, b))
        st, b = req("GET", "/system/profile/export-templates/shared", atoken)
        check(
            "b654_shared_export_template_excludes_self",
            is_ok(st, b) and all(x.get("id") != a_tpl_id for x in rows_of(b)),
            msg(st, b),
        )
        st, b = req("GET", "/system/profile/export-subscriptions/shared", atoken)
        check(
            "b654_shared_export_subscription_excludes_self",
            is_ok(st, b) and all(x.get("id") != a_sub_id for x in rows_of(b)),
            msg(st, b),
        )
        st, b = req("GET", "/system/profile/export-templates/shared", btoken)
        bob_noperm_tpls = [x.get("name") for x in rows_of(b)]
        st2, b2 = req("GET", "/system/profile/export-subscriptions/shared", btoken)
        bob_noperm_subs = [x.get("name") for x in rows_of(b2)]
        check(
            "b654_shared_export_hidden_without_permission",
            is_ok(st, b) and is_ok(st2, b2) and a_tpl_name not in bob_noperm_tpls and a_sub_name not in bob_noperm_subs,
            f"tpls={bob_noperm_tpls} subs={bob_noperm_subs}",
        )
        st, b = req("POST", "/system/async-task/submit", btoken, {"module": "operlog", "filters": {}, "fields": ["operId"]})
        check("b654_bob_export_submit_403_without_permission", st == 403 or (isinstance(b, dict) and b.get("code") == 403), msg(st, b))

        # 授予 Bob 最小角色 task:list + operlog:export 菜单权限
        def set_role_menus(role_id, menu_id_list):
            st2, b2 = req("GET", f"/system/role/{role_id}", token)
            r_old = (b2.get("data") or {}) if isinstance(b2, dict) else {}
            return req(
                "PUT",
                "/system/role",
                token,
                {
                    "roleId": role_id,
                    "roleName": r_old.get("roleName"),
                    "roleKey": r_old.get("roleKey"),
                    "roleSort": r_old.get("roleSort"),
                    "dataScope": r_old.get("dataScope"),
                    "menuCheckStrictly": r_old.get("menuCheckStrictly"),
                    "deptCheckStrictly": r_old.get("deptCheckStrictly"),
                    "status": r_old.get("status"),
                    "remark": r_old.get("remark"),
                    "menuIds": menu_id_list,
                    "deptIds": [],
                },
            )

        st, b = set_role_menus(min_role_id, [x for x in (task_menu_id, operlog_export_menu_id) if x])
        check("b654_bob_role_grant_export", is_ok(st, b), msg(st, b))
        btoken, _, _ = login(BOB_USER, BOB_PASSWORD)
        st, b = req("GET", "/system/profile/export-templates/shared", btoken)
        bob_granted_tpls = [x.get("name") for x in rows_of(b)]
        st2, b2 = req("GET", "/system/profile/export-subscriptions/shared", btoken)
        bob_granted_subs = [x.get("name") for x in rows_of(b2)]
        check(
            "b654_shared_export_visible_after_grant",
            a_tpl_name in bob_granted_tpls and a_sub_name in bob_granted_subs,
            f"tpls={bob_granted_tpls} subs={bob_granted_subs}",
        )
        st, b = req("POST", "/system/async-task/submit", btoken, {"module": "operlog", "filters": {}, "fields": ["operId"]})
        bob_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if bob_task_id:
            created["task_ids"].append(bob_task_id)
        check("b654_bob_export_submit_200_after_grant", is_ok(st, b) and bool(bob_task_id), msg(st, b))
        st, b = set_role_menus(min_role_id, [])
        check("b654_bob_role_revoke_export", is_ok(st, b), msg(st, b))
        btoken, _, _ = login(BOB_USER, BOB_PASSWORD)
        st, b = req("GET", "/system/profile/export-templates/shared", btoken)
        revoked_tpls = [x.get("name") for x in rows_of(b)]
        st2, b2 = req("GET", "/system/profile/export-subscriptions/shared", btoken)
        revoked_subs = [x.get("name") for x in rows_of(b2)]
        check(
            "b654_shared_export_hidden_after_revoke",
            a_tpl_name not in revoked_tpls and a_sub_name not in revoked_subs,
            f"tpls={revoked_tpls} subs={revoked_subs}",
        )
        if a_sub_id:
            st, b = req("DELETE", f"/system/profile/export-subscriptions/{a_sub_id}", atoken)
            check("b654_alice_shared_subscription_cleanup", is_ok(st, b), msg(st, b))
        if a_tpl_id:
            st, b = req("DELETE", f"/system/profile/export-templates/{a_tpl_id}", atoken)
            check("b654_alice_shared_template_cleanup", is_ok(st, b), msg(st, b))

        # 公开下载分享边界与跨用户越权
        st, b = req("POST", "/system/async-task/submit", atoken, {"module": "logininfor"})
        alice_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if alice_task_id:
            created["task_ids"].append(alice_task_id)
        check("b654_alice_logininfor_export_submit", is_ok(st, b) and bool(alice_task_id), msg(st, b))
        alice_task = wait_task(atoken, alice_task_id, timeout=45) if alice_task_id else None
        check("b654_alice_logininfor_export_success", bool(alice_task) and alice_task.get("status") == "success", f"task={alice_task}")
        if alice_task_id:
            for payload in [
                {"taskId": alice_task_id, "expireMinutes": 4, "maxDownloads": 0},
                {"taskId": alice_task_id, "expireMinutes": 10081, "maxDownloads": 0},
                {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": -1},
                {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": 1001},
            ]:
                st, b = req("POST", "/system/profile/download-shares", atoken, payload)
                check(
                    f"b654_share_create_boundary_{payload['expireMinutes']}_{payload['maxDownloads']}",
                    st == 400 or (isinstance(b, dict) and b.get("code") == 400),
                    msg(st, b),
                )
            st, b = req("POST", "/system/profile/download-shares", btoken, {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": 0})
            check("b654_bob_cannot_create_share_for_alice_task", not is_ok(st, b), msg(st, b))
            st, b = req("POST", "/system/profile/download-shares", atoken, {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": 0})
            sd = (b.get("data") or {}) if isinstance(b, dict) else {}
            share_id = (sd.get("share") or {}).get("id")
            share_path = sd.get("sharePath")
            check("b654_share_create_unlimited", is_ok(st, b) and bool(share_id) and bool(share_path), msg(st, b))
            st, b = req("GET", f"/system/profile/download-shares?taskId={alice_task_id}", btoken)
            check(
                "b654_bob_share_list_excludes_alice",
                all(str(x.get("id")) != str(share_id) for x in rows_of(b)) if share_id else False,
                msg(st, b),
            )
            st, b = req("DELETE", f"/system/profile/download-shares/{share_id}", btoken)
            check("b654_bob_cannot_revoke_alice_share", not is_ok(st, b), msg(st, b))
            st, raw, hdrs = req("GET", share_path, raw=True)
            check("b654_public_share_first_download", st == 200 and isinstance(raw, bytes) and len(raw) > 100, f"http={st} bytes={len(raw) if isinstance(raw, bytes) else 0}")
            st, b = req("DELETE", f"/system/profile/download-shares/{share_id}", atoken)
            check("b654_share_revoke", is_ok(st, b), msg(st, b))
            st, b = req("DELETE", f"/system/profile/download-shares/{share_id}", atoken)
            check("b654_share_revoke_idempotent", is_ok(st, b), msg(st, b))
            st, raw, hdrs = req("GET", share_path, raw=True)
            check("b654_public_share_after_revoke_denied", st != 200, f"http={st}")
            # maxDownloads=1 顺序耗尽 + 并发仅一次成功
            st, b = req("POST", "/system/profile/download-shares", atoken, {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": 1})
            sd1 = (b.get("data") or {}) if isinstance(b, dict) else {}
            share_id1 = (sd1.get("share") or {}).get("id")
            share_path1 = sd1.get("sharePath")
            check("b654_share_create_max1", is_ok(st, b) and bool(share_id1) and bool(share_path1), msg(st, b))
            if share_path1:
                st, raw, hdrs = req("GET", share_path1, raw=True)
                check("b654_share_max1_first_ok", st == 200 and len(raw) > 100, f"http={st}")
                st, raw, hdrs = req("GET", share_path1, raw=True)
                check("b654_share_max1_second_denied", st != 200, f"http={st}")
            st, b = req("GET", f"/system/profile/download-shares?taskId={alice_task_id}", atoken)
            cur_share = next((x for x in rows_of(b) if str(x.get("id")) == str(share_id1)), None) if share_id1 else None
            check("b654_share_max1_count_recorded", bool(cur_share) and int(cur_share.get("downloadCount", 0)) == 1, f"share={cur_share}")
            st, b = req("POST", "/system/profile/download-shares", atoken, {"taskId": alice_task_id, "expireMinutes": 60, "maxDownloads": 1})
            sd2 = (b.get("data") or {}) if isinstance(b, dict) else {}
            share_id2 = (sd2.get("share") or {}).get("id")
            share_path2 = sd2.get("sharePath")
            check("b654_share_create_concurrent", is_ok(st, b) and bool(share_id2) and bool(share_path2), msg(st, b))
            if share_path2:
                def hit_share(_idx):
                    s2, r2, _h2 = req("GET", share_path2, raw=True)
                    return s2, len(r2) if isinstance(r2, bytes) else 0

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    share_results = list(pool.map(hit_share, range(2)))
                ok_count = sum(1 for s2, _n in share_results if s2 == 200)
                check("b654_share_concurrent_max1_only_one_success", ok_count == 1, f"results={share_results}")
            for sid_link in [share_id1, share_id2]:
                if sid_link:
                    req("DELETE", f"/system/profile/download-shares/{sid_link}", atoken)

        # ===== 7. dept/role/config 异步导入真实 HTTP 链路 =====
        for mod in ("dept", "role", "config"):
            st, b = req("GET", f"/system/async-import/{mod}/template-fields", token)
            mfields = ((b.get("data") or {}).get("fields") or []) if isinstance(b, dict) else []
            check(f"b654_import_fields_{mod}", is_ok(st, b) and len(mfields) >= 3, msg(st, b))
        # 7.1 部门：父行后置拓扑 + 失败行 + 落库 + 覆盖更新
        dept_rows = [
            ["部门名称", "上级部门路径", "显示顺序", "状态", "负责人"],
            [DEPT_ROOT_NAME, "", "3", "正常", "张三"],
            [DEPT_CHILD_NAME, DEPT_ROOT_NAME, "4", "正常", "李四"],
            [DEPT_GRAND_NAME, f"{DEPT_ROOT_NAME}/{DEPT_CHILD_NAME}", "5", "正常", "王五"],
            ["", "", "1", "正常", ""],
        ]
        dbody, dhdr = multipart({"updateSupport": "false"}, {"file": ("dept_b654.xlsx", make_xlsx(dept_rows))})
        st, b = req("POST", "/system/async-import/dept/precheck", token, body=dbody, headers=dhdr)
        ddata = (b.get("data") or {}) if isinstance(b, dict) else {}
        d_errs = ddata.get("errorList") or []
        check(
            "b654_import_dept_precheck",
            is_ok(st, b)
            and ddata.get("totalRows") == 4
            and ddata.get("validRows") == 3
            and ddata.get("invalidRows") == 1
            and len(d_errs) == 1
            and d_errs[0].get("rowNum") == 5
            and "部门名称" in str(d_errs[0].get("error")),
            msg(st, b) + f" data={ddata}",
        )
        st, b = req("POST", "/system/async-import/dept/submit", token, body=dbody, headers=dhdr)
        dept_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if dept_task_id:
            created["task_ids"].append(dept_task_id)
        check("b654_import_dept_submit", is_ok(st, b) and bool(dept_task_id), msg(st, b))
        dept_task = wait_task(token, dept_task_id, timeout=45) if dept_task_id else None
        check(
            "b654_import_dept_task_success",
            bool(dept_task) and dept_task.get("status") == "success" and "成功导入 3 条" in str(dept_task.get("resultMsg") or ""),
            f"task={dept_task}",
        )
        st, b = req("GET", "/system/dept/list", token)
        t0_depts = rows_of(b)
        d_root = next((d for d in t0_depts if d.get("deptName") == DEPT_ROOT_NAME), None)
        d_child = next((d for d in t0_depts if d.get("deptName") == DEPT_CHILD_NAME), None)
        d_grand = next((d for d in t0_depts if d.get("deptName") == DEPT_GRAND_NAME), None)
        d_root_id = d_root.get("deptId") if d_root else None
        d_child_id = d_child.get("deptId") if d_child else None
        d_grand_id = d_grand.get("deptId") if d_grand else None
        for xid in [d_grand_id, d_child_id, d_root_id]:
            if xid:
                created["dept_ids"].append(xid)
        check(
            "b654_import_dept_persisted_tree",
            bool(d_root_id) and bool(d_child_id) and bool(d_grand_id)
            and d_child.get("parentId") == d_root_id
            and d_grand.get("parentId") == d_child_id
            and str(d_root_id) in str(d_child.get("ancestors") or "")
            and str(d_child_id) in str(d_grand.get("ancestors") or "")
            and d_root.get("leader") == "张三",
            f"root={d_root} child={d_child} grand={d_grand}",
        )
        if d_root_id:
            d_upd_rows = [
                ["部门名称", "上级部门路径", "显示顺序", "状态", "负责人"],
                [DEPT_ROOT_NAME, "", "9", "停用", "赵六"],
            ]
            dub, duh = multipart({"updateSupport": "true"}, {"file": ("dept_upd_b654.xlsx", make_xlsx(d_upd_rows))})
            st, b = req("POST", "/system/async-import/dept/submit", token, body=dub, headers=duh)
            d_upd_tid = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
            if d_upd_tid:
                created["task_ids"].append(d_upd_tid)
            d_upd_task = wait_task(token, d_upd_tid, timeout=45) if d_upd_tid else None
            st, b = req("GET", f"/system/dept/{d_root_id}", token)
            d_after = (b.get("data") or {}) if isinstance(b, dict) else {}
            check(
                "b654_import_dept_update_persisted",
                bool(d_upd_task) and d_upd_task.get("status") == "success"
                and d_after.get("leader") == "赵六"
                and int(d_after.get("orderNum", 0)) == 9
                and str(d_after.get("status")) == "1",
                f"task={d_upd_task} dept={d_after}",
            )
        # 7.2 角色：新建 + 受保护系统角色行拒绝 + 覆盖更新
        role_rows = [
            ["角色名称", "角色权限字符", "显示顺序", "数据范围", "状态", "备注"],
            [IMPORT_ROLE_NAME, IMPORT_ROLE_KEY, "7", "1", "正常", "import"],
            ["超级管理员改", "admin", "8", "1", "正常", "try protected"],
            ["", "", "1", "1", "正常", ""],
        ]
        rbody, rhdr = multipart({"updateSupport": "true"}, {"file": ("role_b654.xlsx", make_xlsx(role_rows))})
        st, b = req("POST", "/system/async-import/role/precheck", token, body=rbody, headers=rhdr)
        rdata = (b.get("data") or {}) if isinstance(b, dict) else {}
        r_errs = rdata.get("errorList") or []
        check(
            "b654_import_role_precheck",
            is_ok(st, b) and rdata.get("totalRows") == 3 and rdata.get("invalidRows") == 1 and len(r_errs) == 1 and r_errs[0].get("rowNum") == 4,
            msg(st, b) + f" data={rdata}",
        )
        st, b = req("POST", "/system/async-import/role/submit", token, body=rbody, headers=rhdr)
        role_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if role_task_id:
            created["task_ids"].append(role_task_id)
        role_task = wait_task(token, role_task_id, timeout=45) if role_task_id else None
        check(
            "b654_import_role_task_success",
            bool(role_task) and role_task.get("status") == "success" and "成功导入 1 条" in str(role_task.get("resultMsg") or ""),
            f"task={role_task}",
        )
        st, b = req("GET", f"/system/role/list?pageNum=1&pageSize=20&roleKey={IMPORT_ROLE_KEY}", token)
        imp_role = next((r for r in rows_of(b) if r.get("roleKey") == IMPORT_ROLE_KEY), None)
        imp_role_id = imp_role.get("roleId") if imp_role else None
        if imp_role_id:
            created["role_ids"].append(imp_role_id)
        st2, b2 = req("GET", "/system/role/1", token)
        admin_role_after = (b2.get("data") or {}) if isinstance(b2, dict) else {}
        check(
            "b654_import_role_persisted_and_protected",
            bool(imp_role_id) and imp_role.get("roleName") == IMPORT_ROLE_NAME and admin_role_after.get("roleName") != "超级管理员改",
            f"role={imp_role} admin={admin_role_after.get('roleName')}",
        )
        if imp_role_id:
            rupd_rows = [
                ["角色名称", "角色权限字符", "显示顺序", "数据范围", "状态", "备注"],
                [IMPORT_ROLE_NAME_UPDATED, IMPORT_ROLE_KEY, "9", "3", "停用", "updated"],
            ]
            rub, ruh = multipart({"updateSupport": "true"}, {"file": ("role_upd_b654.xlsx", make_xlsx(rupd_rows))})
            st, b = req("POST", "/system/async-import/role/submit", token, body=rub, headers=ruh)
            rupd_tid = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
            if rupd_tid:
                created["task_ids"].append(rupd_tid)
            rupd_task = wait_task(token, rupd_tid, timeout=45) if rupd_tid else None
            st, b = req("GET", f"/system/role/{imp_role_id}", token)
            r_after = (b.get("data") or {}) if isinstance(b, dict) else {}
            check(
                "b654_import_role_update_persisted",
                bool(rupd_task) and rupd_task.get("status") == "success"
                and r_after.get("roleName") == IMPORT_ROLE_NAME_UPDATED
                and str(r_after.get("dataScope")) == "3"
                and str(r_after.get("status")) == "1",
                f"task={rupd_task} role={r_after}",
            )
        # 7.3 参数：新建 + 字段校验失败行 + 覆盖更新
        cfg_rows = [
            ["参数名称", "参数键名", "参数键值", "系统内置", "作用域", "租户可见", "租户可改", "备注"],
            [f"b654参数{TAG}", IMPORT_CFG_KEY, "v1", "否", "platform_default", "是", "否", "import"],
            ["bad", f"b654.bad.{TAG}", "v", "maybe", "bogus_scope", "是", "否", "bad row"],
        ]
        cbody, chdr = multipart({"updateSupport": "false"}, {"file": ("cfg_b654.xlsx", make_xlsx(cfg_rows))})
        st, b = req("POST", "/system/async-import/config/precheck", token, body=cbody, headers=chdr)
        cdata = (b.get("data") or {}) if isinstance(b, dict) else {}
        c_errs = cdata.get("errorList") or []
        check(
            "b654_import_config_precheck",
            is_ok(st, b) and cdata.get("totalRows") == 2 and cdata.get("validRows") == 1 and cdata.get("invalidRows") == 1 and len(c_errs) == 1 and c_errs[0].get("rowNum") == 3,
            msg(st, b) + f" data={cdata}",
        )
        st, b = req("POST", "/system/async-import/config/submit", token, body=cbody, headers=chdr)
        cfg_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if cfg_task_id:
            created["task_ids"].append(cfg_task_id)
        cfg_task = wait_task(token, cfg_task_id, timeout=45) if cfg_task_id else None
        check(
            "b654_import_config_task_success",
            bool(cfg_task) and cfg_task.get("status") == "success" and "成功导入 1 条" in str(cfg_task.get("resultMsg") or ""),
            f"task={cfg_task}",
        )
        st, b = req("GET", f"/system/config/list?configKey={urllib.parse.quote(IMPORT_CFG_KEY)}&pageNum=1&pageSize=20", token)
        imp_cfg = next((r for r in rows_of(b) if r.get("configKey") == IMPORT_CFG_KEY), None)
        imp_cfg_id = imp_cfg.get("configId") if imp_cfg else None
        if imp_cfg_id:
            created["config_ids"].append(imp_cfg_id)
        check(
            "b654_import_config_persisted",
            bool(imp_cfg_id)
            and imp_cfg.get("configValue") == "v1"
            and imp_cfg.get("scope") == "platform_default"
            and str(imp_cfg.get("visibleToTenant")) == "1"
            and str(imp_cfg.get("tenantEditable")) == "0",
            f"cfg={imp_cfg}",
        )
        if imp_cfg_id:
            cupd_rows = [
                ["参数名称", "参数键名", "参数键值", "系统内置", "作用域", "租户可见", "租户可改", "备注"],
                [f"b654参数改{TAG}", IMPORT_CFG_KEY, "v2", "否", "platform_default", "是", "否", "updated"],
            ]
            cub, cuh = multipart({"updateSupport": "true"}, {"file": ("cfg_upd_b654.xlsx", make_xlsx(cupd_rows))})
            st, b = req("POST", "/system/async-import/config/submit", token, body=cub, headers=cuh)
            cupd_tid = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
            if cupd_tid:
                created["task_ids"].append(cupd_tid)
            cupd_task = wait_task(token, cupd_tid, timeout=45) if cupd_tid else None
            st, b = req("GET", f"/system/config/{imp_cfg_id}", token)
            c_after = (b.get("data") or {}) if isinstance(b, dict) else {}
            check(
                "b654_import_config_update_persisted",
                bool(cupd_task) and cupd_task.get("status") == "success"
                and c_after.get("configValue") == "v2"
                and c_after.get("configName") == f"b654参数改{TAG}",
                f"task={cupd_task} cfg={c_after}",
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