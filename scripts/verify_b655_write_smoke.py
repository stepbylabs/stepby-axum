# -*- coding: utf-8 -*-
"""b655 独立写链路冒烟（仅用于隔离 SQLite 探针，禁止指向生产或主库）。

覆盖 b655 两项真实缺陷修复与租户运行态旁路门禁：
1. 用户同步/异步导入覆盖更新权限一致性：
   - 仅有 system:user:import、无 system:user:edit 的平台账号可新增导入（同步/异步），
     但 updateSupport=1/true 的同步导入、异步预检/异步提交全部 403；
   - 授予 system:user:edit 后同步/异步覆盖更新成功并真实改写用户姓名；
2. 租户运行态非 HTTP 旁路门禁：
   - 租户停用后公开下载分享链接返回 404（不外带数据），恢复启用后同一链接恢复 200；
   - 停用后租户管理员会话立即失效，恢复后可重新登录；
   - 调度订阅/终态通知/异步 worker/SCIM/OAuth 门禁由 b655 单测与形状锁覆盖。

环境变量：
- STEPBY_SMOKE_BASE（默认 http://127.0.0.1:18085）
- STEPBY_SMOKE_ADMIN_USER / STEPBY_SMOKE_ADMIN_PASSWORD（默认 admin / admin123）
- STEPBY_SMOKE_TAG（默认当前时间 HHMMSS）
- STEPBY_SMOKE_OUT（可选；逐项结果写入 JSON）
"""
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
from xml.sax.saxutils import escape

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

BASE = os.environ.get("STEPBY_SMOKE_BASE", "http://127.0.0.1:18085").rstrip("/")
ADMIN_USER = os.environ.get("STEPBY_SMOKE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("STEPBY_SMOKE_ADMIN_PASSWORD", "admin123")
TAG = os.environ.get("STEPBY_SMOKE_TAG") or time.strftime("%H%M%S")
OUT = os.environ.get("STEPBY_SMOKE_OUT")
checks = []
created = {
    "task_ids": [],
    "role_ids": [],
    "user_ids": [],
    "tenant_ids": [],
    "share_ids": [],
    "template_ids": [],
    "subscription_ids": [],
}

IMP_ROLE_KEY = f"b655imp{TAG}"
IMP_ROLE_NAME = f"b655导入角色{TAG}"
IMP_USER = f"imp{TAG}"
IMP_PASSWORD = "Importer@12345"
IMPORT_USER = f"impu{TAG}"
IMPORT_USER_NICK = f"导入用户{TAG}"
IMPORT_USER_NICK_2 = f"导入用户改{TAG}"
IMPORT_USER_NICK_3 = f"导入用户改三{TAG}"
SYNC_USER = f"syncu{TAG}"
TENANT_CODE = f"b655t{TAG}"
TENANT_NAME = f"b655租户{TAG}"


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


def is_forbidden(status, body):
    return status == 403 or (isinstance(body, dict) and body.get("code") == 403)


def msg(status, body):
    if isinstance(body, dict):
        return f"http={status} code={body.get('code')} msg={str(body.get('msg'))[:180]}"
    return f"http={status} body={str(body)[:180]}"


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
    boundary = "----b655" + uuid.uuid4().hex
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


def user_xlsx(rows):
    return make_xlsx([["登录名称", "用户姓名"]] + rows)


def find_user(admin_token, username):
    st, b = req("GET", f"/system/user/list?pageNum=1&pageSize=20&userName={urllib.parse.quote(username)}", admin_token)
    return next((u for u in rows_of(b) if u.get("userName") == username), None)


def cleanup(admin_token):
    for sid in list(created["share_ids"]):
        try:
            req("DELETE", f"/system/profile/download-shares/{sid}", admin_token)
        except Exception:
            pass
    for sid in list(created["subscription_ids"]):
        try:
            req("DELETE", f"/system/profile/export-subscriptions/{sid}", admin_token)
        except Exception:
            pass
    for tid in list(created["template_ids"]):
        try:
            req("DELETE", f"/system/profile/export-templates/{tid}", admin_token)
        except Exception:
            pass
    if created["task_ids"]:
        ids = ",".join(str(x) for x in sorted(set(created["task_ids"])))
        try:
            req("DELETE", f"/system/task/{ids}", admin_token)
        except Exception:
            pass
    for uid in list(created["user_ids"]):
        try:
            req("DELETE", f"/system/user/{uid}", admin_token)
        except Exception:
            pass
    for rid in list(created["role_ids"]):
        try:
            req("DELETE", f"/system/role/{rid}", admin_token)
        except Exception:
            pass
    for tid in list(created["tenant_ids"]):
        try:
            req("PUT", "/system/tenant/changeStatus", admin_token, {"tenantId": tid, "status": "0"})
            req("DELETE", f"/system/tenant/{tid}", admin_token)
        except Exception:
            pass


def main():
    token, st, b = login(ADMIN_USER, ADMIN_PASSWORD)
    if not check("platform_login", bool(token), msg(st, b)):
        return
    try:
        st, info = req("GET", "/getInfo", token)
        admin_id = ((info.get("user") or {}).get("userId")) if isinstance(info, dict) else None
        check("platform_getInfo", is_ok(st, info) and admin_id is not None, msg(st, info))

        # ===== 1. 平台「仅导入」角色与用户 =====
        st, b = req("GET", "/system/menu/list", token)
        all_menus = rows_of(b)
        menu_id_by_perm = {m.get("perms"): m.get("menuId") for m in all_menus if m.get("perms")}
        import_menu_id = menu_id_by_perm.get("system:user:import")
        edit_menu_id = menu_id_by_perm.get("system:user:edit")
        task_query_menu_id = menu_id_by_perm.get("system:task:query")
        logininfor_export_menu_id = menu_id_by_perm.get("monitor:logininfor:export")
        check(
            "b655_menu_ids_found",
            all(x is not None for x in [import_menu_id, edit_menu_id, task_query_menu_id, logininfor_export_menu_id]),
            f"import={import_menu_id} edit={edit_menu_id} task_query={task_query_menu_id} logexport={logininfor_export_menu_id}",
        )
        st, b = req("GET", "/system/dept/list", token)
        depts = rows_of(b)
        root_dept_id = depts[0].get("deptId") if depts else None
        check("b655_root_dept_found", bool(root_dept_id), f"dept={root_dept_id}")

        st, b = req(
            "POST",
            "/system/role",
            token,
            {
                "roleName": IMP_ROLE_NAME,
                "roleKey": IMP_ROLE_KEY,
                "roleSort": 8,
                "dataScope": "1",
                "menuCheckStrictly": True,
                "deptCheckStrictly": True,
                "status": "0",
                "menuIds": [x for x in [import_menu_id, task_query_menu_id] if x is not None],
                "remark": "b655 import-only",
            },
        )
        check("b655_import_role_create", is_ok(st, b), msg(st, b))
        st, b = req("GET", "/system/role/list?pageNum=1&pageSize=100", token)
        imp_role = next((r for r in rows_of(b) if r.get("roleKey") == IMP_ROLE_KEY), None)
        imp_role_id = imp_role.get("roleId") if imp_role else None
        if imp_role_id:
            created["role_ids"].append(imp_role_id)
        check("b655_import_role_found", bool(imp_role_id), f"role={imp_role_id}")

        st, b = req(
            "POST",
            "/system/user",
            token,
            {
                "deptId": root_dept_id,
                "userName": IMP_USER,
                "nickName": "仅导入账号",
                "password": IMP_PASSWORD,
                "status": "0",
                "roleIds": [imp_role_id] if imp_role_id else [],
                "postIds": [],
            },
        )
        imp_user = find_user(token, IMP_USER)
        imp_user_id = imp_user.get("userId") if imp_user else None
        if imp_user_id:
            created["user_ids"].append(imp_user_id)
        check("b655_import_user_create", is_ok(st, b) and bool(imp_user_id), msg(st, b))

        imp_token, ist, ib = login(IMP_USER, IMP_PASSWORD)
        check("b655_import_user_login", bool(imp_token), msg(ist, ib))
        st, info = req("GET", "/getInfo", imp_token) if imp_token else (0, {})
        perms = (info.get("permissions") or []) if isinstance(info, dict) else []
        check(
            "b655_import_user_permissions",
            "system:user:import" in perms and "system:user:edit" not in perms,
            f"perms={perms[:20]}",
        )

        # ===== 2. 无 edit 权限：新增导入成功，覆盖更新同步/异步全部 403 =====
        create_body, create_hdr = multipart(
            {"updateSupport": "false"},
            {"file": ("user_create.xlsx", user_xlsx([[IMPORT_USER, IMPORT_USER_NICK]]))},
        )
        st, b = req("POST", "/system/async-import/user/precheck", imp_token, body=create_body, headers=create_hdr)
        check("b655_async_precheck_create_allowed", is_ok(st, b) and (b.get("data") or {}).get("validRows") == 1, msg(st, b))
        st, b = req("POST", "/system/async-import/user/submit", imp_token, body=create_body, headers=create_hdr)
        create_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if create_task_id:
            created["task_ids"].append(create_task_id)
        check("b655_async_submit_create_allowed", is_ok(st, b) and bool(create_task_id), msg(st, b))
        create_task = wait_task(imp_token, create_task_id, timeout=45) if create_task_id else None
        check(
            "b655_async_create_task_success",
            bool(create_task) and create_task.get("status") == "success",
            f"task={create_task}",
        )
        imported = find_user(token, IMPORT_USER)
        imported_id = imported.get("userId") if imported else None
        if imported_id:
            created["user_ids"].append(imported_id)
        check(
            "b655_async_create_user_persisted",
            bool(imported_id) and imported.get("nickName") == IMPORT_USER_NICK,
            f"user={imported}",
        )

        update_body, update_hdr = multipart(
            {"updateSupport": "true"},
            {"file": ("user_update.xlsx", user_xlsx([[IMPORT_USER, IMPORT_USER_NICK_2]]))},
        )
        st, b = req("POST", "/system/async-import/user/precheck", imp_token, body=update_body, headers=update_hdr)
        check("b655_async_precheck_update_forbidden_without_edit", is_forbidden(st, b), msg(st, b))
        st, b = req("POST", "/system/async-import/user/submit", imp_token, body=update_body, headers=update_hdr)
        check("b655_async_submit_update_forbidden_without_edit", is_forbidden(st, b), msg(st, b))

        sync_update_body, sync_update_hdr = multipart(
            {},
            {"file": ("user_sync_update.xlsx", user_xlsx([[IMPORT_USER, IMPORT_USER_NICK_2]]))},
        )
        st, b = req(
            "POST",
            "/system/user/importData?updateSupport=1",
            imp_token,
            body=sync_update_body,
            headers=sync_update_hdr,
        )
        check("b655_sync_import_update_forbidden_without_edit", is_forbidden(st, b), msg(st, b))
        unchanged = find_user(token, IMPORT_USER)
        check(
            "b655_import_user_not_modified_by_forbidden_update",
            bool(unchanged) and unchanged.get("nickName") == IMPORT_USER_NICK,
            f"user={unchanged}",
        )

        sync_create_body, sync_create_hdr = multipart(
            {},
            {"file": ("user_sync_create.xlsx", user_xlsx([[SYNC_USER, "同步新增用户"]]))},
        )
        st, b = req("POST", "/system/user/importData?updateSupport=0", imp_token, body=sync_create_body, headers=sync_create_hdr)
        check("b655_sync_import_create_allowed", is_ok(st, b), msg(st, b))
        sync_user = find_user(token, SYNC_USER)
        if sync_user:
            created["user_ids"].append(sync_user.get("userId"))
        check("b655_sync_import_user_persisted", bool(sync_user), f"user={sync_user}")

        # ===== 3. 授予 edit 权限后：同步/异步覆盖更新成功 =====
        st, b = req("GET", f"/system/role/{imp_role_id}", token)
        role_old = (b.get("data") or {}) if isinstance(b, dict) else {}
        st, b = req(
            "PUT",
            "/system/role",
            token,
            {
                "roleId": imp_role_id,
                "roleName": role_old.get("roleName") or IMP_ROLE_NAME,
                "roleKey": role_old.get("roleKey") or IMP_ROLE_KEY,
                "roleSort": role_old.get("roleSort", 8),
                "dataScope": role_old.get("dataScope", "1"),
                "menuCheckStrictly": role_old.get("menuCheckStrictly", True),
                "deptCheckStrictly": role_old.get("deptCheckStrictly", True),
                "status": role_old.get("status", "0"),
                "remark": role_old.get("remark", "b655 import-only"),
                "menuIds": [x for x in [import_menu_id, task_query_menu_id, edit_menu_id] if x is not None],
                "deptIds": [],
            },
        )
        check("b655_import_role_grant_edit", is_ok(st, b), msg(st, b))
        imp_token, ist, ib = login(IMP_USER, IMP_PASSWORD)
        st, info = req("GET", "/getInfo", imp_token) if imp_token else (0, {})
        perms2 = (info.get("permissions") or []) if isinstance(info, dict) else []
        check(
            "b655_import_user_has_edit_after_grant",
            bool(imp_token) and "system:user:edit" in perms2,
            f"perms={perms2[:20]}",
        )

        st, b = req(
            "POST",
            "/system/user/importData?updateSupport=1",
            imp_token,
            body=sync_update_body,
            headers=sync_update_hdr,
        )
        after_sync = find_user(token, IMPORT_USER)
        check(
            "b655_sync_import_update_allowed_with_edit",
            is_ok(st, b) and bool(after_sync) and after_sync.get("nickName") == IMPORT_USER_NICK_2,
            msg(st, b) + f" user={after_sync}",
        )

        update_body3, update_hdr3 = multipart(
            {"updateSupport": "true"},
            {"file": ("user_update3.xlsx", user_xlsx([[IMPORT_USER, IMPORT_USER_NICK_3]]))},
        )
        st, b = req("POST", "/system/async-import/user/precheck", imp_token, body=update_body3, headers=update_hdr3)
        check("b655_async_precheck_update_allowed_with_edit", is_ok(st, b), msg(st, b))
        st, b = req("POST", "/system/async-import/user/submit", imp_token, body=update_body3, headers=update_hdr3)
        update_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if update_task_id:
            created["task_ids"].append(update_task_id)
        check("b655_async_submit_update_allowed_with_edit", is_ok(st, b) and bool(update_task_id), msg(st, b))
        update_task = wait_task(imp_token, update_task_id, timeout=45) if update_task_id else None
        after_async = find_user(token, IMPORT_USER)
        check(
            "b655_async_update_task_success_and_persisted",
            bool(update_task) and update_task.get("status") == "success"
            and bool(after_async) and after_async.get("nickName") == IMPORT_USER_NICK_3,
            f"task={update_task} user={after_async}",
        )

        # ===== 4. 租户运行态旁路：公开下载分享停用 404 / 恢复 200 =====
        st, b = req(
            "POST",
            "/system/tenant",
            token,
            {
                "tenantName": TENANT_NAME,
                "tenantCode": TENANT_CODE,
                "packageId": 1,
                "contactName": "b655",
                "contactEmail": f"{TENANT_CODE}@example.com",
                "status": "0",
            },
        )
        td = (b.get("data") or {}) if isinstance(b, dict) else {}
        tenant_id = td.get("tenantId")
        tenant_admin = td.get("adminUserName")
        tenant_pass = td.get("adminInitPassword")
        if tenant_id:
            created["tenant_ids"].append(tenant_id)
        check(
            "b655_tenant_create",
            is_ok(st, b) and bool(tenant_id) and bool(tenant_admin) and bool(tenant_pass),
            msg(st, b),
        )
        ttoken, tst, tb = login(tenant_admin, tenant_pass) if tenant_admin and tenant_pass else (None, 0, {})
        check("b655_tenant_admin_login", bool(ttoken), msg(tst, tb))
        admin_role_id = None
        if ttoken:
            st, b = req("GET", "/system/role/list?pageNum=1&pageSize=100", ttoken)
            trole = next((r for r in rows_of(b) if r.get("roleKey") == "admin"), None) or (rows_of(b)[0] if rows_of(b) else None)
            admin_role_id = trole.get("roleId") if trole else None
            st, b = req("GET", f"/system/menu/roleMenuTreeselect/{admin_role_id}", token) if admin_role_id else (0, {})
            checked_keys = (b.get("checkedKeys") or []) if isinstance(b, dict) else []
            st, b = req("GET", f"/system/role/{admin_role_id}", token) if admin_role_id else (0, {})
            role_old = (b.get("data") or {}) if isinstance(b, dict) else {}
            need_ids = [menu_id_by_perm.get(p) for p in [
                "monitor:logininfor:export",
                "system:user:export",
                "system:user:list",
                "system:user:add",
                "system:user:edit",
                "system:user:import",
                "system:task:list",
            ] if menu_id_by_perm.get(p)]
            menu_ids = sorted(set(checked_keys + need_ids))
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
            check("b655_tenant_admin_role_grant", is_ok(st, b) and bool(admin_role_id), msg(st, b))
            ttoken, _, _ = login(tenant_admin, tenant_pass)

        st, b = req("POST", "/system/async-task/submit", ttoken, {"module": "logininfor"})
        tenant_task_id = (b.get("data") or {}).get("taskId") if isinstance(b, dict) else None
        if tenant_task_id:
            created["task_ids"].append(tenant_task_id)
        check("b655_tenant_export_submit", is_ok(st, b) and bool(tenant_task_id), msg(st, b))
        tenant_task = wait_task(ttoken, tenant_task_id, timeout=45) if tenant_task_id else None
        check(
            "b655_tenant_export_task_success",
            bool(tenant_task) and tenant_task.get("status") == "success",
            f"task={tenant_task}",
        )
        st, b = req("POST", "/system/profile/download-shares", ttoken, {"taskId": tenant_task_id, "expireMinutes": 60, "maxDownloads": 0})
        sd = (b.get("data") or {}) if isinstance(b, dict) else {}
        share_id = (sd.get("share") or {}).get("id")
        share_path = sd.get("sharePath")
        if share_id:
            created["share_ids"].append(share_id)
        check("b655_tenant_share_create", is_ok(st, b) and bool(share_id) and bool(share_path), msg(st, b))
        st_before, raw_before, _h = req("GET", share_path, raw=True) if share_path else (0, b"", {})
        check(
            "b655_public_share_ok_before_tenant_disable",
            st_before == 200 and isinstance(raw_before, bytes) and len(raw_before) > 100,
            f"http={st_before} bytes={len(raw_before) if isinstance(raw_before, bytes) else 0}",
        )
        st, b = req("PUT", "/system/tenant/changeStatus", token, {"tenantId": tenant_id, "status": "1"})
        check("b655_tenant_disable", is_ok(st, b), msg(st, b))
        st_dis, raw_dis, _h = req("GET", share_path, raw=True) if share_path else (0, b"", {})
        check(
            "b655_public_share_404_when_tenant_disabled",
            st_dis == 404,
            f"http={st_dis} bytes={len(raw_dis) if isinstance(raw_dis, bytes) else 0}",
        )
        st, b = req("GET", "/getInfo", ttoken)
        check("b655_tenant_session_blocked_when_disabled", st == 401 or st == 403 or (isinstance(b, dict) and b.get("code") in (401, 403)), msg(st, b))
        st, b = req("PUT", "/system/tenant/changeStatus", token, {"tenantId": tenant_id, "status": "0"})
        check("b655_tenant_enable", is_ok(st, b), msg(st, b))
        st_after, raw_after, _h = req("GET", share_path, raw=True) if share_path else (0, b"", {})
        check(
            "b655_public_share_ok_after_tenant_enable",
            st_after == 200 and isinstance(raw_after, bytes) and len(raw_after) > 100,
            f"http={st_after} bytes={len(raw_after) if isinstance(raw_after, bytes) else 0}",
        )
        ttoken2, tst2, tb2 = login(tenant_admin, tenant_pass) if tenant_admin and tenant_pass else (None, 0, {})
        check("b655_tenant_admin_login_after_enable", bool(ttoken2), msg(tst2, tb2))
    finally:
        try:
            cleanup(token)
        except Exception as err:  # pragma: no cover - cleanup is best-effort on isolated probe DB
            print("CLEANUP_WARN", err)


if __name__ == "__main__":
    try:
        main()
    finally:
        passed = sum(1 for c in checks if c["ok"])
        total = len(checks)
        print(f"B655_SMOKE_SUMMARY {passed}/{total} PASS")
        if OUT:
            Path_out = os.environ.get("STEPBY_SMOKE_OUT")
            with open(Path_out, "w", encoding="utf-8") as f:
                json.dump({"passed": passed, "total": total, "checks": checks}, f, ensure_ascii=False, indent=2)
        if total == 0 or passed != total:
            sys.exit(1)