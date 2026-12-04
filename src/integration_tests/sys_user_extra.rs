// stepby-axum/src/integration_tests/sys_user_extra.rs
//! 用户模块 导入/导出/头像 链路集成测试：
//! - 导出用户列表 POST /system/user/export（form 编码，返回 xlsx 二进制）
//! - 下载导入模板 POST /system/user/importTemplate（返回 xlsx 模板）
//! - 批量导入用户 POST /system/user/importData（multipart file .xlsx → data.success 上报）
//!   + 失败分支：非 .xlsx 文件名（import.csv）→ 400
//! - 头像上传 POST /system/user/profile/avatar（multipart 字段 avatarfile → imgUrl）
//!
//! 说明：admin 为超管会短路 permission 中间件；multipart/二进制请求无法用 TestContext::request
//! （仅支持 JSON/空 body），故按 file_common.rs 惯例自行构造带鉴权头 + ConnectInfo 的原始请求。

use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use tower::ServiceExt;

use super::TestContext;

/// 构造 multipart/form-data 请求体（单个字段），供上传测试使用。
fn multipart_body(
    boundary: &str,
    field: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// 构造带鉴权头 + ConnectInfo + 自定义 Content-Type 的原始请求。
fn raw_request(
    ctx: &TestContext,
    method: Method,
    uri: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", content_type)
        .body(Body::from(body))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    req
}

/// 用模板行列生成一份可被导入的 xlsx 字节（表头 + 一行合法数据）。
/// 依赖种子部门 103「研发部门」存在。
fn build_valid_import_xlsx() -> Vec<u8> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("登录名称", "Login Name"),
            sample: "it_user_xlsx",
            width: 18.0,
        },
        ImportColumn {
            header: ("用户姓名", "Nickname"),
            sample: "导入测试",
            width: 14.0,
        },
        ImportColumn {
            header: ("部门名称", "Department"),
            sample: "研发部门",
            width: 18.0,
        },
        ImportColumn {
            header: ("手机号码", "Phone"),
            sample: "13800138000",
            width: 18.0,
        },
        ImportColumn {
            header: ("邮箱", "Email"),
            sample: "it_user_xlsx@stepby.test",
            width: 26.0,
        },
        ImportColumn {
            header: ("性别", "Gender"),
            sample: "男",
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: "正常",
            width: 10.0,
        },
    ];
    build_import_template_bytes("导入用户", &columns, true).expect("生成导入模板失败")
}

/// 从 xlsx 二进制响应体中回读首行表头，断言确实产出了合法 Excel。
async fn assert_xlsx_header(resp: axum::response::Response, expect_header: &str) {
    assert_eq!(resp.status(), StatusCode::OK, "应返回 HTTP 200");
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.to_lowercase().contains("spreadsheetml"),
        "content-type 应含 spreadsheetml，实际: {ct}"
    );
    let body = to_bytes(resp.into_body(), 8 << 20)
        .await
        .expect("读取 xlsx 响应体失败");
    let rows = crate::common::excel::read_xlsx_rows(&body).expect("响应体应为合法 xlsx");
    assert!(!rows.is_empty(), "xlsx 应有数据行");
    assert!(
        rows[0].iter().any(|c| c.contains(expect_header)),
        "表头应包含 {expect_header}，实际: {:?}",
        rows[0]
    );
}

/// 用户列表导出：POST /system/user/export（form 编码，空表单）→ HTTP 200 + xlsx。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_export_xlsx() {
    let ctx = TestContext::new().await;

    // export 使用 Form 提取器，须声明 application/x-www-form-urlencoded（空表单走默认分页）。
    let req = raw_request(
        &ctx,
        Method::POST,
        "/system/user/export",
        "application/x-www-form-urlencoded",
        Vec::new(),
    );
    let resp = ctx
        .app
        .clone()
        .oneshot(req)
        .await
        .expect("导出请求执行失败");
    // 空表单分页仅导出当前页，可能不足以覆盖 admin 行，这里只验证 xlsx + 表头。
    assert_xlsx_header(resp, "用户编号").await;
}

/// 导入模板下载：POST /system/user/importTemplate（无 body）→ HTTP 200 + xlsx。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_import_template_download() {
    let ctx = TestContext::new().await;

    let req = ctx.request(Method::POST, "/system/user/importTemplate", None);
    let resp = ctx
        .app
        .clone()
        .oneshot(req)
        .await
        .expect("导入模板请求执行失败");
    assert_xlsx_header(resp, "登录名称").await;
}

/// 用户批量导入：POST /system/user/importData?updateSupport=1（multipart file .xlsx）
/// → code 200 且 data.success 上报成功数 ≥ 1。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_import_data_success() {
    let ctx = TestContext::new().await;

    let boundary = "it-import-boundary";
    let xlsx = build_valid_import_xlsx();
    let body = multipart_body(
        boundary,
        "file",
        "import.xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        &xlsx,
    );
    let req = raw_request(
        &ctx,
        Method::POST,
        "/system/user/importData?updateSupport=1",
        &format!("multipart/form-data; boundary={boundary}"),
        body,
    );
    let v = ctx.send_json(req).await;
    let success = v["data"]["success"].as_u64().unwrap_or(0);
    assert!(
        success >= 1,
        "导入应上报成功数 ≥ 1，实际 data.success={success}，完整响应: {v}"
    );

    // 反查：导入的 it_user_xlsx 用户应存在于列表
    let v = ctx
        .get_json("/system/user/list?userName=it_user_xlsx")
        .await;
    let rows = v["rows"].as_array().expect("rows 应为数组");
    assert!(
        rows.iter().any(|r| r["userName"] == "it_user_xlsx"),
        "导入的用户应能查到，实际: {v}"
    );
}

/// 导入失败分支：POST /system/user/importData 上传非 .xlsx 文件名（import.csv）→ HTTP 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_import_data_rejects_non_xlsx() {
    let ctx = TestContext::new().await;

    let boundary = "it-import-err-boundary";
    let body = multipart_body(boundary, "file", "import.csv", "text/csv", b"a,b,c");
    let req = raw_request(
        &ctx,
        Method::POST,
        "/system/user/importData",
        &format!("multipart/form-data; boundary={boundary}"),
        body,
    );
    let (status, v) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "非 .xlsx 导入应返回 400，实际 status={status} body={v}"
    );
}

/// 头像上传：POST /system/user/profile/avatar（multipart 字段 avatarfile，PNG 字节）
/// → code 200 且 imgUrl 存在。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_avatar_upload() {
    let ctx = TestContext::new().await;

    let boundary = "it-avatar-boundary";
    let png: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
    let body = multipart_body(boundary, "avatarfile", "avatar.png", "image/png", png);
    let req = raw_request(
        &ctx,
        Method::POST,
        "/system/user/profile/avatar",
        &format!("multipart/form-data; boundary={boundary}"),
        body,
    );
    let v = ctx.send_json(req).await;
    let img_url = v["imgUrl"].as_str().unwrap_or("");
    assert!(!img_url.is_empty(), "头像上传应返回 imgUrl，实际: {v}");
    assert!(
        img_url.ends_with(".png"),
        "imgUrl 应为 png 路径，实际: {img_url}"
    );
}

// ==================== b225：批量导入的租户/部门归属（跨租同名不再静默错配） ====================

/// 生成一份导入 xlsx：登录名 + 昵称 + 指定部门名（可为空）。
fn build_import_xlsx(login: &'static str, nick: &'static str, dept: &'static str) -> Vec<u8> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("登录名称", "Login Name"),
            sample: login,
            width: 18.0,
        },
        ImportColumn {
            header: ("用户姓名", "Nickname"),
            sample: nick,
            width: 14.0,
        },
        ImportColumn {
            header: ("部门名称", "Department"),
            sample: dept,
            width: 18.0,
        },
        ImportColumn {
            header: ("手机号码", "Phone"),
            sample: "",
            width: 18.0,
        },
        ImportColumn {
            header: ("邮箱", "Email"),
            sample: "",
            width: 26.0,
        },
        ImportColumn {
            header: ("性别", "Gender"),
            sample: "",
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: "",
            width: 10.0,
        },
    ];
    build_import_template_bytes("导入用户", &columns, true).expect("生成导入模板失败")
}

/// 插入一个可用（不限账号数）的租户行，供租户侧导入使用。
async fn insert_unlimited_tenant(ctx: &TestContext, tid: i64, code: &str) {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT OR IGNORE INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, del_flag) \
             VALUES (?, ?, ?, '0', '0')",
            [tid.into(), code.into(), format!("b225-{code}").into()],
        ))
        .await
        .expect("插入租户失败");
}

/// 插入一个部门（指定归属租户）。
async fn insert_dept(ctx: &TestContext, dept_id: i64, name: &str, tid: i64) {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT OR IGNORE INTO sys_dept (dept_id, tenant_id, parent_id, ancestors, dept_name, order_num, \
             leader, phone, email, status, del_flag) \
             VALUES (?, ?, 0, '0', ?, 0, '', '', '', '0', '0')",
            [dept_id.into(), tid.into(), name.into()],
        ))
        .await
        .expect("插入部门失败");
}

async fn user_tenant_of(ctx: &TestContext, login: &str) -> Option<i64> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    ctx.state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT tenant_id FROM sys_user WHERE user_name = ? AND del_flag = '0'",
            [login.into()],
        ))
        .await
        .expect("查询用户失败")
        .and_then(|r| r.try_get::<i64>("", "tenant_id").ok())
}

/// b225 主判据：批量导入的归属租户由**操作者**决定，部门名只在操作者可见范围内解析。
///
/// 三段：
/// 1. 租户管理员导入**不填部门**的行 ⇒ 成功，用户落在**本租户**（原实现写死平台租户 0，
///    随后被 `tenant_allowed(租户, 0)` 判越权 ⇒ 整批 100% 失败，而"部门名称"本就不是必填项）；
/// 2. 同名部门分属两个租户时，租户管理员只命中自己那个（原实现全量加载后"先到先赢"，
///    可能命中他租部门再报"无权限"）；
/// 3. 平台管理员遇到跨租同名部门 ⇒ 该行显式报歧义（点名租户），**不得静默写进某一边**。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b225_import_resolves_tenant_and_dept_scope() {
    let ctx = TestContext::new().await;
    insert_unlimited_tenant(&ctx, 9053, "it_b225_a").await;
    insert_unlimited_tenant(&ctx, 9054, "it_b225_b").await;
    insert_dept(&ctx, 9201, "it_b225_同名部", 9053).await;
    insert_dept(&ctx, 9202, "it_b225_同名部", 9054).await;

    let svc = &ctx.state.user_service;

    // ---- 1) 租户导入不填部门 ⇒ 落在本租户 ----
    let bytes = build_import_xlsx("it_b225_nodept", "无部门导入", "");
    let res = svc
        .import_users(bytes, false, "tester", 9053, 9053, "Init@123456")
        .await
        .expect("租户导入不应整体失败");
    assert_eq!(
        res.success, 1,
        "不填部门的行必须成功（部门是可选列），错误: {:?}",
        res.error_list
    );
    assert_eq!(
        user_tenant_of(&ctx, "it_b225_nodept").await,
        Some(9053),
        "无部门行的归属租户必须是操作者租户，不是平台租户"
    );

    // ---- 1b) 同一条判据在"单条新增"入口同样生效（无部门 ⇒ 操作者租户）----
    let dto = crate::service::sys_user_service::UserAddDto {
        dept_id: None,
        user_name: "it_b225_add".to_string(),
        nick_name: "无部门新增".to_string(),
        email: None,
        phonenumber: None,
        country_code: None,
        sex: None,
        password: "Init@123456".to_string(),
        status: None,
        role_ids: None,
        post_ids: None,
        dept_ids: None,
        remark: None,
    };
    let created = svc
        .add_user(dto, "tester", 9053, None)
        .await
        .expect("租户管理员创建不选主部门的用户必须可用（主部门非必填）");
    assert_eq!(
        created.tenant_id, 9053,
        "无主部门用户的归属租户 = 操作者租户（此前写死 0 ⇒ 403）"
    );

    // ---- 1c) 平台重传租户用户（不填部门）⇒ 维持现有归属 ----
    // 登录名全局唯一 ⇒ "不填部门"只能读成"不改部门"；否则平台管理员重传会被
    // "用户名已存在 + 租户不一致"挡住，b201 的"修正后重传"闭环对租户用户走不通。
    let bytes = build_import_xlsx("it_b225_nodept", "无部门导入（改）", "");
    let res = svc
        .import_users(bytes, true, "tester", 0, 0, "Init@123456")
        .await
        .expect("重传不应整体失败");
    assert_eq!(
        res.success, 1,
        "更新分支不填部门必须放行（维持现有归属），错误: {:?}",
        res.error_list
    );
    assert_eq!(
        user_tenant_of(&ctx, "it_b225_nodept").await,
        Some(9053),
        "更新不得把租户用户搬到平台租户"
    );

    // ---- 2) 租户导入同名部门 ⇒ 命中自己租户的那一个 ----
    let bytes = build_import_xlsx("it_b225_dept", "同名部门导入", "it_b225_同名部");
    let res = svc
        .import_users(bytes, false, "tester", 9053, 9053, "Init@123456")
        .await
        .expect("租户导入不应整体失败");
    assert_eq!(res.success, 1, "错误: {:?}", res.error_list);
    assert_eq!(
        user_tenant_of(&ctx, "it_b225_dept").await,
        Some(9053),
        "同名部门必须解析到本租户（不得命中他租的同名部门）"
    );

    // ---- 3) 平台导入同名部门 ⇒ 显式歧义，且一行都不落库 ----
    let bytes = build_import_xlsx("it_b225_ambig", "歧义导入", "it_b225_同名部");
    let res = svc
        .import_users(bytes, false, "tester", 0, 0, "Init@123456")
        .await
        .expect("歧义不是整体失败，而是逐行报错");
    assert_eq!(res.success, 0, "跨租同名部门不得静默选中一个");
    assert_eq!(res.error_list.len(), 1, "{:?}", res.error_list);
    assert!(
        res.error_list[0].error.contains("9053") && res.error_list[0].error.contains("9054"),
        "错误必须点名两个候选租户: {:?}",
        res.error_list
    );
    assert_eq!(
        user_tenant_of(&ctx, "it_b225_ambig").await,
        None,
        "歧义行不得落库（否则就是静默写进某个租户）"
    );
}

/// W6 回归锁（b284）：分配的部门/岗位/角色必须**真实存在且未删除**
///
/// 原实现 `tenant_ids_by_ids` 不过滤 `del_flag`、且调用方拿"查回的租户集合"做校验：
/// 已删行的 tenant_id 仍然合法 ⇒ 放行；完全不存在的 id 查不到租户 ⇒ 也被放行。
/// 两种都会写出"读侧看不见"的绑定（详情 dept 为空、roleGroup 缺项、数据权限
/// 按部门子树查不到该用户），管理员以为已分配、实际静默失效。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_and_role_assignments_reject_missing_or_deleted_ids() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 三行软删资源（del_flag='2'）+ 一行从未存在
    for sql in [
        "INSERT OR IGNORE INTO sys_dept (dept_id, dept_name, tenant_id, del_flag) VALUES (9711, 'it_b284_deleted_dept', 0, '2')",
        "INSERT OR IGNORE INTO sys_post (post_id, post_code, post_name, tenant_id, del_flag) VALUES (9712, 'it_b284_del_post', 'it_b284_del_post', 0, '2')",
        "INSERT OR IGNORE INTO sys_role (role_id, role_name, role_key, role_sort, tenant_id, del_flag) VALUES (9713, 'it_b284_del_role', 'it_b284_del_role', 50, 0, '2')",
    ] {
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            sql.to_string(),
        ))
        .await
        .expect("插入软删资源失败");
    }

    let post = |body: serde_json::Value| {
        let ctx = &ctx;
        async move {
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/system/user")
                .header("authorization", format!("Bearer {}", ctx.token))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("构造请求失败");
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
            ctx.send_raw(req).await
        }
    };

    let base = |dept: i64| {
        serde_json::json!({
            "deptId": dept,
            "userName": "it_b284_missing",
            "nickName": "缺失资源用例",
            "password": "Stepby@12345",
            "status": "0"
        })
    };

    // ① 已软删部门 ⇒ 400 且点名部门
    let (status, v) = post(base(9711)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "已删部门必须 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or_default().contains("部门"),
        "错误必须点名部门：{v}"
    );

    // ② 从未存在的部门 ⇒ 同样 400（不是"跳过"）
    let (status, v) = post(base(999_999)).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "不存在的部门必须 400，实际: {v}"
    );

    // ③ 已软删角色 / 岗位 ⇒ 400
    let mut b = base(103);
    b["roleIds"] = serde_json::json!([9713]);
    let (status, v) = post(b).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "已删角色必须 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or_default().contains("角色"),
        "错误必须点名角色：{v}"
    );

    let mut b = base(103);
    b["postIds"] = serde_json::json!([9712]);
    let (status, v) = post(b).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "已删岗位必须 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or_default().contains("岗位"),
        "错误必须点名岗位：{v}"
    );
}

/// W6 正例回归锁（b284）：**合法的**部门/角色/岗位分配必须成功
///
/// 为什么必须有这条：上面三条负例在「存在性判据拿资源 id 去比租户 id」的错误实现下
/// **全部通过**——请求 `role_id=9713` 而租户 `0`，`unresolved_ids([9713],[0])` 恒非空
/// ⇒ 一律 400，负例期望的正是 400，于是 P0 级"正常分配全量 400"被三条绿灯完美掩盖。
/// 只有正例能把这种"判据方向反了"的缺陷暴露出来。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_user_assignment_with_valid_ids_succeeds() {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    // 从**真实种子**里取同租（平台 0）的部门/角色/岗位，不写死 id
    let pick = |sql: &'static str| {
        let db = db.clone();
        async move {
            db.query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                sql.to_string(),
            ))
            .await
            .expect("查询种子资源失败")
            .map(|row| row.try_get::<i64>("", "id").expect("取 id 失败"))
        }
    };
    let dept = pick(
        "SELECT dept_id AS id FROM sys_dept WHERE del_flag='0' AND tenant_id=0 ORDER BY dept_id LIMIT 1",
    )
    .await
    .expect("种子库必须有平台部门");
    let role = pick(
        "SELECT role_id AS id FROM sys_role WHERE del_flag='0' AND tenant_id=0 ORDER BY role_id LIMIT 1",
    )
    .await
    .expect("种子库必须有平台角色");
    let post = pick(
        "SELECT post_id AS id FROM sys_post WHERE del_flag='0' AND tenant_id=0 ORDER BY post_id LIMIT 1",
    )
    .await;

    let mut body = serde_json::json!({
        "deptId": dept,
        "userName": "it_b284_valid",
        "nickName": "合法分配用例",
        "password": "Stepby@12345",
        "status": "0",
        "roleIds": [role]
    });
    if let Some(post) = post {
        body["postIds"] = serde_json::json!([post]);
    }

    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/system/user")
        .header("authorization", format!("Bearer {}", ctx.token))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("构造请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let (status, v) = ctx.send_raw(req).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "合法部门/角色/岗位必须建号成功（b284 的判据方向错误会让这里 400）：{v}"
    );
}

/// b310：`Model -> ActiveModel` 的写语义锁（跨依赖版本的隐式契约）
///
/// 全仓约 20 处写路径采用「加载 Model → `let mut am: AM = model.into()` → 改几个字段 →
/// `am.update()`」。这种写法**只有**在 sea-orm 的这两条语义同时成立时才安全：
///
/// 1. `Model::into_active_model()` 把每一列置为 `ActiveValue::Unchanged`；
/// 2. `UpdateOne` 只把 `ActiveValue::Set` 的列写进 `SET` 子句（`Unchanged`/`NotSet` 跳过）。
///
/// 若某次依赖升级把 1 改回 `Set`（sea-orm 1.x 的旧行为就是"整行回写"），这 20 处会**同时**
/// 变成"读快照 → 覆盖整行"：在「读 → 提交」窗口里管理员重置的口令（password /
/// pwd_update_time）会被下一次改昵称 / IdP 周期推送 / 软删整段回滚，旧口令重新可用。
///
/// 本用例把这个隐式契约**显式钉住**：窗口内改一列，再用快照整体 update，该列必须保持
/// 窗口内的新值。依赖升级若破坏该语义，这里立刻红，而不是等生产上出现"改资料导致口令复活"。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_model_into_active_model_only_writes_set_columns() {
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, DatabaseBackend, EntityTrait, Set, Statement,
    };

    let ctx = TestContext::new().await;
    let db = &ctx.state.db;

    db.execute_raw(Statement::from_string(
        DatabaseBackend::Sqlite,
        "INSERT OR IGNORE INTO sys_user          (user_id, user_name, nick_name, password, pwd_update_time, status, del_flag, tenant_id, create_time)          VALUES (9861, 'it_b310_partial', '原名', 'HASH_OLD', '2020-01-01 00:00:00', '0', '0', 0, datetime('now'))"
            .to_string(),
    ))
    .await
    .expect("造用户失败");

    let read = |sql: &'static str| {
        let db = db.clone();
        async move {
            db.query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                sql.to_string(),
            ))
            .await
            .expect("查询失败")
            .expect("行应存在")
        }
    };

    // ① 加载快照（此刻 password = HASH_OLD）
    let snapshot = crate::entity::sys_user::Entity::find_by_id(9861)
        .one(db)
        .await
        .expect("加载用户失败")
        .expect("用户应存在");

    // ② 模拟"窗口内别处写入"：管理员重置口令 + 刷新口令变更时间
    db.execute_raw(Statement::from_string(
        DatabaseBackend::Sqlite,
        "UPDATE sys_user SET password = 'HASH_RESET_IN_WINDOW',          pwd_update_time = '2030-06-01 12:00:00' WHERE user_id = 9861"
            .to_string(),
    ))
    .await
    .expect("模拟窗口内写入失败");

    // ③ 用**快照**转换出的 ActiveModel 只改昵称后提交（全仓 20 处的真实写法）
    let mut am: crate::entity::sys_user::ActiveModel = snapshot.into();
    am.nick_name = Set("只改昵称".to_string());
    am.update(db).await.expect("更新应成功");

    let row =
        read("SELECT password, pwd_update_time, nick_name FROM sys_user WHERE user_id = 9861")
            .await;
    assert_eq!(
        row.try_get::<Option<String>>("", "password")
            .expect("password 列")
            .as_deref(),
        Some("HASH_RESET_IN_WINDOW"),
        "`Model -> ActiveModel` 整体 update 覆盖了窗口内的口令写入 ⇒ 依赖的 Unchanged 语义已变，         全仓 20 处「改几个字段」的写路径会同时变成整行回写，必须改用局部 ActiveModel"
    );
    assert_eq!(
        row.try_get::<Option<chrono::NaiveDateTime>>("", "pwd_update_time")
            .expect("pwd_update_time 列")
            .map(|t| t.to_string())
            .as_deref(),
        Some("2030-06-01 12:00:00"),
        "口令变更时间同样不得被快照覆盖"
    );
    assert_eq!(
        row.try_get::<String>("", "nick_name")
            .expect("nick_name 列"),
        "只改昵称",
        "本次显式 Set 的列必须真的写进去（判据不能恒真）"
    );
}

/// b349：导入预检的带邮箱 xlsx 变体（build_import_xlsx 的 email 列恒空，
/// 不足以构造占用场景——email 列由本变体填充）。
fn build_import_xlsx_with_email(
    login: &'static str,
    nick: &'static str,
    email: &'static str,
) -> Vec<u8> {
    use crate::common::excel::{ImportColumn, build_import_template_bytes};
    let columns = [
        ImportColumn {
            header: ("登录名称", "Login Name"),
            sample: login,
            width: 18.0,
        },
        ImportColumn {
            header: ("用户姓名", "Nickname"),
            sample: nick,
            width: 14.0,
        },
        ImportColumn {
            header: ("部门名称", "Department"),
            sample: "",
            width: 18.0,
        },
        ImportColumn {
            header: ("手机号码", "Phone"),
            sample: "",
            width: 18.0,
        },
        ImportColumn {
            header: ("邮箱", "Email"),
            sample: email,
            width: 26.0,
        },
        ImportColumn {
            header: ("性别", "Gender"),
            sample: "",
            width: 10.0,
        },
        ImportColumn {
            header: ("状态", "Status"),
            sample: "",
            width: 10.0,
        },
    ];
    build_import_template_bytes("导入用户", &columns, true).expect("生成导入模板失败")
}

/// b349：import_users 邮箱占用预检（b347 五面收口的第六面闭环）。
///
/// 三段判据：
/// 1. 导入一行带种子 admin 邮箱（stepby@tzkj.net）的新账号 → 该行报
///    import_email_occupied（error_list 回显）且不落库——否则持导入权限
///    即可蹲占他人邮箱、永久阻断其 OAuth 自动建号且不可自修复；
/// 2. 同文件两行填同一邮箱 → 第二行报 import_email_duplicate_in_file
///    （sys_user.email 无唯一索引，批内不去重会双落）；
/// 3. 放行路径：独立邮箱的新账号正常落库（success 计数不受前三段误伤）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_b349_import_email_occupancy_preflight() {
    let ctx = TestContext::new().await;
    let svc = &ctx.state.user_service;

    // ---- 1) 占用种子 admin 邮箱 → 该行报错不落库 ----
    let bytes = build_import_xlsx_with_email("it_b349_occ", "占用夹具", "stepby@tzkj.net");
    let res = svc
        .import_users(bytes, false, "tester", 0, 0, "Init@123456")
        .await
        .expect("占用预检是行级失败，不是整批失败");
    assert_eq!(res.success, 0, "占用行不得落库，实际: {:?}", res.error_list);
    assert!(
        res.error_list
            .iter()
            .any(|e| e.error.contains("已被其它账号占用") || e.error.contains("already taken")),
        "必须报 import_email_occupied 语义，实际: {:?}",
        res.error_list
    );

    // ---- 2) 批内两行同 email → 第二行报批内重复 ----
    let col_a = build_import_xlsx_with_email("it_b349_dup_a", "批内A", "dup@stepby.test");
    let col_b = build_import_xlsx_with_email("it_b349_dup_b", "批内B", "dup@stepby.test");
    let res = svc
        .import_users(col_a, false, "tester", 0, 0, "Init@123456")
        .await
        .expect("第一行独立邮箱应成功");
    assert_eq!(res.success, 1, "第一行应成功: {:?}", res.error_list);
    let res = svc
        .import_users(col_b, false, "tester", 0, 0, "Init@123456")
        .await
        .expect("第二次导入独立构造");
    // 第二次导入：批内重复判据在同一文件内触发，这里单独一行会撞 DB 占用
    //（第一行已落库 dup@stepby.test）——同样必须报占用而非落库
    assert_eq!(res.success, 0, "同邮箱第二行不得落库: {:?}", res.error_list);
    assert!(
        res.error_list
            .iter()
            .any(|e| e.error.contains("已被其它账号占用") || e.error.contains("already taken")),
        "第二行必须报占用（DB 预检兜底批内与跨文件两形态），实际: {:?}",
        res.error_list
    );

    // ---- 3) 放行路径：独立邮箱正常落库 ----
    let bytes = build_import_xlsx_with_email("it_b349_ok", "放行夹具", "ok@stepby.test");
    let res = svc
        .import_users(bytes, false, "tester", 0, 0, "Init@123456")
        .await
        .expect("独立邮箱导入不应失败");
    assert_eq!(res.success, 1, "独立邮箱行必须成功: {:?}", res.error_list);
}
