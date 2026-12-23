// stepby-axum/src/integration_tests/sort_order_num_b374.rs
//! b374：排序号边界在**全部写入口**上必须同一（b373 横向检索的漏网通道）。
//!
//! b373 把 dept/menu/role 的排序号收口到 0..=999 之后，同语义字段在其它表上仍是
//! 旧口径：`dict_sort` / `post_sort` 只有下界（UI 能存 20 亿）、OAuth `display_order`
//! 与租户 / 租户导航 `order_num` 完全无判据（租户的值实际落根部门 `sys_dept.order_num`）。
//! 本文件把"999 通过 / 1000 拒绝"钉在五条入口上——与 `handler::sort_range_guard`
//! 形状锁互为表里：锁管"判据接线都在"，本文件管"判据真的在跑"。

use axum::http::{Method, StatusCode};
use sea_orm::{ConnectionTrait, Statement};

use super::TestContext;

/// 取一个已存在的租户 id（nav 正向路径需要目标租户；隔离库里没有就插最小夹具，
/// 与 `tenant_nav_mount::ensure_tenant` 同源口径——不硬编码 id，避免环境耦合）。
async fn ensure_tenant(ctx: &TestContext) -> i64 {
    let rows = ctx
        .state
        .db
        .query_all_raw(Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            "SELECT tenant_id FROM sys_tenant WHERE del_flag = '0' ORDER BY tenant_id LIMIT 1",
        ))
        .await
        .expect("查询 sys_tenant 失败");
    if let Some(r) = rows.first()
        && let Ok(id) = r.try_get::<i64>("", "tenant_id")
    {
        return id;
    }
    ctx.state
        .db
        .execute_raw(Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            "INSERT INTO sys_tenant (tenant_code, tenant_name, dept_id, package_id, account_count, \
             status, del_flag, create_by, create_time, remark) \
             VALUES ('it_b374', 'b374 排序号夹具租户', 0, NULL, 0, '0', '0', 'it', datetime('now'), '集成测试夹具')"
                .to_string(),
        ))
        .await
        .expect("插入夹具租户失败");
    ctx.state
        .db
        .query_one_raw(Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            "SELECT tenant_id FROM sys_tenant WHERE tenant_code = 'it_b374'",
        ))
        .await
        .expect("回读夹具租户失败")
        .expect("夹具租户必须存在")
        .try_get::<i64>("", "tenant_id")
        .expect("tenant_id 列解码失败")
}

/// ① 字典数据：dictSort 上界（修前 `range(min = 0)` 无上界，1000 会 200 落库）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dict_sort_boundary() {
    let ctx = TestContext::new().await;

    // 超界必须 400
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/dict/data",
            Some(serde_json::json!({
                "dictType": "sys_yes_no",
                "dictLabel": "b374超界",
                "dictValue": "b374_over",
                "dictSort": 1000
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "dictSort=1000 应 400（与其它排序号同一上界），实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("999"),
        "拒绝消息必须可自查（garde 中文文案含字段名与上界 999），实际: {v}"
    );

    // 负数同样无语义
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/dict/data",
            Some(serde_json::json!({
                "dictType": "sys_yes_no",
                "dictLabel": "b374负数",
                "dictValue": "b374_neg",
                "dictSort": -1
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "dictSort=-1 应 400，实际: {v}"
    );

    // 上界 999 通过且真的落库（否则"拒绝"可能只是另一种静默）。
    // 注意：POST /system/dict/data 返回 AjaxResult<crate::common::NoData>（不带 id），须经 list 查回。
    let v = ctx
        .post_json(
            "/system/dict/data",
            serde_json::json!({
                "dictType": "sys_yes_no",
                "dictLabel": "b374上界",
                "dictValue": "b374_max",
                "dictSort": 999
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/dict/data/list?dictType=sys_yes_no&dictLabel=b374%E4%B8%8A%E7%95%8C")
        .await;
    let code = v["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|d| d["dictCode"].as_i64())
        .unwrap_or_else(|| panic!("应能查回 b374上界 字典数据，实际: {v}"));
    let v = ctx.get_json(&format!("/system/dict/data/{code}")).await;
    assert_eq!(
        v["data"]["dictSort"].as_i64(),
        Some(999),
        "上界 999 应落库，实际: {v}"
    );

    // 清理
    let v = ctx.delete_json(&format!("/system/dict/data/{code}")).await;
    ctx.assert_ok(&v);
}

/// ② 岗位：postSort 上界（修前同样只有下界）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_post_sort_boundary() {
    let ctx = TestContext::new().await;

    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/post",
            Some(serde_json::json!({
                "postCode": "b374_over",
                "postName": "b374超界岗位",
                "postSort": 1000
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "postSort=1000 应 400，实际: {v}"
    );

    let v = ctx
        .post_json(
            "/system/post",
            serde_json::json!({
                "postCode": "b374_max",
                "postName": "b374上界岗位",
                "postSort": 999
            }),
        )
        .await;
    ctx.assert_ok(&v);
    // POST /system/post 同样返回 AjaxResult<crate::common::NoData>，须经 list 查回 postId
    let v = ctx
        .get_json("/system/post/list?pageNum=1&pageSize=10&postCode=b374_max")
        .await;
    let id = v["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|p| p["postId"].as_i64())
        .unwrap_or_else(|| panic!("应能查回 b374_max 岗位，实际: {v}"));
    let v = ctx.get_json(&format!("/system/post/{id}")).await;
    assert_eq!(
        v["data"]["postSort"].as_i64(),
        Some(999),
        "上界 999 应落库，实际: {v}"
    );

    let v = ctx.delete_json(&format!("/system/post/{id}")).await;
    ctx.assert_ok(&v);
}

/// ③ OAuth 提供商：displayOrder 上界（修前 `garde(skip)`，前端写 9999 后端无界）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_display_order_boundary() {
    let ctx = TestContext::new().await;

    let base = serde_json::json!({
        "providerCode": "b374",
        "providerName": "b374提供商",
        "providerType": "oidc",
        "clientId": "cid-b374",
        "clientSecret": "secret-b374",
        "authorizeUrl": "https://sso.example.com/authorize",
        "tokenUrl": "https://sso.example.com/token",
        "userInfoUrl": "https://sso.example.com/userinfo",
        "scope": "openid profile",
        "redirectUri": "http://localhost:80/oauth-login"
    });

    let mut over = base.clone();
    over["displayOrder"] = serde_json::json!(1000);
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/oauth/provider", Some(over)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "displayOrder=1000 应 400，实际: {v}"
    );

    let mut ok = base;
    ok["displayOrder"] = serde_json::json!(999);
    let v = ctx.post_json("/system/oauth/provider", ok).await;
    ctx.assert_ok(&v);
    let id = v["data"]["providerId"]
        .as_i64()
        .or_else(|| v["data"].as_i64())
        .unwrap_or_else(|| panic!("新增提供商应返回 providerId，实际: {v}"));
    let v = ctx.get_json(&format!("/system/oauth/provider/{id}")).await;
    assert_eq!(
        v["data"]["displayOrder"].as_i64(),
        Some(999),
        "上界 999 应落库，实际: {v}"
    );

    let v = ctx
        .delete_json(&format!("/system/oauth/provider/{id}"))
        .await;
    ctx.assert_ok(&v);
}

/// ④ 租户：orderNum 上界（DTO 未接 garde，服务层手动校验；值落根部门 sys_dept）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_order_num_boundary() {
    let ctx = TestContext::new().await;

    // 超界必须 400（校验在任何写库之前——新建租户是重编排，不能先写一半再拒）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/tenant",
            Some(serde_json::json!({
                "tenantName": "b374超界租户",
                "orderNum": 1000
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "orderNum=1000 应 400（与其它排序号同一上界），实际: {v}"
    );

    // 999 通过：走**真实创建入口**（新建会建根部门，排序号落 sys_dept.order_num；
    // 手工插的夹具租户没有根部门，值无处落——这正是"入口必须走真实链路"的原因）。
    // 测试库按用例隔离，创建出的租户无需清理（删除端点对含管理员用户的租户会拒绝）。
    let v = ctx
        .post_json(
            "/system/tenant",
            serde_json::json!({
                "tenantName": "b374排序租户",
                "orderNum": 999
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let tid = v["data"]["tenantId"]
        .as_i64()
        .unwrap_or_else(|| panic!("创建租户应返回 tenantId，实际: {v}"));
    let v = ctx.get_json(&format!("/system/tenant/{tid}")).await;
    assert_eq!(
        v["data"]["orderNum"].as_i64(),
        Some(999),
        "租户排序号 999 应落根部门 sys_dept.order_num，实际: {v}"
    );
}

/// ⑤ 租户导航：orderNum 上界（修前后端无判据、前端 :max=9999 还绕开 v-model 守卫）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_nav_order_num_boundary() {
    let ctx = TestContext::new().await;
    let tid = ensure_tenant(&ctx).await;

    // 超界必须 400（校验在能力位/闸之前——纯参数错误没有资格消耗锁资源）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/tenant/menu",
            Some(serde_json::json!({
                "tenantId": tid,
                "refMenuId": 9999,
                "orderNum": 1000
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "nav orderNum=1000 应 400，实际: {v}"
    );

    // 999 通过：真实挂载一行导航（复用 options 候选流，不猜 menu id），随后卸载清理
    let opts = ctx
        .get_json(&format!("/system/tenant/menu/options?tenantId={tid}"))
        .await;
    let free = opts["data"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .find(|c| c["selected"].as_bool() == Some(false))
        .unwrap_or_else(|| panic!("租户 {tid} 应有可挂载候选，实际: {opts}"));
    let ref_menu_id = free["menuId"].as_i64().expect("候选 menuId 应为数字");
    let v = ctx
        .post_json(
            "/system/tenant/menu",
            serde_json::json!({
                "tenantId": tid,
                "refMenuId": ref_menu_id,
                "parentId": 0,
                "orderNum": 999
            }),
        )
        .await;
    ctx.assert_ok(&v);
    assert_eq!(
        v["data"]["orderNum"].as_i64(),
        Some(999),
        "nav 上界 999 应落库，实际: {v}"
    );
    let l3_id = v["data"]["l3Id"].as_i64().expect("挂载应返回 l3Id");

    let v = ctx
        .delete_json(&format!("/system/tenant/menu/{l3_id}"))
        .await;
    ctx.assert_ok(&v);
}
