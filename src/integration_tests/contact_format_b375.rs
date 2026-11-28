// stepby-axum/src/integration_tests/contact_format_b375.rs
//! b375：联系方式判据在**全部写入口**上同一（前端承诺 ⇔ 后端 enforce）。
//!
//! 回码取证：dept.phone 前端 pattern `1[3-9]\d{9}` 而后端只查长度 ≤11 ⇒ API 可存
//! `abcdefghijk`，同一行在界面编辑被前端 pattern 拒；tenant contact_email 前端
//! `type: 'email'`、contact_phone 前端 maxlength=20、列宽 VARCHAR(64/20)，后端
//! 无任何判据 ⇒ API 超长写入 MySQL 500 / SQLite 静默超长（方言分叉）。
//! 本文件把新接线钉在真实 HTTP 上；通知收件邮箱的**宽松**契约（`ops@mail` 等
//! 自托管形态）由既有单测与跨仓镜像守卫钉住，不在本文件范围。

use axum::http::{Method, StatusCode};

use super::TestContext;

/// ① dept.phone：非法格式必须 400（修前 API 可写 `abcdefghijk`，界面改不动）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dept_phone_format_boundary() {
    let ctx = TestContext::new().await;

    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/dept",
            Some(serde_json::json!({
                "parentId": 103,
                "deptName": "b375电话超界部门",
                "orderNum": 1,
                "phone": "abcdefghijk",
                "status": "0"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "dept phone=abcdefghijk 应 400（与前端 pattern 同一口径），实际: {v}"
    );

    // 合法手机号通过且落库
    let v = ctx
        .post_json(
            "/system/dept",
            serde_json::json!({
                "parentId": 103,
                "deptName": "b375电话上界部门",
                "orderNum": 2,
                "phone": "13800138000",
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let v = ctx
        .get_json("/system/dept/list?deptName=b375电话上界部门")
        .await;
    let dept_id = v["data"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|d| d["deptId"].as_i64())
        .unwrap_or_else(|| panic!("应能查到 b375 电话部门，实际: {v}"));
    let v = ctx.get_json(&format!("/system/dept/{dept_id}")).await;
    assert_eq!(
        v["data"]["phone"].as_str(),
        Some("13800138000"),
        "合法手机号应落库，实际: {v}"
    );

    // 留空放行（None = 不填）
    let v = ctx
        .post_json(
            "/system/dept",
            serde_json::json!({
                "parentId": 103,
                "deptName": "b375电话留空部门",
                "orderNum": 3,
                "status": "0"
            }),
        )
        .await;
    ctx.assert_ok(&v);

    // 清理本用例造的部门（含非法号码那个不存在——被 400 拒了）
    for name in ["b375电话上界部门", "b375电话留空部门"] {
        let v = ctx
            .get_json(&format!("/system/dept/list?deptName={name}"))
            .await;
        if let Some(id) = v["data"]
            .as_array()
            .and_then(|rows| rows.first())
            .and_then(|d| d["deptId"].as_i64())
        {
            let v = ctx.delete_json(&format!("/system/dept/{id}")).await;
            ctx.assert_ok(&v);
        }
    }
}

/// ② tenant contact：邮箱严版 + 电话长度（修前两者无判据）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tenant_contact_boundaries() {
    let ctx = TestContext::new().await;

    // 邮箱：单标签域在账号/联系语义下拒（与前端 type:email 同口径）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/tenant",
            Some(serde_json::json!({
                "tenantName": "b375邮箱超界租户",
                "contactEmail": "a@b"
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "contactEmail=a@b 应 400（联系邮箱严版语义），实际: {v}"
    );

    // 电话：超列宽 20 必须 400（修前 MySQL 500 / SQLite 静默超长）
    let (status, v) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/system/tenant",
            Some(serde_json::json!({
                "tenantName": "b375电话超长租户",
                "contactPhone": "123456789012345678901" // 21 字符
            })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "contactPhone 21 字符应 400（与列宽/前端 maxlength 三面对齐），实际: {v}"
    );

    // 合法组合通过（座机号码也放行——contact_phone 是自由联系文本）
    let v = ctx
        .post_json(
            "/system/tenant",
            serde_json::json!({
                "tenantName": "b375联系方式合法租户",
                "contactEmail": "ops@example.com",
                "contactPhone": "010-12345678"
            }),
        )
        .await;
    ctx.assert_ok(&v);
    let tid = v["data"]["tenantId"]
        .as_i64()
        .unwrap_or_else(|| panic!("创建租户应返回 tenantId，实际: {v}"));
    let v = ctx.get_json(&format!("/system/tenant/{tid}")).await;
    assert_eq!(
        v["data"]["contactEmail"].as_str(),
        Some("ops@example.com"),
        "合法联系邮箱应落库，实际: {v}"
    );
    assert_eq!(
        v["data"]["contactPhone"].as_str(),
        Some("010-12345678"),
        "座机形态的联系电话应落库（自由文本语义），实际: {v}"
    );
    // 测试库按用例隔离，创建出的租户无需清理（含管理员用户时删除端点会拒绝）
}
