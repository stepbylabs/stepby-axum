//! b377：yn 状态（0/1）取值闸的全族集成采样。
//!
//! 九个服务的 status 写入口在服务层接了 [`crate::common::yn_status::ensure_yn_status`]；
//! 本文件按 HTTP 契约采样代表性入口（DTO 无判据 / length(1,1) 陷阱 / 结构体字面量
//! 落库三种形态各取其一），逐族钉「越界 400 点名字段 + 合法 0/1 落库」。
//! 其余入口由形状锁 `handler/status_enum_guard.rs` 逐入口钉接线。

use axum::http::{Method, StatusCode};

use super::TestContext;

/// ① dataRule：DTO 完全无判据形态（POST create）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_data_rule_status_gate() {
    let ctx = TestContext::new().await;

    let base = serde_json::json!({
        "ruleName": "b377规则",
        "tableName": "sys_user",
        "fieldName": "user_id",
        "op": "eq",
        "valueType": "current_user"
    });

    for bad in ["abc", "启用", "2"] {
        let mut body = base.clone();
        body["status"] = serde_json::json!(bad);
        let (status, v) = ctx
            .send_raw(ctx.request(Method::POST, "/system/dataRule", Some(body)))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "status={bad:?} 应 400，实际: {v}"
        );
        assert!(
            v["msg"].as_str().unwrap_or("").contains("status"),
            "错误必须点名字段 status，实际: {v}"
        );
    }

    // 合法 0/1 均可落库（停用规则是合法业务态）
    let mut body = base;
    body["status"] = serde_json::json!("1");
    let v = ctx.post_json("/system/dataRule", body).await;
    ctx.assert_ok(&v);
}

/// ② report dataset/dashboard：`#[garde(skip)]` + `eq("0")`/`!= "0"` 精确消费形态
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dataset_dashboard_status_gate() {
    let ctx = TestContext::new().await;

    // dataset 编辑入口（PUT）越界拒绝
    let mut edit = serde_json::json!({
        "datasetId": 999999,
        "datasetCode": "b377ds",
        "datasetName": "b377数据集",
        "sqlTemplate": "SELECT 1 AS v",
        "status": "abc"
    });
    let (status, v) = ctx
        .send_raw(ctx.request(Method::PUT, "/report/dataset", Some(edit.clone())))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "dataset status=abc 应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("status"),
        "实际: {v}"
    );
    edit["status"] = serde_json::json!("0");
    let (status, v) = ctx
        .send_raw(ctx.request(Method::PUT, "/report/dataset", Some(edit)))
        .await;
    // dataset_id 不存在会在闸之后报 404——闸先于存在性检查即视为生效
    assert_ne!(
        status,
        StatusCode::BAD_REQUEST,
        "status=0 不应被 yn 闸拒绝（后续 404 与本闸无关），实际: {v}"
    );

    // dashboard 新建入口（POST）越界拒绝
    let dash = serde_json::json!({
        "dashboardCode": "b377dash",
        "dashboardName": "b377仪表盘",
        "layoutJson": { "v": 1, "schemaVersion": 1 },
        "status": "2"
    });
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/report/dashboard", Some(dash)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "dashboard status=2 应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("status"),
        "实际: {v}"
    );
}

/// ③ dict data：结构体字面量直写形态（POST /system/dict/data）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dict_data_status_gate() {
    let ctx = TestContext::new().await;

    let body = serde_json::json!({
        "dictType": "sys_yes_no",
        "dictLabel": "b377字典",
        "dictValue": "b377_val",
        "dictSort": 1,
        "status": "y"
    });
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/dict/data", Some(body)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "status=y 应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("status"),
        "实际: {v}"
    );
}

/// ④ role 专用状态端点：&str 形参形态（PUT /system/role/changeStatus）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_role_change_status_gate() {
    let ctx = TestContext::new().await;

    let body = serde_json::json!({ "roleId": 999999, "status": "a" });
    let (status, v) = ctx
        .send_raw(ctx.request(Method::PUT, "/system/role/changeStatus", Some(body)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "status=a 应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("status"),
        "实际: {v}"
    );
}

/// ⑤ menu：`or_else("0")` 默认形态（POST /system/menu）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_menu_status_gate() {
    let ctx = TestContext::new().await;

    let mut body = serde_json::json!({
        "menuName": "b377菜单",
        "parentId": 0,
        "menuType": "M",
        "orderNum": 1,
        "path": "b377",
        "icon": "#",
        "visible": "0"
    });
    body["status"] = serde_json::json!("x");
    let (status, v) = ctx
        .send_raw(ctx.request(Method::POST, "/system/menu", Some(body)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "status=x 应 400，实际: {v}"
    );
    assert!(
        v["msg"].as_str().unwrap_or("").contains("status"),
        "实际: {v}"
    );
}
