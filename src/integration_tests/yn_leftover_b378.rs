//! b378：yn 旗标族残留字段的写侧闸（menu visible/is_frame/is_cache +
//! oauth auto_create_user）。
//!
//! b377 闭合腿只扫了 `Set(dto.status/enabled`——本批字段（`Set(dto.visible` 等）
//! 是同语义残留：menu 三旗标的消费点在 auth 路由装配的精确匹配
//! （`visible=="1"` 隐藏、`is_frame!="0"` 外链路径、`is_cache=="1"` noCache），
//! oauth `auto_create_user == "1"` 是登录自动建号的**安全开关**——任意串落库
//! = 开关静默失效/菜单渲染漂移。本锁按 HTTP 契约钉住越界 400 点名 + 合法落库。

use axum::http::{Method, StatusCode};

use super::TestContext;

/// ① menu：三旗标逐个越界 400 且点名字段（POST /system/menu）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_menu_flags_gate() {
    let ctx = TestContext::new().await;

    let base = serde_json::json!({
        "menuName": "b378菜单",
        "parentId": 0,
        "menuType": "M",
        "orderNum": 1,
        "path": "b378",
        "icon": "#"
    });

    for (field, value) in [("visible", "x"), ("isFrame", "yes"), ("isCache", "2")] {
        let mut body = base.clone();
        body[field] = serde_json::json!(value);
        let (status, v) = ctx
            .send_raw(ctx.request(Method::POST, "/system/menu", Some(body)))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{field}={value:?} 应 400，实际: {v}"
        );
        let snake = match field {
            "isFrame" => "is_frame",
            "isCache" => "is_cache",
            other => other,
        };
        assert!(
            v["msg"].as_str().unwrap_or("").contains(snake),
            "拒绝消息必须点名 {snake}，实际: {v}"
        );
    }

    // 合法 0/1 全组合放行（默认值语义：is_frame/is_cache 缺省=Some("1")，
    // visible 缺省=None → status 默认路径不受影响）。
    // 注：menu 新增返回 AjaxResult 无 data（无 menuId 可回读）；TestContext
    // 按用例隔离建库，落库行无需清理。
    let v = ctx.post_json("/system/menu", base).await;
    ctx.assert_ok(&v);
}

/// ② oauth provider：auto_create_user 越界 400（POST /system/oauth/provider）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_auto_create_user_gate() {
    let ctx = TestContext::new().await;

    let base = serde_json::json!({
        "providerCode": "b378",
        "providerName": "b378提供商",
        "providerType": "oidc",
        "clientId": "cid-b378",
        "clientSecret": "secret-b378",
        "authorizeUrl": "https://sso.example.com/authorize",
        "tokenUrl": "https://sso.example.com/token",
        "userInfoUrl": "https://sso.example.com/userinfo",
        "scope": "openid profile",
        "redirectUri": ""
    });

    for bad in ["true", "2", ""] {
        let mut body = base.clone();
        body["autoCreateUser"] = serde_json::json!(bad);
        let (status, v) = ctx
            .send_raw(ctx.request(Method::POST, "/system/oauth/provider", Some(body)))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "autoCreateUser={bad:?} 应 400（== '1' 自动建号开关不容模糊），实际: {v}"
        );
        assert!(
            v["msg"].as_str().unwrap_or("").contains("auto_create_user"),
            "拒绝消息必须点名字段，实际: {v}"
        );
    }

    // 合法 "0"（显式关闭自动建号）放行并落库
    let mut body = base;
    body["autoCreateUser"] = serde_json::json!("0");
    let v = ctx.post_json("/system/oauth/provider", body).await;
    ctx.assert_ok(&v);
    let id = v["data"]["providerId"]
        .as_i64()
        .or_else(|| v["data"].as_i64())
        .unwrap_or_else(|| panic!("新增应返回 providerId，实际: {v}"));
    let v = ctx.get_json(&format!("/system/oauth/provider/{id}")).await;
    assert_eq!(
        v["data"]["autoCreateUser"].as_str(),
        Some("0"),
        "显式关闭应落库，实际: {v}"
    );
    let v = ctx
        .delete_json(&format!("/system/oauth/provider/{id}"))
        .await;
    ctx.assert_ok(&v);
}
