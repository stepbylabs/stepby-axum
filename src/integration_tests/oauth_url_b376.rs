//! b376：OAuth 提供商四个 URL 字段的写侧格式闸（`validate_provider_urls`）。
//!
//! 缺陷形状：全仓其它 URL 出口（webhook/im/sms/http_debug = SSRF 双层；SSO =
//! scheme+host）都有闸，唯独 oauth provider 只有 garde 长度 ⇒ `javascript:`、
//! `ftp://`、纯文本都能存，直到登录时浏览器重定向（`begin_oauth` 原样拼接
//! `authorize_url`）或服务端外呼才炸。本锁在 HTTP 契约层钉住：
//! ① 坏 scheme/纯文本 → 400 且点名字段；② http 自托管内网 IdP 合法（刻意不做
//! SSRF 主机限制）；③ trim 归一化落库；④ redirect_uri 可空 = 自动解析路径；
//! ⑤ 编辑既有行（PUT）同样过闸。
//!
//! 形状锁同族：`handler/url_format_guard.rs`（接线 + 全 service 闭合腿）。

use axum::http::{Method, StatusCode};

use super::TestContext;

fn base(provider_code: &str) -> serde_json::Value {
    serde_json::json!({
        "providerCode": provider_code,
        "providerName": "b376提供商",
        "providerType": "oidc",
        "clientId": "cid-b376",
        "clientSecret": "secret-b376",
        "authorizeUrl": "https://sso.example.com/authorize",
        "tokenUrl": "https://sso.example.com/token",
        "userInfoUrl": "https://sso.example.com/userinfo",
        "scope": "openid profile",
        "redirectUri": ""
    })
}

/// ① 坏 scheme / 纯文本逐字段 400 且点名字段（一次只报首个违规）
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_url_rejects_bad_scheme_per_field() {
    let ctx = TestContext::new().await;

    for (field, value) in [
        ("authorizeUrl", "javascript:alert(1)"),
        ("tokenUrl", "ftp://x/token"),
        ("userInfoUrl", "userinfo endpoint"),
        ("redirectUri", "javascript:x"),
    ] {
        let mut body = base(&format!("b376bad-{field}"));
        body[field] = serde_json::json!(value);
        let (status, v) = ctx
            .send_raw(ctx.request(Method::POST, "/system/oauth/provider", Some(body)))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{field}={value:?} 应 400，实际: {v}"
        );
        let snake = match field {
            "authorizeUrl" => "authorize_url",
            "tokenUrl" => "token_url",
            "userInfoUrl" => "user_info_url",
            _ => "redirect_uri",
        };
        assert!(
            v["msg"].as_str().unwrap_or("").contains(snake),
            "拒绝消息必须点名 {snake}，实际: {v}"
        );
    }
}

/// ② http 自托管内网 IdP 合法 + trim 归一化落库 + redirect_uri 空 = 自动解析路径
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_oauth_provider_url_accepts_selfhosted_and_trims() {
    let ctx = TestContext::new().await;

    let mut body = base("b376ok");
    body["authorizeUrl"] = serde_json::json!("  http://192.168.1.10:8080/realms/master  ");
    body["redirectUri"] = serde_json::json!("http://localhost:80/oauth-login");
    let v = ctx.post_json("/system/oauth/provider", body).await;
    ctx.assert_ok(&v);
    let id = v["data"]["providerId"]
        .as_i64()
        .or_else(|| v["data"].as_i64())
        .unwrap_or_else(|| panic!("新增应返回 providerId，实际: {v}"));

    let v = ctx.get_json(&format!("/system/oauth/provider/{id}")).await;
    assert_eq!(
        v["data"]["authorizeUrl"].as_str(),
        Some("http://192.168.1.10:8080/realms/master"),
        "trim 归一化后落库（begin_oauth 拼接取原值，带空白存储值会产出垃圾地址），实际: {v}"
    );
    assert_eq!(
        v["data"]["redirectUri"].as_str(),
        Some("http://localhost:80/oauth-login")
    );

    // 编辑回归：PUT 同样过闸——坏 token_url 在编辑入口也被拒
    let mut edit = base("b376ok2");
    edit["providerId"] = serde_json::json!(id);
    edit["providerCode"] = serde_json::json!("b376ok");
    edit["tokenUrl"] = serde_json::json!("not a url");
    let (status, v) = ctx
        .send_raw(ctx.request(Method::PUT, "/system/oauth/provider", Some(edit)))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "编辑入口坏 URL 应 400，实际: {v}"
    );
    assert!(v["msg"].as_str().unwrap_or("").contains("token_url"));

    let v = ctx
        .delete_json(&format!("/system/oauth/provider/{id}"))
        .await;
    ctx.assert_ok(&v);
}
