//! 登录风险自适应认证（b673）真实登录链路集成测试。
//!
//! 覆盖：
//! - `enforce`：不同 IP + 不同浏览器/OS 的高风险纯密码登录 ⇒ 403 + 失败登录日志；
//! - `monitor`：同等高风险登录 ⇒ 成功，且成功登录日志 msg 带 `score=/factors=` 留痕；
//! - `off`（默认）：同等高风险登录 ⇒ 成功，日志保持原 `登录成功` 文案（零行为变更）。

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};

use crate::integration_tests::TestContext;
use crate::repository::sys_logininfor::SysLogininforRepository;

/// 构造一次来自指定 peer IP / User-Agent 的真实 `/login` 请求。
fn login_request(peer_ip: &str, user_agent: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header("content-type", "application/json")
        .header("user-agent", user_agent)
        .body(Body::from(
            serde_json::json!({
                "username": "admin",
                "password": "admin123",
                "code": "",
                "uuid": ""
            })
            .to_string(),
        ))
        .expect("构造登录请求失败");
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from((
        peer_ip
            .parse::<std::net::IpAddr>()
            .expect("peer IP 必须合法"),
        4321,
    ))));
    req
}

async fn latest_success_msg(ctx: &TestContext) -> String {
    let repo = SysLogininforRepository::new(ctx.state.db.clone());
    repo.find_latest_success("admin", Some(0))
        .await
        .expect("查询最近成功登录失败")
        .and_then(|m| m.msg)
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_login_risk_enforce_blocks_high_risk_password_only() {
    let ctx = TestContext::new_with(&[], |s| {
        s.risk_control.login_risk_mode = "enforce".to_string();
        s.risk_control.login_risk_threshold = 40;
    })
    .await;

    // 基线：TestContext::new_with 的首次登录来自 ctx.peer_ip + 空 UA（Unknown/Unknown）。
    // 第二次来自全新 IP + Firefox/Linux ⇒ IP(20)+browser(15)+os(10)=45 ≥ 40。
    let req = login_request(
        "203.0.113.55",
        "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    );
    let (status, body) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "enforce 档下高风险纯密码登录必须 403，实际 {status}，body={body}"
    );
    assert_eq!(body["code"], 403, "业务码必须为 403：{body}");
    let msg = body["msg"].as_str().unwrap_or("");
    assert!(
        msg.contains("TOTP"),
        "拒绝文案必须提示需要 TOTP 双因素认证，实际：{msg}"
    );

    // 失败登录日志落库（可审计）：窗口内至少新增 1 条 status=1 的失败记录。
    let repo = SysLogininforRepository::new(ctx.state.db.clone());
    let since = crate::common::datetime::now_naive() - chrono::Duration::minutes(5);
    let failures = repo
        .count_failures_since("admin", Some(0), since)
        .await
        .expect("统计失败登录失败");
    assert!(
        failures >= 1,
        "被风控拒绝的登录必须写入失败登录日志，窗口内 failures={failures}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_login_risk_monitor_allows_and_records_score() {
    let ctx = TestContext::new_with(&[], |s| {
        s.risk_control.login_risk_mode = "monitor".to_string();
        s.risk_control.login_risk_threshold = 40;
    })
    .await;

    let req = login_request(
        "203.0.113.56",
        "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    );
    let (status, body) = ctx.send_raw(req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "monitor 档只留痕不拦截，应 200，实际 {status}，body={body}"
    );
    assert_eq!(body["code"], 200, "登录业务码应为 200：{body}");
    assert!(
        body["token"].as_str().is_some_and(|t| !t.is_empty()),
        "monitor 档放行必须签发 token：{body}"
    );

    let msg = latest_success_msg(&ctx).await;
    assert!(
        msg.contains("score=") && msg.contains("factors="),
        "monitor 档成功登录日志必须写入风险评分留痕，实际 msg={msg}"
    );
    assert!(
        msg.contains("new_ip") && msg.contains("new_browser") && msg.contains("new_os"),
        "风险因子应包含 new_ip/new_browser/new_os，实际 msg={msg}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_login_risk_off_is_zero_behavior_change() {
    let ctx = TestContext::new_with(&[], |s| {
        s.risk_control.login_risk_threshold = 1;
        // login_risk_mode 保持默认 off
    })
    .await;

    let req = login_request(
        "203.0.113.57",
        "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
    );
    let (status, body) = ctx.send_raw(req).await;
    assert_eq!(status, StatusCode::OK, "off 档必须保持原登录行为：{body}");
    assert_eq!(body["code"], 200, "登录业务码应为 200：{body}");

    let msg = latest_success_msg(&ctx).await;
    assert!(
        !msg.contains("score=") && !msg.contains("factors="),
        "off 档不得写入任何风险留痕，实际 msg={msg}"
    );
}
