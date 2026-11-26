// stepby-axum/src/integration_tests/null_del_flag_alive.rs
//! b326 A 组端到端对账：`del_flag IS NULL` 的存活用户必须登录成功，
//! 且 SCIM list/get 必须与登录层同口径。
//!
//! 用真实栈（`TestContext`：迁移库 + 隔离 Redis + 完整 Router），零 mock。
//! 立案：仓内权威口径是「NULL 存活」，但 sys_user Repository 的 8 处 `eq("0")`
//! 让 NULL 用户登录报"用户名或密码错误"、用户列表不显示，而 SCIM `list_users`
//! 的裸 `del_flag <> '2'` 又把该行漏出 totalResults（与 `get_user` 的内存判定
//! 矛盾）——IdP 全量同步据此判该用户已删除并触发不可逆 deprovisioning。

use super::{TestContext, login};
use axum::body::{Body, to_bytes};
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sea_orm::ConnectionTrait;
use std::net::SocketAddr;
use tower::ServiceExt;

const BEARER: &str = "Bearer scim-test-bearer-token-0123456789abcdef";

/// SCIM GET（Bearer 鉴权 + 独立 peer IP，避免共享限流桶）
async fn scim_get(
    app: &axum::Router,
    peer_ip: std::net::IpAddr,
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("authorization", BEARER)
        .body(Body::empty())
        .expect("构造 SCIM 请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer_ip, 4321))));
    let resp = app.clone().oneshot(req).await.expect("SCIM oneshot 失败");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn null_del_flag_admin_logs_in_and_stays_in_scim_sync() {
    let ctx = TestContext::new().await;

    // 把种子 admin 的 del_flag 改成 NULL（模拟存量 NULL 行；密码/租户/状态不变）。
    ctx.state
        .db
        .execute_unprepared("UPDATE sys_user SET del_flag = NULL WHERE user_name = 'admin'")
        .await
        .expect("把 admin del_flag 改为 NULL");

    // ① 登录：NULL 存活用户必须成功（修复前 eq("0") ⇒ 401「用户名或密码错误」）
    let token = login(&ctx.app, ctx.peer_ip, "admin", "admin123").await;
    assert!(!token.is_empty(), "NULL del_flag 的 admin 必须能登录");

    // ② SCIM list/get 与登录层同口径：admin(user_id=1) 必须进 resources 与 totalResults
    let uri = "/scim/v2/Users?startIndex=1&count=200";
    let (status, list) = scim_get(&ctx.app, ctx.peer_ip, uri).await;
    assert_eq!(status, StatusCode::OK, "SCIM list 应 200: {list}");
    let ids: Vec<&str> = list["Resources"]
        .as_array()
        .expect("ListResponse.Resources 必须是数组")
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert!(
        ids.contains(&"1"),
        "NULL del_flag 的 admin 必须进 SCIM resources：{ids:?}"
    );
    let total = list["totalResults"]
        .as_u64()
        .expect("ListResponse.totalResults 必须是数字");
    let (status, got) = scim_get(&ctx.app, ctx.peer_ip, "/scim/v2/Users/1").await;
    assert_eq!(status, StatusCode::OK, "SCIM get 必须命中 NULL 存活 admin");
    assert_eq!(got["id"], "1", "list 与 get 必须指向同一行");

    // ③ 差异法：改成软删后 total 必须恰好 -1、get 必须 404——证明 totalResults
    // 真的计入了 NULL 行（若裸 <>'2' 漏掉它，修复前这里必然红）。
    ctx.state
        .db
        .execute_unprepared("UPDATE sys_user SET del_flag = '2' WHERE user_name = 'admin'")
        .await
        .expect("把 admin 改为软删");
    let (_, after) = scim_get(&ctx.app, ctx.peer_ip, uri).await;
    assert_eq!(
        after["totalResults"].as_u64().expect("totalResults"),
        total - 1,
        "NULL 行必须在 totalResults 中恰好计 1 次"
    );
    let (status, _) = scim_get(&ctx.app, ctx.peer_ip, "/scim/v2/Users/1").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "软删后 get 必须 404");
}
