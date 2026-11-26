// stepby-axum/src/integration_tests/null_del_flag_same_family.rs
//! b326 铁律3同类连带修复的可证伪端到端对账（11 处同族漏读）。
//!
//! 用真实栈（`TestContext`：全量迁移库 + 隔离 Redis + 完整 Router），零 mock：
//! - ① SCIM 组 list/count、get、管理端 list 三条入口对同一"存活/软删"边界
//!   口径一致（count 与 Resources 同源、对外与管理端同源）。
//!   **立案发现**：`sys_scim_group.del_flag` 在 m20260924_000008 建表为
//!   `VARCHAR(1) NOT NULL DEFAULT '0'`，迁移库无法产生 NULL 行，因此"把真实组
//!   改成 NULL"的夹具在迁移库上不可行。故 NULL 语义差改用**同一真实 SQLite
//!   测试库**上的可空临时表取证：旧判据 `del_flag <> '2'` 必漏 NULL，新常量
//!   `USER_ALIVE_SQL` 必命中——这正是三处防御性收口的语义差。
//! - ② 全局搜索必须命中 `del_flag IS NULL` 的存活用户（修复前
//!   `.filter(DelFlag.ne("2"))` 在三值逻辑下对 NULL 求值为 NULL ⇒ 必漏）。

use super::TestContext;
use axum::body::{Body, to_bytes};
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use std::net::{IpAddr, SocketAddr};
use tower::ServiceExt;

const BEARER: &str = "Bearer scim-test-bearer-token-0123456789abcdef";

async fn raw_get(
    app: &axum::Router,
    peer_ip: IpAddr,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::empty()).expect("构造 SCIM GET 请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer_ip, 4321))));
    let resp = app.clone().oneshot(req).await.expect("oneshot 失败");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// ①-a 端到端：SCIM list/count、SCIM get、管理端 list 对同一组口径一致；
/// ①-b 判据证伪：真实 SQLite 上旧裸 SQL 漏 NULL、共享常量纳入 NULL。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scim_group_list_count_get_and_admin_list_agree_on_null_del_flag() {
    let ctx = TestContext::new().await;

    // 经 SCIM API 建组，id 来自真实响应。
    let body = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": "b326-null-alive-group"
    })
    .to_string();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/scim/v2/Groups")
        .header("authorization", BEARER)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("构造建组请求失败");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ctx.peer_ip, 4321))));
    let resp = ctx.app.clone().oneshot(req).await.expect("建组失败");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap_or_default();
    let created: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "建组应 201: {}",
        String::from_utf8_lossy(&bytes)
    );
    let gid: i64 = created["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("建组响应应含数字 id");

    // ---- ①-a 端到端：三处入口对"存活组"口径一致 ----
    let uri = "/scim/v2/Groups?startIndex=1&count=200";
    let (st, list) = raw_get(&ctx.app, ctx.peer_ip, uri, &[("authorization", BEARER)]).await;
    assert_eq!(st, StatusCode::OK, "SCIM list 应 200: {list}");
    let ids: Vec<i64> = list["Resources"]
        .as_array()
        .expect("Resources 必须是数组")
        .iter()
        .filter_map(|r| r["id"].as_str().and_then(|s| s.parse().ok()))
        .collect();
    assert!(ids.contains(&gid), "存活组必须进 SCIM Resources：{ids:?}");
    let total = list["totalResults"]
        .as_u64()
        .expect("totalResults 必须是数字");

    // get 必须能取回同一行——list/get 一致性（修复前 NULL 组正好在此自相矛盾）。
    let (st, got) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &format!("/scim/v2/Groups/{gid}"),
        &[("authorization", BEARER)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "get 必须命中存活组");
    assert_eq!(
        got["id"].as_str().and_then(|s| s.parse::<i64>().ok()),
        Some(gid),
        "get 与 list 必须指向同一行"
    );

    // 管理端 list 与对外 SCIM list 是两条入口，判据必须一致。
    let admin = ctx
        .get_json("/system/scimGroup/list?pageNum=1&pageSize=100")
        .await;
    let admin_rows = admin["rows"].as_array().expect("rows 必须是数组");
    assert!(
        admin_rows
            .iter()
            .any(|r| r["groupId"].as_i64() == Some(gid)),
        "存活组必须同时出现在管理端列表：{admin}"
    );

    // ---- ①-b 判据证伪：同一真实 SQLite 引擎上证明 NULL 漏读差 ----
    // sys_scim_group.del_flag 迁移库有 NOT NULL，不能直接造 NULL 组；用临时
    // 可空表在**同一个真实测试库**里跑旧/新两条判据，取证语义差（零 mock）。
    ctx.state
        .db
        .execute_unprepared(
            "CREATE TABLE b326_null_alive_probe (id INTEGER PRIMARY KEY, del_flag VARCHAR(1))",
        )
        .await
        .expect("建可空判据探针表");
    ctx.state
        .db
        .execute_unprepared(
            "INSERT INTO b326_null_alive_probe (id, del_flag) VALUES (1, NULL), (2, '0'), (3, '2')",
        )
        .await
        .expect("插探针种子");
    let old_count = crate::common::raw_cell::aggregate_count(
        ctx.state
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) AS c FROM b326_null_alive_probe WHERE del_flag <> '2'",
                [],
            ))
            .await
            .expect("旧判据 count 查询"),
        "c",
    )
    .expect("读 c");
    let new_count = crate::common::raw_cell::aggregate_count(
        ctx.state
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                format!(
                    "SELECT COUNT(*) AS c FROM b326_null_alive_probe WHERE {}",
                    crate::common::alive::USER_ALIVE_SQL
                ),
                [],
            ))
            .await
            .expect("共享判据 count 查询"),
        "c",
    )
    .expect("读 c");
    assert_eq!(
        old_count, 1,
        "旧裸判据 `del_flag <> '2'` 必然漏掉 NULL 存活行（只计 '0' 那行）"
    );
    assert_eq!(
        new_count, 2,
        "共享常量 USER_ALIVE_SQL 必须纳入 NULL 与 '0' 两行、排除 '2'——证明修复的语义差"
    );

    // ---- ①-a 续：软删差异法，证明 count 真的来自同一判据 ----
    ctx.state
        .db
        .execute_unprepared(&format!(
            "UPDATE sys_scim_group SET del_flag = '2' WHERE group_id = {gid}"
        ))
        .await
        .expect("把组改为软删");
    let (_, after) = raw_get(&ctx.app, ctx.peer_ip, uri, &[("authorization", BEARER)]).await;
    assert_eq!(
        after["totalResults"].as_u64().expect("totalResults"),
        total - 1,
        "软删后 totalResults 必须恰好 -1（count 与 Resources 同源）"
    );
    let (st, _) = raw_get(
        &ctx.app,
        ctx.peer_ip,
        &format!("/scim/v2/Groups/{gid}"),
        &[("authorization", BEARER)],
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "软删后 get 必须 404");
    let admin = ctx
        .get_json("/system/scimGroup/list?pageNum=1&pageSize=100")
        .await;
    let admin_rows = admin["rows"].as_array().expect("rows 必须是数组");
    assert!(
        !admin_rows
            .iter()
            .any(|r| r["groupId"].as_i64() == Some(gid)),
        "软删后管理端列表不得再出现该组：{admin}"
    );
}

/// ② 全局搜索必须命中 NULL del_flag 的存活用户（当前实现 `.ne("2")` 必漏）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_search_hits_null_del_flag_alive_user() {
    let ctx = TestContext::new().await;

    // TestContext 已用 admin/admin123 登录；sys_user.del_flag 在 init 迁移中为
    // `.char().default("0")` 无 NOT NULL，可安全改为 NULL（A 组同款夹具）。
    ctx.state
        .db
        .execute_unprepared("UPDATE sys_user SET del_flag = NULL WHERE user_name = 'admin'")
        .await
        .expect("把 admin del_flag 改为 NULL");

    let v = ctx.get_json("/common/global-search?q=admin").await;
    let items = v["data"].as_array().expect("data 必须是数组");
    let hit = items
        .iter()
        .find(|i| i["type"].as_str() == Some("user") && i["title"].as_str() == Some("admin"));
    assert!(
        hit.is_some(),
        "NULL del_flag 的存活用户 admin 必须出现在全局搜索 user 域：{v}"
    );
    assert_eq!(
        hit.expect("user 域命中")["id"].as_i64(),
        Some(1),
        "命中的应是 user_id=1 的 admin 本人"
    );

    // 差异法：软删后同一词不得再命中该用户，证明命中确实来自 NULL 行被纳入。
    ctx.state
        .db
        .execute_unprepared("UPDATE sys_user SET del_flag = '2' WHERE user_name = 'admin'")
        .await
        .expect("把 admin 改为软删");
    let v = ctx.get_json("/common/global-search?q=admin").await;
    let items = v["data"].as_array().expect("data 必须是数组");
    assert!(
        !items
            .iter()
            .any(|i| i["type"].as_str() == Some("user") && i["id"].as_i64() == Some(1)),
        "软删后全局搜索不得再命中该用户：{v}"
    );
}
