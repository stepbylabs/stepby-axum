// stepby-axum/src/integration_tests/ai_quota_http.rs
//! R6-Q：NL2SQL 日配额（请求数 / token 估算）与历史用量聚合的 **HTTP 层**回归。
//!
//! 这些用例不发任何真实 LLM 请求：配额拒绝发生在 provider 调用之前；
//! 重放用例只重跑白名单 SQL。因此只要 429/200 的结论与“没有落历史”可证，
//! 就能在不依赖外部凭据的情况下锁定整条配额闸链路。

use super::TestContext;
use crate::ai::quota::{QuotaMetric, QuotaScope, local_day_bucket, quota_key};
use axum::http::{Method, StatusCode};
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};

const HISTORY_ID: i64 = 9301;

fn ai_base_payload() -> serde_json::Value {
    serde_json::json!({
        "enabled": true,
        "provider": "openai",
        "baseUrl": super::AI_PUBLIC_BASE_URL,
        "apiKey": "sk-ai-quota-it",
        "model": "gpt-4o-mini",
        "allowedTables": ["sys_user"]
    })
}

async fn put_ai_quota(
    ctx: &TestContext,
    daily_requests: u64,
    daily_tokens: u64,
    tenant_requests: u64,
    tenant_tokens: u64,
) {
    let mut payload = ai_base_payload();
    let obj = payload.as_object_mut().expect("对象");
    obj.insert("dailyRequestLimit".into(), daily_requests.into());
    obj.insert("dailyTokenLimit".into(), daily_tokens.into());
    obj.insert("tenantDailyRequestLimit".into(), tenant_requests.into());
    obj.insert("tenantDailyTokenLimit".into(), tenant_tokens.into());
    let v = ctx.put_json("/system/aiConfig", payload).await;
    assert_eq!(v["code"], 200, "保存 AI 配额配置必须成功，实际 {v}");
}

async fn insert_history(ctx: &TestContext, id: i64, tid: i64, uid: i64, question: &str, sql: &str) {
    ctx.state
        .db
        .execute_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "INSERT OR IGNORE INTO ai_chat_history \
             (id, tenant_id, user_id, question, sql_text, tables_used, rows_count, duration_ms, success, create_time) \
             VALUES (?, ?, ?, ?, ?, 'sys_user', 1, 5, '1', CURRENT_TIMESTAMP)",
            [
                Value::from(id),
                Value::from(tid),
                Value::from(uid),
                Value::from(question),
                Value::from(sql),
            ],
        ))
        .await
        .expect("插入 AI 历史失败");
}

async fn history_rows_by_question(ctx: &TestContext, question: &str) -> i64 {
    let row = ctx
        .state
        .db
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) AS n FROM ai_chat_history WHERE question = ?",
            [Value::from(question)],
        ))
        .await
        .expect("计数失败")
        .expect("COUNT 必有一行");
    row.try_get::<i64>("", "n").expect("n 为整数")
}

/// 个人日请求上限：429 + 可读文案（已代入 limit/retry_after）+ Retry-After 头 + 不落历史。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ai_quota_user_request_limit_returns_429_with_retry_after() {
    let ctx = TestContext::new().await;
    put_ai_quota(&ctx, 1, 0, 0, 0).await;

    let day = local_day_bucket();
    let user_req_key = quota_key(&day, QuotaScope::User, 0, 1, QuotaMetric::Requests);
    assert_eq!(
        ctx.state
            .store
            .add_with_ttl(&user_req_key, 1, 600)
            .await
            .unwrap(),
        1,
        "夹具必须先把本人今日已用请求数推到上限"
    );

    let req = ctx.request(
        Method::POST,
        "/ai/chat",
        Some(serde_json::json!({ "question": "配额拒绝不应调用模型" })),
    );
    let (status, headers, bytes) = ctx.send_binary(req).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("错误响应必须是 JSON");
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "超限必须 429，实际 {status} {body}"
    );
    assert_eq!(body["code"], 429, "业务码与 HTTP 同向，实际 {body}");
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("今日 AI 提问次数已达上限（1 次）"),
        "文案必须代入真实 limit，实际 {msg}"
    );
    assert!(
        !msg.contains("%{") && !msg.contains("error.ai."),
        "文案不得泄露未渲染占位符或 i18n 键，实际 {msg}"
    );
    let retry = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("429 必须带数字 Retry-After 头，实际 headers={headers:?}"));
    assert!(
        (1..=86_400).contains(&retry),
        "Retry-After 必须落在到次日零点的合理区间，实际 {retry}"
    );
    assert_eq!(
        history_rows_by_question(&ctx, "配额拒绝不应调用模型").await,
        0,
        "配额拒绝必须发生在调用模型与落历史之前"
    );
    // 被拒请求不消耗配额：本次 +1 必须已回滚（计数停在 limit）
    assert_eq!(
        ctx.state.store.get(&user_req_key).await.unwrap().as_deref(),
        Some("1"),
        "用户配额拒绝必须回滚本次占位（计数应停在 limit=1）"
    );
    // 配额服务自身状态不得串到其它用户的桶
    let other_user_key = quota_key(&day, QuotaScope::User, 0, 2, QuotaMetric::Requests);
    assert_eq!(ctx.state.store.get(&other_user_key).await.unwrap(), None);
}

/// 租户日请求上限：租户桶耗尽时拒绝，且不得提前写入个人桶。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ai_quota_tenant_request_limit_rejects_before_user_bucket() {
    let ctx = TestContext::new().await;
    put_ai_quota(&ctx, 0, 0, 2, 0).await;

    let day = local_day_bucket();
    let tenant_req_key = quota_key(&day, QuotaScope::Tenant, 0, 1, QuotaMetric::Requests);
    assert_eq!(
        ctx.state
            .store
            .add_with_ttl(&tenant_req_key, 2, 600)
            .await
            .unwrap(),
        2,
        "夹具必须把租户今日已用请求数推到上限"
    );

    let req = ctx.request(
        Method::POST,
        "/ai/chat",
        Some(serde_json::json!({ "question": "租户配额拒绝" })),
    );
    let (status, headers, bytes) = ctx.send_binary(req).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON 响应");
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "租户超限必须 429，实际 {status} {body}"
    );
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("当前租户今日 AI 提问次数已达上限（2 次）"),
        "租户拒绝文案必须点名租户与 limit，实际 {msg}"
    );
    assert!(
        headers.get("retry-after").is_some(),
        "租户 429 同样必须带 Retry-After"
    );
    // 租户桶先占：租户超限时个人桶不应被额外 +1（否则用户换天/调整上限会莫名少一次）
    let user_req_key = quota_key(&day, QuotaScope::User, 0, 1, QuotaMetric::Requests);
    assert_eq!(
        ctx.state.store.get(&user_req_key).await.unwrap(),
        None,
        "租户桶拒绝后不得写入个人请求桶"
    );
}

/// token 预检在请求预留之前：token 超限返回 429，且不消耗请求次数。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ai_quota_token_limit_blocks_before_request_reservation() {
    let ctx = TestContext::new().await;
    put_ai_quota(&ctx, 10, 100, 0, 0).await;

    let day = local_day_bucket();
    let user_tok_key = quota_key(&day, QuotaScope::User, 0, 1, QuotaMetric::Tokens);
    assert_eq!(
        ctx.state
            .store
            .add_with_ttl(&user_tok_key, 100, 600)
            .await
            .unwrap(),
        100
    );
    let req = ctx.request(
        Method::POST,
        "/ai/chat",
        Some(serde_json::json!({ "question": "token 配额拒绝" })),
    );
    let (status, headers, bytes) = ctx.send_binary(req).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON 响应");
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "token 超限必须 429，实际 {status} {body}"
    );
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("今日 AI token 用量已达上限（100 tokens）"),
        "token 拒绝文案必须代入 limit，实际 {msg}"
    );
    assert!(headers.get("retry-after").is_some());
    let user_req_key = quota_key(&day, QuotaScope::User, 0, 1, QuotaMetric::Requests);
    assert_eq!(
        ctx.state.store.get(&user_req_key).await.unwrap(),
        None,
        "token 预检失败发生在请求预留之前，不得消耗请求次数"
    );
}

/// 重放只校验请求数配额（不预检 token：重放不发模型请求、无新增 token 消耗）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ai_replay_checks_request_quota_only() {
    let ctx = TestContext::new().await;
    put_ai_quota(&ctx, 1, 1, 0, 0).await;
    insert_history(
        &ctx,
        HISTORY_ID,
        0,
        1,
        "配额重放夹具",
        "SELECT user_id, user_name FROM sys_user WHERE user_id = 1",
    )
    .await;

    let day = local_day_bucket();
    let user_tok_key = quota_key(&day, QuotaScope::User, 0, 1, QuotaMetric::Tokens);
    assert_eq!(
        ctx.state
            .store
            .add_with_ttl(&user_tok_key, 1, 600)
            .await
            .unwrap(),
        1,
        "夹具把 token 桶置为耗尽"
    );

    // token 桶耗尽不影响重放：它只消耗请求次数
    let v = ctx
        .post_json("/ai/replay", serde_json::json!({ "historyId": HISTORY_ID }))
        .await;
    assert_eq!(v["code"], 200, "重放不得被 token 配额误拒，实际 {v}");
    let n = v["data"]["rowCount"].as_i64().unwrap_or(-1);
    assert!(n >= 1, "重放必须真执行 SQL 返回行，实际 {v}");

    // 第二次重放越过请求上限 1 ⇒ 429
    let (status, body) = ctx
        .send_raw(ctx.request(
            Method::POST,
            "/ai/replay",
            Some(serde_json::json!({ "historyId": HISTORY_ID })),
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "重放超过请求配额必须 429，实际 {status} {body}"
    );
    assert_eq!(body["code"], 429);
    let msg = body["msg"].as_str().unwrap_or_default();
    assert!(
        msg.contains("今日 AI 提问次数已达上限（1 次）"),
        "实际 {msg}"
    );
}

/// 配置往返：四个配额字段在 GET/PUT 上使用 camelCase 线上名，缺省（旧客户端）不把已设值清零。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ai_quota_config_round_trip_and_omitted_fields_preserve_values() {
    let ctx = TestContext::new().await;
    let mut payload = ai_base_payload();
    let obj = payload.as_object_mut().expect("对象");
    obj.insert("dailyRequestLimit".into(), 12u64.into());
    obj.insert("dailyTokenLimit".into(), 3456u64.into());
    obj.insert("tenantDailyRequestLimit".into(), 78u64.into());
    obj.insert("tenantDailyTokenLimit".into(), 9012u64.into());
    let v = ctx.put_json("/system/aiConfig", payload).await;
    assert_eq!(v["code"], 200, "保存配额配置成功，实际 {v}");

    let v = ctx.get_json("/system/aiConfig").await;
    assert_eq!(
        v["data"]["dailyRequestLimit"], 12,
        "GET 回读 dailyRequestLimit，实际 {v}"
    );
    assert_eq!(v["data"]["dailyTokenLimit"], 3456, "实际 {v}");
    assert_eq!(v["data"]["tenantDailyRequestLimit"], 78, "实际 {v}");
    assert_eq!(v["data"]["tenantDailyTokenLimit"], 9012, "实际 {v}");

    // 旧客户端不发送四个配额字段时，不得把已设值覆盖回 0
    let v = ctx.put_json("/system/aiConfig", ai_base_payload()).await;
    assert_eq!(v["code"], 200, "旧载荷保存成功，实际 {v}");
    let v = ctx.get_json("/system/aiConfig").await;
    assert_eq!(
        v["data"]["dailyRequestLimit"], 12,
        "省略字段不得清零，实际 {v}"
    );
    assert_eq!(
        v["data"]["dailyTokenLimit"], 3456,
        "省略字段不得清零，实际 {v}"
    );
    assert_eq!(v["data"]["tenantDailyRequestLimit"], 78, "实际 {v}");
    assert_eq!(v["data"]["tenantDailyTokenLimit"], 9012, "实际 {v}");
}
