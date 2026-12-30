// stepby-axum/src/integration_tests/mq_outbox.rs
//! b682：可插拔 MQ 事务型 outbox 端到端集成测试（真实 Redis Stream + 真实 HTTP 链路）。
//!
//! 断言的是业务链路而不是函数：
//! 1. 默认 `[mq].provider = "off"`：创建租户照常成功且 `sys_event_outbox` 零行（零副作用）；
//! 2. 显式启用 `redis_stream`：`POST /system/tenant`、`PUT /system/tenant/changeStatus`
//!    在各自业务事务内写入 outbox；后台 dispatcher（真实 `RedisStreamPublisher`）把事件
//!    `XADD` 到真实 Redis Stream；线消息顶层带 `id` / `attempt` / `topic` 且保留信封字段；
//!    outbox 行最终标记 `published`。

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;
use std::time::Duration;
use tokio::sync::watch;

use crate::config::settings::{MqConfig, MqProvider, MqRedisStreamConfig};
use crate::entity::sys_event_outbox::{Column as OutboxColumn, Entity as SysEventOutbox};
use crate::integration_tests::TestContext;

fn scalar_string(v: &redis::Value) -> Option<String> {
    match v {
        redis::Value::BulkString(bytes) => std::str::from_utf8(bytes).ok().map(str::to_string),
        redis::Value::SimpleString(s) => Some(s.clone()),
        _ => None,
    }
}

/// 从 XRANGE 回复提取第一条 entry 的 (stream_id, fields map)
fn first_stream_entry(reply: &redis::Value) -> Option<(String, Vec<(String, String)>)> {
    let entries = match reply {
        redis::Value::Array(a) => a,
        _ => return None,
    };
    let first = entries.first()?;
    let pair = match first {
        redis::Value::Array(a) => a,
        _ => return None,
    };
    let stream_id = scalar_string(pair.first()?)?;
    let raw_fields = match pair.get(1)? {
        redis::Value::Array(a) => a,
        _ => return None,
    };
    let mut fields = Vec::new();
    for chunk in raw_fields.chunks(2) {
        if chunk.len() == 2
            && let (Some(k), Some(v)) = (scalar_string(&chunk[0]), scalar_string(&chunk[1]))
        {
            fields.push((k, v));
        }
    }
    Some((stream_id, fields))
}

#[tokio::test]
async fn test_mq_off_tenant_create_writes_no_outbox_and_stays_green() {
    let ctx = TestContext::new().await;
    assert_eq!(ctx.state.mq_service.provider(), MqProvider::Off);
    assert!(!ctx.state.mq_service.enabled());
    let v = ctx
        .post_json("/system/tenant", json!({ "tenantName": "b682 off 档租户" }))
        .await;
    ctx.assert_ok(&v);
    let created_tid = v["data"]["tenantId"]
        .as_i64()
        .expect("创建租户应返回 tenantId");
    let rows = SysEventOutbox::find()
        .filter(OutboxColumn::TenantId.eq(created_tid))
        .all(&ctx.state.db)
        .await
        .expect("查询 outbox 失败");
    assert!(
        rows.is_empty(),
        "provider=off（默认）不得写入任何 outbox 行，实际 {} 行",
        rows.len()
    );
}

#[tokio::test]
async fn test_mq_redis_stream_tenant_lifecycle_enqueue_dispatch_and_xadd() {
    let stream = format!("stepby:events:it:{}", uuid::Uuid::new_v4());
    let stream_cfg = stream.clone();
    let ctx = TestContext::new_with(&[], move |s| {
        s.mq = MqConfig {
            provider: MqProvider::RedisStream.as_str().to_string(),
            poll_interval_ms: 100,
            lease_secs: 5,
            batch_size: 20,
            redis_stream: MqRedisStreamConfig {
                stream: stream_cfg.clone(),
                max_len: 10_000,
            },
            ..Default::default()
        };
    })
    .await;
    assert!(ctx.state.mq_service.enabled());
    assert_eq!(ctx.state.mq_service.provider(), MqProvider::RedisStream);

    // ① 真实 HTTP：创建租户 ⇒ 租户初始化事务内写 outbox（未启动 dispatcher 前应为 pending）
    let v = ctx
        .post_json(
            "/system/tenant",
            json!({ "tenantName": "b682 MQ 链路租户" }),
        )
        .await;
    ctx.assert_ok(&v);
    let tid = v["data"]["tenantId"]
        .as_i64()
        .expect("创建租户应返回 tenantId");
    let pending = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq("pending"))
        .all(&ctx.state.db)
        .await
        .expect("查询 outbox 失败");
    assert_eq!(
        pending.len(),
        1,
        "启用 MQ 后创建租户应在同一事务写入 1 行 outbox"
    );
    let created_row = &pending[0];
    assert_eq!(created_row.event_type, "tenant.created");
    assert_eq!(created_row.tenant_id, tid);
    let stored_env: serde_json::Value =
        serde_json::from_str(&created_row.payload).expect("outbox payload 应为合法信封 JSON");
    assert_eq!(stored_env["source"], "stepby");
    assert_eq!(stored_env["event"], "tenant.created");
    assert_eq!(stored_env["data"]["tenantId"], tid);

    // ② 真实 HTTP：停用租户 ⇒ 状态变更事务内写第二条 outbox（tenant.status_changed）
    let v = ctx
        .put_json(
            "/system/tenant/changeStatus",
            json!({ "tenantId": tid, "status": "1" }),
        )
        .await;
    ctx.assert_ok(&v);
    let rows_after = SysEventOutbox::find()
        .filter(OutboxColumn::TenantId.eq(tid))
        .all(&ctx.state.db)
        .await
        .expect("查询 outbox 失败");
    assert_eq!(rows_after.len(), 2, "创建 + 停用应各写一行 outbox");
    assert!(
        rows_after
            .iter()
            .any(|r| r.event_type == "tenant.status_changed"),
        "停用租户应写入 tenant.status_changed outbox 行"
    );

    // ③ 启动真实 dispatcher worker（真实 Redis 客户端 + XADD）并轮询直到两行 published
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    assert!(
        ctx.state
            .mq_service
            .start_dispatcher(ctx.state.db.clone(), shutdown_rx),
        "redis_stream provider 应启动 dispatcher"
    );
    let mut redis_conn = ctx.redis.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let reply: redis::Value = loop {
        let r: redis::Value = redis::cmd("XRANGE")
            .arg(&stream)
            .arg("-")
            .arg("+")
            .query_async(&mut redis_conn)
            .await
            .expect("XRANGE 查询失败");
        let count = match &r {
            redis::Value::Array(a) => a.len(),
            _ => 0,
        };
        if count >= 2 {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "等待 MQ dispatcher 投递到 Redis Stream 超时（stream={stream}，当前条目={count}）"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _ = shutdown_tx.send(true);

    // ④ 校验真实 stream 线消息：顶层 id/attempt/topic + 信封四字段；payload 可按 id 幂等去重
    let entries = match &reply {
        redis::Value::Array(a) => a.clone(),
        _ => panic!("XRANGE 回复应为数组"),
    };
    let mut parsed = Vec::new();
    for entry in &entries {
        let (_sid, fields) = first_stream_entry(&redis::Value::Array(vec![entry.clone()]))
            .expect("XRANGE entry 结构异常");
        let map: std::collections::HashMap<_, _> = fields.into_iter().collect();
        let msg: serde_json::Value =
            serde_json::from_str(map.get("message").expect("stream entry 缺 message 字段"))
                .expect("stream 线消息应为合法 JSON");
        parsed.push((map, msg));
    }
    let created_wire = parsed
        .iter()
        .find(|(m, _)| m.get("event").map(String::as_str) == Some("tenant.created"))
        .map(|(m, msg)| (m.clone(), msg.clone()))
        .expect("stream 中应有 tenant.created 线消息");
    let (created_fields, created_msg) = created_wire;
    assert_eq!(
        created_fields.get("event").map(String::as_str),
        Some("tenant.created")
    );
    assert_eq!(
        created_fields.get("topic").map(String::as_str),
        Some("stepby.events.tenant.created")
    );
    let event_id = created_msg["id"].as_str().expect("线消息顶层应有 id");
    assert!(!event_id.is_empty());
    assert_eq!(created_msg["attempt"], 1);
    assert_eq!(created_msg["topic"], "stepby.events.tenant.created");
    assert_eq!(created_msg["event"], "tenant.created");
    assert_eq!(created_msg["source"], "stepby");
    assert_eq!(created_msg["data"]["tenantId"], tid);
    assert_eq!(created_fields.get("id").map(String::as_str), Some(event_id));

    let changed_msg = parsed
        .iter()
        .find(|(m, _)| m.get("event").map(String::as_str) == Some("tenant.status_changed"))
        .map(|(_, msg)| msg.clone())
        .expect("stream 中应有 tenant.status_changed 线消息");
    assert_eq!(changed_msg["data"]["status"], "1");

    // ⑤ outbox 行最终标记 published（轮询，允许 dispatcher 写回晚于 XADD 的窄窗口）
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = SysEventOutbox::find()
            .filter(OutboxColumn::TenantId.eq(tid))
            .all(&ctx.state.db)
            .await
            .expect("查询 outbox 失败");
        if rows.len() == 2 && rows.iter().all(|r| r.status == "published") {
            assert!(rows.iter().all(|r| r.attempts == 1));
            assert!(rows.iter().all(|r| r.published_at.is_some()));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "等待 outbox 标记 published 超时：{:?}",
            rows.iter()
                .map(|r| (&r.event_type, &r.status, r.attempts))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // ⑥ /metrics 暴露 stepby_mq_* 指标族（固定族名可见，不泄露 payload）
    let metrics_v = {
        let mut builder = axum::http::Request::builder().uri("/metrics");
        if !ctx.state.config.monitor.metrics_token.is_empty() {
            builder = builder.header(
                "authorization",
                format!("Bearer {}", ctx.state.config.monitor.metrics_token),
            );
        }
        let req = builder
            .body(axum::body::Body::empty())
            .expect("构造 /metrics 请求失败");
        let resp = tower::ServiceExt::oneshot(ctx.app.clone(), req)
            .await
            .expect("/metrics 请求失败");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("/metrics 读取体失败");
        String::from_utf8_lossy(&body).to_string()
    };
    assert!(metrics_v.contains("stepby_mq_events_total{outcome=\"enqueued\"}"));
    assert!(metrics_v.contains("stepby_mq_events_total{outcome=\"published\"}"));
    assert!(metrics_v.contains("stepby_mq_pending"));
    assert!(metrics_v.contains("stepby_mq_oldest_pending_age_seconds"));
}
