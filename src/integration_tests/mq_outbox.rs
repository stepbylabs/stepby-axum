// stepby-axum/src/integration_tests/mq_outbox.rs
//! b682：可插拔 MQ 事务型 outbox 端到端集成测试（真实 Redis Stream + 真实 HTTP 链路）。
//!
//! 断言的是业务链路而不是函数：
//! 1. 默认 `[mq].provider = "off"`：创建租户照常成功且 `sys_event_outbox` 零行（零副作用）；
//! 2. 显式启用 `redis_stream`：`POST /system/tenant`、`PUT /system/tenant/changeStatus`
//!    在各自业务事务内写入 outbox；后台 dispatcher（真实 `RedisStreamPublisher`）把事件
//!    `XADD` 到真实 Redis Stream；线消息顶层带 `id` / `attempt` / `topic` 且保留信封字段；
//!    outbox 行最终标记 `published`。

use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use serde_json::json;
use std::time::Duration;
use tokio::sync::watch;

use crate::config::settings::{MqConfig, MqProvider, MqRedisStreamConfig};
use crate::entity::sys_audit_change::{Column as AuditColumn, Entity as SysAuditChange};
use crate::entity::sys_event_outbox::{
    ActiveModel as OutboxActiveModel, Column as OutboxColumn, Entity as SysEventOutbox,
};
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
    let ctx = TestContext::new_with(&[("mq.outbound", "on")], move |s| {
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

fn redis_stream_mq_config(stream: String, poll_interval_ms: u64) -> MqConfig {
    MqConfig {
        provider: MqProvider::RedisStream.as_str().to_string(),
        poll_interval_ms,
        lease_secs: 5,
        batch_size: 20,
        redis_stream: MqRedisStreamConfig {
            stream,
            max_len: 10_000,
        },
        ..Default::default()
    }
}

/// M5：平台 MQ 管理面全链——能力位开启后写 outbox → 列表不含 payload →
/// 构造 dead → 概览/过滤可见 → 重放幂等（首次重置+审计，二次 skipped 不重复审计）
/// → 审计快照不含 payload；末尾验证新增告警指标 `mq_dead` 可创建并真实评估命中。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mq_admin_console_lists_without_payload_and_replays_dead_idempotently() {
    let stream = format!("stepby:events:admin-it:{}", uuid::Uuid::new_v4());
    let ctx = TestContext::new_with(&[("mq.outbound", "on")], move |s| {
        // 不启动 dispatcher（poll interval 很大），让行保持 pending 供管理面断言
        s.mq = redis_stream_mq_config(stream, 600_000);
    })
    .await;

    let v = ctx
        .post_json(
            "/system/tenant",
            json!({ "tenantName": "b684 MQ 管理面租户" }),
        )
        .await;
    ctx.assert_ok(&v);
    let tid = v["data"]["tenantId"]
        .as_i64()
        .expect("创建租户应返回 tenantId");

    let row = SysEventOutbox::find()
        .filter(OutboxColumn::TenantId.eq(tid))
        .one(&ctx.state.db)
        .await
        .expect("查询 outbox 失败")
        .expect("开放能力位后租户创建应写入 outbox");
    assert_eq!(row.status, "pending");
    let id = row.id;
    let event_id = row.event_id.clone();
    let original_payload = row.payload.clone();

    // 1) 列表：JSON 响应没有 payload 字段，也不回显 payload 原文
    let list_v = ctx
        .get_json(&format!(
            "/monitor/mq/outbox/list?status=pending&tenantId={tid}&pageNum=1&pageSize=20"
        ))
        .await;
    ctx.assert_ok(&list_v);
    let rows = list_v["rows"].as_array().expect("列表应返回 rows");
    assert_eq!(rows.len(), 1, "应命中刚写入的 1 行 outbox：{list_v}");
    assert_eq!(rows[0]["id"].as_i64(), Some(id));
    assert_eq!(rows[0]["tenantId"].as_i64(), Some(tid));
    assert_eq!(rows[0]["eventType"].as_str(), Some("tenant.created"));
    assert!(
        rows[0].get("payload").is_none(),
        "列表 DTO 不得包含 payload 字段"
    );
    assert!(
        !list_v.to_string().contains(&original_payload),
        "列表响应不得回显 payload 原文"
    );

    // 2) 构造 dead 行，同时把 payload 替换成唯一标记，验证管理面/审计/探针全链不泄露
    const PAYLOAD_MARKER: &str = "b684-secret-payload-marker";
    let mut am: OutboxActiveModel = row.into();
    am.payload = Set(format!("{{\"secret\":\"{PAYLOAD_MARKER}\"}}"));
    am.status = Set("dead".to_string());
    am.attempts = Set(3);
    am.last_error = Set(Some("simulated broker failure".to_string()));
    am.next_retry_at = Set(None);
    am.published_at = Set(None);
    am.update(&ctx.state.db)
        .await
        .expect("更新 outbox 为 dead 失败");

    let overview = ctx.get_json("/monitor/mq/overview").await;
    ctx.assert_ok(&overview);
    assert_eq!(overview["data"]["enabled"].as_bool(), Some(true));
    assert_eq!(overview["data"]["provider"].as_str(), Some("redis_stream"));
    assert!(
        overview["data"]["dead"].as_i64().unwrap_or(0) >= 1,
        "概览 dead 应 >=1：{overview}"
    );
    assert!(
        overview["data"]["pending"].as_i64().is_some(),
        "概览应返回 pending：{overview}"
    );
    assert!(overview["data"]["published"].as_i64().is_some());
    assert!(
        overview["data"]["oldestPendingAgeSeconds"]
            .as_i64()
            .is_some()
    );

    let dead_list = ctx
        .get_json(&format!(
            "/monitor/mq/outbox/list?status=dead&tenantId={tid}&pageNum=1&pageSize=20"
        ))
        .await;
    ctx.assert_ok(&dead_list);
    let dead_rows = dead_list["rows"].as_array().expect("dead 列表应返回 rows");
    assert_eq!(dead_rows.len(), 1, "dead 过滤应命中目标行：{dead_list}");
    assert_eq!(dead_rows[0]["id"].as_i64(), Some(id));
    assert!(
        dead_rows[0].get("payload").is_none(),
        "列表 DTO 不得包含 payload 字段"
    );
    assert!(
        !dead_list.to_string().contains(PAYLOAD_MARKER),
        "列表响应不得泄露 payload 原文"
    );

    // 3) 首次重放：dead → pending/attempts=0/lease 清空/last_error 清空/保留 event_id
    let replay1 = ctx
        .post_json("/monitor/mq/outbox/replay", json!({ "ids": [id] }))
        .await;
    ctx.assert_ok(&replay1);
    assert_eq!(replay1["data"]["requested"].as_u64(), Some(1), "{replay1}");
    assert_eq!(replay1["data"]["replayed"].as_u64(), Some(1), "{replay1}");
    assert_eq!(replay1["data"]["skipped"].as_u64(), Some(0), "{replay1}");
    assert_eq!(
        replay1["data"]["items"][0]["outcome"].as_str(),
        Some("replayed")
    );

    let after = SysEventOutbox::find_by_id(id)
        .one(&ctx.state.db)
        .await
        .expect("重放后查询失败")
        .expect("重放后行应仍存在");
    assert_eq!(after.status, "pending");
    assert_eq!(after.attempts, 0);
    assert!(after.next_retry_at.is_none());
    assert!(after.lease_owner.is_none());
    assert!(after.lease_until.is_none());
    assert!(after.last_error.is_none());
    assert!(after.published_at.is_none());
    assert_eq!(
        after.event_id, event_id,
        "重放必须保留原 event_id 供下游幂等去重"
    );

    // 4) 审计：恰有一条 UPDATE；before=dead/after=pending；快照不含 payload 标记
    let audits = SysAuditChange::find()
        .filter(AuditColumn::TableName.eq("sys_event_outbox"))
        .order_by_asc(AuditColumn::Id)
        .all(&ctx.state.db)
        .await
        .expect("查询审计失败");
    assert_eq!(
        audits.len(),
        1,
        "首次重放应写 1 条审计，实际 {}",
        audits.len()
    );
    let audit = &audits[0];
    assert_eq!(audit.action, "UPDATE");
    assert_eq!(audit.row_pk, id.to_string());
    let before: serde_json::Value =
        serde_json::from_str(audit.before_data.as_deref().unwrap_or("null")).expect("before JSON");
    let after_data: serde_json::Value =
        serde_json::from_str(audit.after_data.as_deref().unwrap_or("null")).expect("after JSON");
    assert_eq!(before["status"].as_str(), Some("dead"));
    assert_eq!(after_data["status"].as_str(), Some("pending"));
    assert!(after_data["attempts"].as_i64() == Some(0));
    for snapshot in [&before, &after_data] {
        assert!(
            snapshot.get("payload").is_none(),
            "审计快照不得包含 payload 字段"
        );
        assert!(
            !snapshot.to_string().contains(PAYLOAD_MARKER),
            "审计快照不得包含 payload 原文"
        );
    }

    // 5) 二次重放同一 id：幂等 skipped，不重复重置、不新增审计
    let replay2 = ctx
        .post_json("/monitor/mq/outbox/replay", json!({ "ids": [id] }))
        .await;
    ctx.assert_ok(&replay2);
    assert_eq!(replay2["data"]["replayed"].as_u64(), Some(0), "{replay2}");
    assert_eq!(replay2["data"]["skipped"].as_u64(), Some(1), "{replay2}");
    assert_eq!(
        replay2["data"]["items"][0]["outcome"].as_str(),
        Some("skipped")
    );
    assert!(replay2["data"]["items"][0]["reason"].is_string());
    let audits_after = SysAuditChange::find()
        .filter(AuditColumn::TableName.eq("sys_event_outbox"))
        .all(&ctx.state.db)
        .await
        .expect("二次查询审计失败");
    assert_eq!(audits_after.len(), 1, "幂等 skipped 不得新增审计");

    // 6) 告警指标 mq_dead：可创建规则并被手动评估读到真实计数（先重置回 dead=1 再评估）
    let mut am2: OutboxActiveModel = after.into();
    am2.status = Set("dead".to_string());
    am2.attempts = Set(3);
    am2.update(&ctx.state.db)
        .await
        .expect("重置 dead 供告警评估失败");
    let rule = ctx
        .post_json(
            "/monitor/alert",
            json!({
                "name": "b684_mq_dead_it",
                "metric": "mq_dead",
                "comparator": "ge",
                "threshold": 1,
                "silentMinutes": 0,
                "enabled": "1"
            }),
        )
        .await;
    ctx.assert_ok(&rule);
    let rule_id = rule["data"]["id"].as_i64().expect("新增告警规则应返回 id");
    let eval = ctx
        .post_json(&format!("/monitor/alert/{rule_id}/evaluate"), json!(null))
        .await;
    ctx.assert_ok(&eval);
    assert!(
        eval["data"]["metricValue"].as_f64().unwrap_or(0.0) >= 1.0,
        "mq_dead 评估值应 >=1：{eval}"
    );
    assert_eq!(
        eval["data"]["fired"].as_bool(),
        Some(true),
        "阈值命中应触发：{eval}"
    );
}

/// M5：`/health` 的 `mq` 探针——启用且存在死信时 DEGRADED，detail 只报计数不泄 payload。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mq_health_probe_degrades_on_dead_and_never_leaks_payload() {
    let stream = format!("stepby:events:probe-it:{}", uuid::Uuid::new_v4());
    let ctx = TestContext::new_with(&[("mq.outbound", "on")], move |s| {
        s.mq = redis_stream_mq_config(stream, 600_000);
        s.health.external_probes = "basic".to_string();
    })
    .await;

    let v = ctx
        .post_json(
            "/system/tenant",
            json!({ "tenantName": "b684 MQ 探针租户" }),
        )
        .await;
    ctx.assert_ok(&v);
    let tid = v["data"]["tenantId"]
        .as_i64()
        .expect("创建租户应返回 tenantId");
    let row = SysEventOutbox::find()
        .filter(OutboxColumn::TenantId.eq(tid))
        .one(&ctx.state.db)
        .await
        .expect("查询 outbox 失败")
        .expect("应写入 outbox 行");
    const MARKER: &str = "b684-probe-secret-marker";
    let mut am: OutboxActiveModel = row.into();
    am.payload = Set(format!("{{\"secret\":\"{MARKER}\"}}"));
    am.status = Set("dead".to_string());
    am.attempts = Set(3);
    am.last_error = Set(Some("probe-simulated-failure".to_string()));
    am.update(&ctx.state.db).await.expect("更新为 dead 失败");

    let health = ctx.get_json("/health").await;
    assert_eq!(
        health["data"]["status"].as_str(),
        Some("UP"),
        "外部探针不得改核心 status：{health}"
    );
    let probes = health["data"]["external"]
        .as_array()
        .expect("basic 档应有 external 数组");
    let mq = probes
        .iter()
        .find(|p| p["name"].as_str() == Some("mq"))
        .unwrap_or_else(|| panic!("external 数组应包含 mq 探针：{health}"));
    assert_eq!(
        mq["status"].as_str(),
        Some("DEGRADED"),
        "存在死信时 mq 探针应为 DEGRADED：{mq}"
    );
    let detail = mq["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("dead=1"), "detail 应报死信计数：{detail}");
    assert!(
        !health.to_string().contains(MARKER),
        "/health 响应绝不能泄露 outbox payload 原文：{health}"
    );
}
