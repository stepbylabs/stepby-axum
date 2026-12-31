// stepby-axum/src/service/mq_admin_service.rs
//! MQ outbox 平台管理面（b684 / 路线图 M5）。
//!
//! 能力：
//! - 概览：provider 档位 + pending/dead/published 计数 + 最老待投递年龄（不读 payload）；
//! - 只读列表：按状态 / 事件类型 / 租户过滤，分页上限 100，响应 DTO **不含 payload**；
//! - 死信人工重放：仅 `dead` 行可重放（`pending` 会由 dispatcher 自动续投）；
//!   重置 `status=pending` / `attempts=0` / `next_retry_at=NULL` / `lease_* = NULL` /
//!   `last_error=NULL` / `published_at=NULL`，保留 `event_id` 供下游幂等去重；
//!   幂等：已不是 dead 的 id 返回 `skipped`（`not_dead`），不重复重置、不写审计；
//!   并发：整批包在 `write_guard::acquire_named_lock` 写闸内，逐行 CAS（`status='dead'`）
//!   与审计写入同一事务，失败整批回滚。
//!
//! 平台专属：本管理面只服务 `tenant_id == 0` 平台操作者（路由层 `platform_only_guard` +
//! 本层 `ensure_platform_operator` 双保险；`monitor:mq:` 已进平台专属权限前缀）。

use chrono::NaiveDateTime;
use sea_orm::*;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{default_page_num, default_page_size, page_args_capped};
use crate::entity::sys_event_outbox::{
    ActiveModel as OutboxActiveModel, Column as OutboxColumn, Entity as SysEventOutbox,
    Model as OutboxModel,
};
use crate::service::mq_service::{
    MqService, OUTBOX_STATUS_DEAD, OUTBOX_STATUS_PENDING, OUTBOX_STATUS_PUBLISHED,
};
use crate::shared_store::SharedStore;

/// MQ outbox 列表分页上限（管理面按 100 封顶；前端分页器用同一个数字）。
pub const MQ_OUTBOX_MAX_PAGE_SIZE: u64 = 100;
/// 单次人工重放批量上限（与批量删除同量级，避免一次点击把大量死信同时打向 broker）。
pub const MQ_OUTBOX_MAX_REPLAY_BATCH: usize = 100;
/// 重放写闸 TTL（秒）：持锁期间逐行重放，异常退出最多占用 30s 自动释放。
pub const MQ_OUTBOX_REPLAY_LOCK_TTL_SECS: u64 = 30;

/// MQ 管理面概览 DTO（不含任何 payload 原文）。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MqOverviewVo {
    /// provider 是否启用（`[mq].provider != off`）
    pub enabled: bool,
    /// provider 名称：off | redis_stream | rabbitmq | kafka | nats
    pub provider: String,
    /// 待投递（含重试退避等待中）行数
    pub pending: i64,
    /// 死信行数（达到 max_attempts，等待人工重放或排查）
    pub dead: i64,
    /// 已成功投递行数
    pub published: i64,
    /// 最老 pending 行自创建以来的秒数（无 pending 时为 0）
    pub oldest_pending_age_seconds: i64,
}

/// outbox 计数快照（告警指标/健康探针/概览共用同一份查询口径）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxCounters {
    pub pending: i64,
    pub dead: i64,
    pub published: i64,
    pub oldest_pending_age_seconds: i64,
}

/// outbox 行只读 DTO —— **故意不包含 payload 字段**。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MqOutboxRowVo {
    pub id: i64,
    pub event_id: String,
    pub tenant_id: i64,
    pub event_type: String,
    pub status: String,
    pub attempts: i32,
    #[serde(serialize_with = "crate::common::datetime::serialize_opt")]
    pub next_retry_at: Option<NaiveDateTime>,
    pub lease_owner: Option<String>,
    #[serde(serialize_with = "crate::common::datetime::serialize_opt")]
    pub lease_until: Option<NaiveDateTime>,
    pub last_error: Option<String>,
    #[serde(serialize_with = "crate::common::datetime::serialize")]
    pub created_at: NaiveDateTime,
    #[serde(serialize_with = "crate::common::datetime::serialize_opt")]
    pub published_at: Option<NaiveDateTime>,
}

impl From<OutboxModel> for MqOutboxRowVo {
    fn from(m: OutboxModel) -> Self {
        Self {
            id: m.id,
            event_id: m.event_id,
            tenant_id: m.tenant_id,
            event_type: m.event_type,
            status: m.status,
            attempts: m.attempts,
            next_retry_at: m.next_retry_at,
            lease_owner: m.lease_owner,
            lease_until: m.lease_until,
            last_error: m.last_error,
            created_at: m.created_at,
            published_at: m.published_at,
        }
    }
}

/// `GET /monitor/mq/outbox/list` 查询参数。
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MqOutboxListQuery {
    /// 状态过滤：pending | dead | published（缺省看全部）
    pub status: Option<String>,
    /// 事件类型包含过滤（例如 tenant.created）
    pub event_type: Option<String>,
    /// 租户 ID 精确过滤（0 = 平台事件）
    pub tenant_id: Option<i64>,
    pub page_num: Option<u64>,
    pub page_size: Option<u64>,
}

fn ensure_platform_operator(operator_tid: i64) -> Result<(), ServiceError> {
    if operator_tid == 0 {
        Ok(())
    } else {
        Err(ServiceError::forbidden(&crate::tr!(
            "error.mq.platform_only"
        )))
    }
}

/// 读取 outbox 计数快照。状态过滤走 `idx_sys_event_outbox_status_retry`。
pub async fn counters(db: &DatabaseConnection) -> Result<OutboxCounters, ServiceError> {
    let pending = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
        .count(db)
        .await?;
    let dead = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_DEAD))
        .count(db)
        .await?;
    let published = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PUBLISHED))
        .count(db)
        .await?;
    let oldest_row = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
        .order_by(OutboxColumn::CreatedAt, Order::Asc)
        .one(db)
        .await?;
    let now = crate::common::datetime::now_naive();
    let oldest_pending_age_seconds = oldest_row
        .map(|r| std::cmp::Ord::max((now - r.created_at).num_seconds(), 0))
        .unwrap_or(0);
    Ok(OutboxCounters {
        pending: i64::try_from(pending).unwrap_or(i64::MAX),
        dead: i64::try_from(dead).unwrap_or(i64::MAX),
        published: i64::try_from(published).unwrap_or(i64::MAX),
        oldest_pending_age_seconds,
    })
}

/// 概览：provider 状态 + 计数。
pub async fn overview(
    db: &DatabaseConnection,
    mq: &MqService,
    operator_tid: i64,
) -> Result<MqOverviewVo, ServiceError> {
    ensure_platform_operator(operator_tid)?;
    let c = counters(db).await?;
    Ok(MqOverviewVo {
        enabled: mq.enabled(),
        provider: mq.provider().as_str().to_string(),
        pending: c.pending,
        dead: c.dead,
        published: c.published,
        oldest_pending_age_seconds: c.oldest_pending_age_seconds,
    })
}

/// 只读分页列表；返回 DTO 不含 payload。
pub async fn list_outbox(
    db: &DatabaseConnection,
    operator_tid: i64,
    query: &MqOutboxListQuery,
) -> Result<(Vec<MqOutboxRowVo>, u64), ServiceError> {
    ensure_platform_operator(operator_tid)?;

    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    if let Some(st) = status.as_deref()
        && !matches!(
            st,
            OUTBOX_STATUS_PENDING | OUTBOX_STATUS_DEAD | OUTBOX_STATUS_PUBLISHED
        )
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.mq.invalid_status"
        )));
    }
    if let Some(tid) = query.tenant_id
        && tid < 0
    {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.mq.invalid_tenant"
        )));
    }
    let event_type = query
        .event_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (offset, limit) = page_args_capped(
        query.page_num.unwrap_or_else(default_page_num),
        query.page_size.unwrap_or_else(default_page_size),
        MQ_OUTBOX_MAX_PAGE_SIZE,
    );

    let build = || {
        let mut q = SysEventOutbox::find();
        if let Some(st) = status.as_deref() {
            q = q.filter(OutboxColumn::Status.eq(st));
        }
        if let Some(et) = event_type {
            // b694：跨层模糊搜索统一走 like_contains（自动转义 %/_/! 并声明 ESCAPE '!'，
            // 由 repository::sys_webhook_event 的形状锁逐层对账）。
            q = q.filter(OutboxColumn::EventType.like(crate::common::like_contains(&et)));
        }
        if let Some(tid) = query.tenant_id {
            q = q.filter(OutboxColumn::TenantId.eq(tid));
        }
        q
    };
    let total = build().count(db).await?;
    let rows = build()
        .order_by(OutboxColumn::Id, Order::Desc)
        .offset(offset)
        .limit(limit)
        .all(db)
        .await?;
    Ok((rows.into_iter().map(MqOutboxRowVo::from).collect(), total))
}

/// 单条重放结果。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MqReplayItem {
    pub id: i64,
    /// `replayed` 已重置为 pending / `skipped` 未改动
    pub outcome: String,
    /// skipped 时的人读原因（已本地化）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 人工重放结果汇总。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MqReplayReport {
    pub requested: usize,
    pub replayed: usize,
    pub skipped: usize,
    pub items: Vec<MqReplayItem>,
}

/// 审计快照视图：**不含 payload**，只记录投递状态机相关字段。
fn audit_view(row: &OutboxModel) -> serde_json::Value {
    serde_json::json!({
        "id": row.id,
        "eventId": row.event_id,
        "tenantId": row.tenant_id,
        "eventType": row.event_type,
        "status": row.status,
        "attempts": row.attempts,
        "nextRetryAt": row.next_retry_at,
        "leaseOwner": row.lease_owner,
        "leaseUntil": row.lease_until,
        "lastError": row.last_error,
        "createdAt": row.created_at,
        "publishedAt": row.published_at,
    })
}

/// 死信人工重放。
///
/// 约束：
/// - 平台专属（服务层再判一次，路由层 platform_only_guard 为第一道）；
/// - 幂等：仅把 `dead` 行 CAS 回 `pending`，重复提交同一 id 得到 `skipped` 且不再写审计；
/// - 写闸：整个批量在共享态命名锁内串行执行（占用 429 / 存储不可用 503 fail-closed）；
/// - 审计：每次真实状态变更写一条 `sys_audit_change`（UPDATE，before/after 不含 payload），
///   与本事务提交/回滚同生共死；操作日志由全局中间件另记。
pub async fn replay_outbox(
    db: &DatabaseConnection,
    store: &std::sync::Arc<dyn SharedStore>,
    operator_tid: i64,
    operator_user_id: Option<i64>,
    operator_name: &str,
    ids: &[i64],
) -> Result<MqReplayReport, ServiceError> {
    ensure_platform_operator(operator_tid)?;
    if ids.is_empty() {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.mq.ids_required"
        )));
    }
    crate::utils::ensure_id_list_len(ids.len()).map_err(|_| {
        ServiceError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = crate::utils::MAX_ID_LIST_LEN
        ))
    })?;
    if ids.len() > MQ_OUTBOX_MAX_REPLAY_BATCH {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MQ_OUTBOX_MAX_REPLAY_BATCH
        )));
    }

    // 去重保序：重复 id 只处理一次，避免"同一批内第一次成功、第二次 skipped"的噪声计数。
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    let unique_ids: Vec<i64> = ids.iter().copied().filter(|id| seen.insert(*id)).collect();

    // 写闸：与 dispatcher 的状态写回不冲突（dead 行不会被领取），但串行化人工重放，
    // 防止两个管理员同时提交同一批 id 造成审计重复与响应计数漂移。
    let _guard = crate::common::write_guard::acquire_named_lock(
        store,
        "mq:outbox:replay",
        MQ_OUTBOX_REPLAY_LOCK_TTL_SECS,
        "MQ outbox 死信重放",
    )
    .await?;

    let txn = db.begin().await?;
    let mut report = MqReplayReport {
        requested: unique_ids.len(),
        replayed: 0,
        skipped: 0,
        items: Vec::with_capacity(unique_ids.len()),
    };
    for id in unique_ids {
        let before = SysEventOutbox::find_by_id(id).one(&txn).await?;
        let Some(before) = before else {
            report.skipped += 1;
            report.items.push(MqReplayItem {
                id,
                outcome: "skipped".to_string(),
                reason: Some(crate::tr!("error.mq.skip_not_found")),
            });
            continue;
        };
        if before.status != OUTBOX_STATUS_DEAD {
            report.skipped += 1;
            report.items.push(MqReplayItem {
                id,
                outcome: "skipped".to_string(),
                reason: Some(crate::tr!("error.mq.skip_not_dead")),
            });
            continue;
        }
        // CAS：仅当行仍是 dead 时重置为 pending；重放保留 event_id（下游幂等键）。
        let reset = OutboxActiveModel {
            status: Set(OUTBOX_STATUS_PENDING.to_string()),
            attempts: Set(0),
            next_retry_at: Set(None),
            lease_owner: Set(None),
            lease_until: Set(None),
            last_error: Set(None),
            published_at: Set(None),
            ..Default::default()
        };
        let changed = SysEventOutbox::update_many()
            .set(reset)
            .filter(OutboxColumn::Id.eq(id))
            .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_DEAD))
            .exec(&txn)
            .await?;
        if changed.rows_affected != 1 {
            // 理论上写闸内不会发生；按 CAS 落败处理，不留审计（描述"无动作"的记录比缺失更误导）。
            report.skipped += 1;
            report.items.push(MqReplayItem {
                id,
                outcome: "skipped".to_string(),
                reason: Some(crate::tr!("error.mq.skip_not_dead")),
            });
            continue;
        }
        // after 取事务内库中真值（不得用 DTO 拼装）。
        let after = SysEventOutbox::find_by_id(id)
            .one(&txn)
            .await?
            .ok_or_else(|| ServiceError::internal("MQ outbox 重放后读取失败"))?;
        crate::service::sys_audit_change_service::audit_update(
            &txn,
            "sys_event_outbox",
            &id.to_string(),
            &audit_view(&before),
            &audit_view(&after),
            operator_user_id,
            Some(operator_name),
        )
        .await?;
        report.replayed += 1;
        report.items.push(MqReplayItem {
            id,
            outcome: "replayed".to_string(),
            reason: None,
        });
    }
    txn.commit().await?;

    tracing::info!(
        operator = %operator_name,
        requested = report.requested,
        replayed = report.replayed,
        skipped = report.skipped,
        "MQ outbox 死信人工重放完成"
    );
    Ok(report)
}
