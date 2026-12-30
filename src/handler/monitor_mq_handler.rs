// stepby-axum/src/handler/monitor_mq_handler.rs
//! MQ 管理面 Handler（b684 / 路线图 M5）—— 平台专属。
//!
//! - `GET  /monitor/mq/overview`           provider 状态 + pending/dead/published 计数
//!   → `monitor:mq:list`
//! - `GET  /monitor/mq/outbox/list`        outbox 只读分页列表（DTO 不含 payload）
//!   → `monitor:mq:list`
//! - `POST /monitor/mq/outbox/replay`      死信人工重放（幂等 + 写闸 + 审计 + 独立限流）
//!   → `monitor:mq:replay`
//!
//! 路由层由 `monitor_mq_router` 套 `platform_only_guard`，服务层再做一次
//! `operator_tid == 0` 判定（双保险，防绕过路由直接调服务）。

use axum::extract::{Query, State};
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::{AjaxResult, AppError, TableDataInfo, ValidatedJson};
use crate::middleware::Operator;
use crate::service::mq_admin_service::{self, MqOutboxListQuery, MqOverviewVo, MqReplayReport};
use crate::state::AppState;

/// `POST /monitor/mq/outbox/replay` 请求体。
#[derive(Debug, serde::Deserialize, utoipa::ToSchema, garde::Validate)]
#[serde(rename_all = "camelCase")]
pub struct MqReplayBody {
    /// 仅允许重放 dead 行；上限与 `MAX_BATCH_DELETE_SIZE` 及服务层常量同量级。
    #[garde(length(min = 1, max = 100))]
    pub ids: Vec<i64>,
}

/// GET /monitor/mq/overview
#[utoipa::path(
    get,
    path = "/monitor/mq/overview",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<MqOverviewVo>),
        (status = 403, description = "仅平台管理员可访问"),
    ),
    tag = "monitor-mq"
)]
pub async fn overview(
    State(state): State<Arc<AppState>>,
    operator: Operator,
) -> Result<AjaxResult<MqOverviewVo>, AppError> {
    let vo = mq_admin_service::overview(&state.db, &state.mq_service, operator.tenant_id()).await?;
    Ok(AjaxResult::success(vo))
}

/// GET /monitor/mq/outbox/list
#[utoipa::path(
    get,
    path = "/monitor/mq/outbox/list",
    params(MqOutboxListQuery),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<crate::service::mq_admin_service::MqOutboxRowVo>),
        (status = 400, description = "状态/租户过滤参数非法"),
        (status = 403, description = "仅平台管理员可访问"),
    ),
    tag = "monitor-mq"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<MqOutboxListQuery>,
) -> Result<TableDataInfo<crate::service::mq_admin_service::MqOutboxRowVo>, AppError> {
    let (rows, total) =
        mq_admin_service::list_outbox(&state.db, operator.tenant_id(), &query).await?;
    Ok(TableDataInfo::new(total, rows))
}

/// POST /monitor/mq/outbox/replay
#[utoipa::path(
    post,
    path = "/monitor/mq/outbox/replay",
    request_body = MqReplayBody,
    responses(
        (status = 200, description = "重放完成（逐条结果见 items）", body = AjaxResult<MqReplayReport>),
        (status = 400, description = "ids 为空或超出批量上限"),
        (status = 403, description = "仅平台管理员可访问"),
        (status = 429, description = "重放写闸占用或触发独立敏感操作限流"),
        (status = 503, description = "共享态写闸不可用（fail-closed）"),
    ),
    tag = "monitor-mq"
)]
pub async fn replay(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    ValidatedJson(body): ValidatedJson<MqReplayBody>,
) -> Result<AjaxResult<MqReplayReport>, AppError> {
    let report = mq_admin_service::replay_outbox(
        &state.db,
        &state.store,
        operator.tenant_id(),
        operator.user_id_i64().ok(),
        operator.username(),
        &body.ids,
    )
    .await?;
    Ok(AjaxResult::success(report))
}

/// 编译期对齐：请求体上限与服务层常量不可漂移（`MAX_BATCH_DELETE_SIZE` 同为 100）。
const _: () = assert!(MAX_BATCH_DELETE_SIZE == 100);
