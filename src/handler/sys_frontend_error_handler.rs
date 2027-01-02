//! 前端异常与性能监控 Handler（Tier-S #1）
//!
//! 接口路径对齐前端调用规范：
//! - POST   /monitor/frontendError/report   批量上报（仅登录，无需 RBAC，前端 errorReporter/web-vitals 调用）
//! - GET    /monitor/frontendError/list     分页查询
//! - GET    /monitor/frontendError/{id}     详情
//! - DELETE /monitor/frontendError/{ids}    批量删除
//! - DELETE /monitor/frontendError/clean    清空（保留期 / 按时间范围）
//! - GET    /monitor/frontendError/stats    概览统计（来源分布 + 每日 error 趋势）

use axum::extract::{Json, Path, Query, State};
use std::sync::Arc;

use crate::common::constants::MAX_BATCH_DELETE_SIZE;
use crate::common::{AffectedVo, AjaxResult, AppError, ReportedVo, TableDataInfo};
use crate::entity::sys_frontend_error::Model as SysFrontendErrorModel;
use crate::middleware::Operator;
use crate::service::sys_frontend_error_service::{
    FrontendErrorQueryDto, FrontendErrorStatsVo, FrontendReportDto,
};
use crate::state::AppState;
use crate::utils::parse_id_list;

/// 前端异常清理保留最近 N 天（无时间参数时按保留期清理）
const FRONTEND_ERROR_CLEAN_RETAIN_DAYS: i64 = 30;

/// POST /monitor/frontendError/report
/// 批量上报前端异常与性能指标（仅需登录，落库前服务端截断/归一化）
#[utoipa::path(
    post,
    path = "/monitor/frontendError/report",
    request_body = FrontendReportDto,
    responses(
        (status = 200, description = "上报成功", body = AjaxResult<ReportedVo>),
        (status = 401, description = "未登录"),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn report(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Json(body): Json<FrontendReportDto>,
) -> Result<AjaxResult<ReportedVo>, AppError> {
    let reported = state
        .frontend_error_service
        .report(
            body.items,
            Some(operator.username().to_string()),
            operator.tenant_id(),
        )
        .await?;
    Ok(AjaxResult::success(ReportedVo { reported }))
}

/// GET /monitor/frontendError/list
#[utoipa::path(
    get,
    path = "/monitor/frontendError/list",
    params(FrontendErrorQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SysFrontendErrorModel>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn list(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<FrontendErrorQueryDto>,
) -> Result<TableDataInfo<SysFrontendErrorModel>, AppError> {
    // 多租户：租户操作者仅见本租户记录；平台（tenant_id=0）全量
    let (rows, total) = state
        .frontend_error_service
        .get_page(
            query,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(TableDataInfo::new(total, rows))
}

/// GET /monitor/frontendError/{id}
#[utoipa::path(
    get,
    path = "/monitor/frontendError/{id}",
    params(("id" = i64, Path, description = "记录 ID")),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<SysFrontendErrorModel>),
        (status = 404, description = "记录不存在"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn info(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(id): Path<i64>,
) -> Result<AjaxResult<SysFrontendErrorModel>, AppError> {
    let model = state
        .frontend_error_service
        .get_by_id(id, operator.tenant_id())
        .await?;
    Ok(AjaxResult::success(model))
}

/// DELETE /monitor/frontendError/{ids}
#[utoipa::path(
    delete,
    path = "/monitor/frontendError/{id}",
    params(("id" = String, Path, description = "记录 ID 列表（逗号分隔）")),
    responses(
        (status = 200, description = "删除成功", body = AjaxResult<crate::common::NoData>),
        (status = 400, description = "ID 不合法"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn remove(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Path(ids): Path<String>,
) -> Result<AjaxResult<crate::common::NoData>, AppError> {
    let ids: Vec<i64> = parse_id_list::<i64>(&ids)?;
    if ids.is_empty() {
        return Err(AppError::bad_request(&crate::tr!(
            "error.frontend_error.not_found"
        )));
    }
    if ids.len() > MAX_BATCH_DELETE_SIZE {
        return Err(AppError::bad_request(&crate::tr!(
            "error.common.batch_size_exceeded",
            max = MAX_BATCH_DELETE_SIZE
        )));
    }
    state
        .frontend_error_service
        .remove(
            ids,
            crate::common::tenant::tenant_scope(operator.tenant_id()),
        )
        .await?;
    Ok(AjaxResult::success_msg(&crate::tr!("msg.success.delete")))
}

/// 清理查询参数（兼容前端 addDateRange 嵌套格式 `params[beginTime]`/`params[endTime]`）
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct FrontendErrorCleanQuery {
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

/// DELETE /monitor/frontendError/clean
/// 清空前端异常记录：传时间范围则按范围清理，否则保留最近 30 天
#[utoipa::path(
    delete,
    path = "/monitor/frontendError/clean",
    params(FrontendErrorCleanQuery),
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<AffectedVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn clean(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(query): Query<FrontendErrorCleanQuery>,
) -> Result<AjaxResult<AffectedVo>, AppError> {
    let _gate = crate::common::resource_gate::try_enter(
        crate::common::resource_gate::HeavyEntry::BulkDelete,
    )?;
    // 多租户：租户操作者仅清理本租户记录；平台（tenant_id=0）全量
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    // 参数判定与 service 侧同一口径（b419 收敛到 `common::cleanup_range`）：
    // 空白串不算"提供"；恰好一侧提供 ⇒ 400。旧实现用 `is_some()` 判区间模式，
    // `params[beginTime]=&params[endTime]=` 会走 `delete_by_time_range(None, None)`
    // ⇒ 清空本租户全部前端异常记录（而文档承诺的是"删除保留期之外"）。
    let has_range = crate::common::cleanup_range::parse_cleanup_range(
        query.begin_time.as_deref(),
        query.end_time.as_deref(),
    )?
    .is_some();
    let affected = if has_range {
        tracing::warn!(
            "前端异常清理（按时间范围）：begin={:?} end={:?}，操作者={}",
            query.begin_time,
            query.end_time,
            operator.username()
        );
        state
            .frontend_error_service
            .clean_by_range(
                query.begin_time.clone(),
                query.end_time.clone(),
                tenant_scope,
            )
            .await?
    } else {
        let days = FRONTEND_ERROR_CLEAN_RETAIN_DAYS;
        tracing::warn!("前端异常清理：仅删除 {} 天前记录", days);
        state
            .frontend_error_service
            .clean(days, tenant_scope)
            .await?
    };
    Ok(AjaxResult::success(AffectedVo { affected }))
}

/// 统计查询参数
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendErrorStatsQuery {
    /// 最近 N 天（未传 beginTime/endTime 时生效）
    pub days: Option<i64>,
    /// 统计区间起点（与 endTime 成对出现；纯日期 → 当天 00:00）
    pub begin_time: Option<String>,
    /// 统计区间终点（含当天整天）
    pub end_time: Option<String>,
    /// 来源排除列表（逗号分隔，如 `vital`）——与列表同一参数名、同一白名单。
    ///
    /// b450：页面默认传 `excludeSource=vital` 让列表只显示异常，统计侧此前不认这个
    /// 参数 ⇒ 同一屏上「来源分布」只有 `vital` 一柱、列表却是 0 条。
    pub exclude_source: Option<String>,
    /// 来源**包含**筛选（单值）——与列表的 `source` 同参数名、同白名单。
    ///
    /// b457：b450 修了 `excludeSource` 却没修 `source`，于是"选了来源"之后
    /// 列表被收窄、分布图仍画全量：同一屏上「列表 3 条 vue 异常 / 分布图 5 个来源」
    /// 互相打脸。统计与列表必须吃**同一份**来源谓词（含两者的冲突语义，见
    /// [`crate::service::sys_frontend_error_service::SourceScope`]）。
    pub source: Option<String>,
    /// 级别筛选（与列表 `level` 同参数名）；b707：统计必须跟随列表的全部筛选维度。
    pub level: Option<String>,
    /// 错误名模糊筛选（与列表 `name` 同参数名、同一 LIKE 转义口径）。
    pub name: Option<String>,
    /// 设备类型筛选（mobile / tablet / desktop，与列表 `deviceType` 同参数）。
    pub device_type: Option<String>,
    /// 显式按租户筛选（与列表 `tenantId` 同参数）；平台管理员筛选某租户时
    /// 列表与统计必须同口径，租户操作者手工传他租户仍被 `tenant_scope` 相与为空集。
    pub tenant_id: Option<i64>,
}

/// GET /monitor/frontendError/stats
#[utoipa::path(
    get,
    path = "/monitor/frontendError/stats",
    params(
        ("days" = Option<i64>, Query, description = "每日趋势统计天数（默认 30；与区间二选一）"),
        ("beginTime" = Option<String>, Query, description = "统计区间起点（与 endTime 成对）"),
        ("endTime" = Option<String>, Query, description = "统计区间终点（含当天整天）"),
        ("source" = Option<String>, Query, description = "来源筛选（与列表同口径，包含优先）"),
        ("excludeSource" = Option<String>, Query, description = "排除来源列表（逗号分隔）"),
        ("level" = Option<String>, Query, description = "级别筛选（与列表同口径）"),
        ("name" = Option<String>, Query, description = "错误名模糊筛选（与列表同口径）"),
        ("deviceType" = Option<String>, Query, description = "设备类型筛选（与列表同口径）"),
        ("tenantId" = Option<i64>, Query, description = "显式按租户筛选（与列表同口径，只能收窄）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<FrontendErrorStatsVo>),
        (status = 500, description = "服务器错误"),
    ),
    tag = "monitor-frontend-error"
)]
pub async fn stats(
    State(state): State<Arc<AppState>>,
    operator: Operator,
    Query(params): Query<FrontendErrorStatsQuery>,
) -> Result<AjaxResult<FrontendErrorStatsVo>, AppError> {
    let days = params.days.unwrap_or(30).clamp(1, 365);
    // b338：区间与天数二选一。只给一端属调用方拼错——静默按天数算会让前端以为
    // "我筛了区间"，实际看的是另一个窗口（与"取不到数不得读成没有"同一条纪律）。
    let non_empty = |v: Option<&String>| v.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let range = match (
        non_empty(params.begin_time.as_ref()),
        non_empty(params.end_time.as_ref()),
    ) {
        // b431：解析交给 `parse_query_range` 单一事实源（与其余 25 处同源）——
        // 它自带"空白即不限"，故 `non_empty` 只负责判"是否成对提供"这一件事。
        // 倒置区间在此路径上同样 400（改造前会静默落到"该窗口无数据"）。
        (true, true) => match crate::common::datetime::parse_query_range(
            params.begin_time.as_deref(),
            params.end_time.as_deref(),
        )? {
            crate::common::datetime::QueryTimeRange {
                begin: Some(begin),
                end: Some(end),
            } => Some((begin, end)),
            // 已由 `non_empty` 保证两端有值：走到这里说明"空白判定"与"解析判定"
            // 出现分歧（例如两端都是只有空白的串）。按单侧缺参处理，不静默按天数算。
            _ => {
                return Err(crate::common::error::ServiceError::bad_request(&crate::tr!(
                    "error.frontend_error.range_partial"
                ))
                .into());
            }
        },
        (false, false) => None,
        _ => {
            return Err(crate::common::error::ServiceError::bad_request(&crate::tr!(
                "error.frontend_error.range_partial"
            ))
            .into());
        }
    };
    let tenant_scope = crate::common::tenant::tenant_scope(operator.tenant_id());
    let vo = state
        .frontend_error_service
        .get_stats(
            crate::service::sys_frontend_error_service::FrontendErrorStatsParams {
                days,
                range,
                level: params.level,
                source: params.source,
                exclude_source: params.exclude_source,
                name: params.name,
                device_type: params.device_type,
                tenant_id: params.tenant_id,
            },
            tenant_scope,
        )
        .await?;
    Ok(AjaxResult::success(vo))
}
