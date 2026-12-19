//! 可观测性监控 Handler（慢请求 / 错误聚合 / Redis 指标）
//!
//! 接口路径（供「运行监控」面板消费）：
//! - GET    /monitor/slow-sql/list     慢请求列表（分页）
//! - GET    /monitor/slow-sql/stats    慢请求聚合统计（count/avg/max/top）
//! - DELETE /monitor/slow-sql/clear    清空慢请求缓冲
//! - GET    /monitor/error-log/list    错误日志列表（按 module/level 过滤 + 分页）
//! - GET    /monitor/error-log/stats   错误聚合统计（by-module / by-level）
//! - DELETE /monitor/error-log/clear   清空错误缓冲
//! - GET    /monitor/redis/stats       共享态存储运行指标（info_summary 精简版，供 Prometheus/面板）
//!
//! 数据全部读取进程内可观测性全局实例（`state.observability`），
//! 由监控中间件（observability::monitoring_middleware）与日志层（ErrorCaptureLayer）写入。

use std::sync::Arc;

use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::{AjaxResult, AppError, TableDataInfo};
use crate::observability::error_log::ErrorEntry;
use crate::observability::slow::SlowRequestRecord;
use crate::observability::trace::TraceRecord;
use crate::state::AppState;

// ==================== 通用分页 ====================

fn default_page_num() -> u64 {
    1
}
fn default_page_size() -> u64 {
    10
}

// ==================== 慢请求（慢 SQL 面板）====================

/// 慢请求列表查询参数
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlowQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
}

/// GET /monitor/slow-sql/list
/// 慢请求列表（分页，最新在前）。超过配置阈值（monitor.slow_request_ms）的请求进入缓冲。
#[utoipa::path(
    get,
    path = "/monitor/slow-sql/list",
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<SlowRequestRecord>),
    ),
    tag = "monitor-observability"
)]
pub async fn slow_sql_list(
    State(state): State<Arc<AppState>>,
    Query(dto): Query<SlowQueryDto>,
) -> Result<TableDataInfo<SlowRequestRecord>, AppError> {
    let all = state.observability.slow.list();
    let (offset, limit) = page_slice(dto.page_num, dto.page_size);
    let total = all.len();
    let rows = all.into_iter().skip(offset).take(limit).collect();
    Ok(TableDataInfo::new(total as u64, rows))
}

/// GET /monitor/slow-sql/stats
/// 慢请求聚合统计（count/avg/max/over1s/top_paths），供面板指标卡与 Top 表。
#[utoipa::path(
    get,
    path = "/monitor/slow-sql/stats",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<crate::observability::slow::SlowStats>),
    ),
    tag = "monitor-observability"
)]
pub async fn slow_sql_stats(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<crate::observability::slow::SlowStats>, AppError> {
    Ok(AjaxResult::success(state.observability.slow.stats()))
}

/// DELETE /monitor/slow-sql/clear
/// 清空慢请求缓冲，返回清空条数。
#[utoipa::path(
    delete,
    path = "/monitor/slow-sql/clear",
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<serde_json::Value>),
    ),
    tag = "monitor-observability"
)]
pub async fn slow_sql_clear(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let cleared = state.observability.slow.clear();
    Ok(AjaxResult::success(
        serde_json::json!({ "cleared": cleared }),
    ))
}

// ==================== 错误聚合 ====================

/// 错误日志查询参数（按 module 模糊 / level 精确过滤 + 分页）
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorLogQueryDto {
    pub module: Option<String>,
    pub level: Option<String>,
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
}

/// GET /monitor/error-log/list
/// 错误日志列表（按 module / level 过滤 + 分页，最新在前）。
#[utoipa::path(
    get,
    path = "/monitor/error-log/list",
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<ErrorEntry>),
    ),
    tag = "monitor-observability"
)]
pub async fn error_log_list(
    State(state): State<Arc<AppState>>,
    Query(dto): Query<ErrorLogQueryDto>,
) -> Result<TableDataInfo<ErrorEntry>, AppError> {
    let (offset, limit) = page_slice(dto.page_num, dto.page_size);
    let (total, list) = state.observability.error_log.list(
        dto.module.as_deref(),
        dto.level.as_deref(),
        offset,
        limit,
    );
    // 一次取全量后业务层分页，避免重复重复查库；此处错误总线已内部分页，直接返回
    Ok(TableDataInfo::new(total as u64, list))
}

/// GET /monitor/error-log/stats
/// 错误聚合统计（按 target 模块 / 级别分桶）。
#[utoipa::path(
    get,
    path = "/monitor/error-log/stats",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<crate::observability::error_log::ErrorStats>),
    ),
    tag = "monitor-observability"
)]
pub async fn error_log_stats(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<crate::observability::error_log::ErrorStats>, AppError> {
    Ok(AjaxResult::success(state.observability.error_log.stats()))
}

/// DELETE /monitor/error-log/clear
/// 清空错误缓冲，返回清空条数。
#[utoipa::path(
    delete,
    path = "/monitor/error-log/clear",
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<serde_json::Value>),
    ),
    tag = "monitor-observability"
)]
pub async fn error_log_clear(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let cleared = state.observability.error_log.clear();
    Ok(AjaxResult::success(
        serde_json::json!({ "cleared": cleared }),
    ))
}

// ==================== 链路追踪（b631）====================

/// 链路追踪列表查询参数（过滤 + 分页；过滤在内存有界缓冲上执行）
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct TraceQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// HTTP 方法精确过滤（大小写不敏感）
    pub method: Option<String>,
    /// 路径包含过滤（大小写不敏感）
    pub path: Option<String>,
    /// 请求 ID 包含过滤（大小写不敏感）
    pub request_id: Option<String>,
    /// 响应状态码精确过滤
    pub status: Option<u16>,
    /// 最小耗时（毫秒，含下界）
    pub min_duration_ms: Option<u64>,
}

/// GET /monitor/trace/list
/// 链路追踪列表（分页，最新在前；支持 method/path/requestId/status/minDurationMs 过滤）。
#[utoipa::path(
    get,
    path = "/monitor/trace/list",
    params(TraceQueryDto),
    responses(
        (status = 200, description = "查询成功", body = TableDataInfo<TraceRecord>),
    ),
    tag = "monitor-observability"
)]
pub async fn trace_list(
    State(state): State<Arc<AppState>>,
    Query(dto): Query<TraceQueryDto>,
) -> Result<TableDataInfo<TraceRecord>, AppError> {
    let all = state.observability.traces.list();
    let filtered: Vec<TraceRecord> = all
        .into_iter()
        .filter(|record| trace_matches(record, &dto))
        .collect();
    let (offset, limit) = page_slice(dto.page_num, dto.page_size);
    let total = filtered.len();
    let rows = filtered.into_iter().skip(offset).take(limit).collect();
    Ok(TableDataInfo::new(total as u64, rows))
}

/// GET /monitor/trace/{traceId}
/// 链路详情（按 trace-id 精确查找，兼容按 request-id 查找以便错误日志跨链定位）。
#[utoipa::path(
    get,
    path = "/monitor/trace/{traceId}",
    params(
        ("traceId" = String, Path, description = "链路 traceId（兼容 requestId）")
    ),
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<TraceRecord>),
        (status = 404, description = "链路不存在或已被清空"),
    ),
    tag = "monitor-observability"
)]
pub async fn trace_detail(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(trace_id): axum::extract::Path<String>,
) -> Result<AjaxResult<TraceRecord>, AppError> {
    let record = state
        .observability
        .traces
        .find(&trace_id)
        .ok_or_else(|| AppError::not_found(&crate::tr!("error.monitor.trace_not_found")))?;
    Ok(AjaxResult::success(record))
}

/// DELETE /monitor/trace/clear
/// 清空链路缓冲，返回清空条数。
#[utoipa::path(
    delete,
    path = "/monitor/trace/clear",
    responses(
        (status = 200, description = "清空成功", body = AjaxResult<serde_json::Value>),
    ),
    tag = "monitor-observability"
)]
pub async fn trace_clear(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<serde_json::Value>, AppError> {
    let cleared = state.observability.traces.clear();
    Ok(AjaxResult::success(
        serde_json::json!({ "cleared": cleared }),
    ))
}

/// 列表过滤谓词（空白过滤项视为未提供）
fn trace_matches(record: &TraceRecord, dto: &TraceQueryDto) -> bool {
    if let Some(method) = dto
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !record.method.eq_ignore_ascii_case(method)
    {
        return false;
    }
    if let Some(path) = dto.path.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && !record.path.to_lowercase().contains(&path.to_lowercase())
    {
        return false;
    }
    if let Some(request_id) = dto
        .request_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !record
            .request_id
            .to_lowercase()
            .contains(&request_id.to_lowercase())
    {
        return false;
    }
    if let Some(status) = dto.status
        && record.status != status
    {
        return false;
    }
    if let Some(min_duration_ms) = dto.min_duration_ms
        && record.duration_ms < min_duration_ms
    {
        return false;
    }
    true
}

// ==================== Redis 运行指标 ====================

/// Redis 运行指标（从 INFO 精简提取，供面板与 Prometheus 共享）
#[derive(Debug, Clone, Serialize, ToSchema, Default)]
#[serde(rename_all = "camelCase")]
pub struct RedisStats {
    /// 共享态存储档位（`redis` | `local`）——**服务端单点判定**下发，
    /// 前端据此决定 Redis 专属指标是"展示数值"还是"不适用（—）"。
    /// local 档无 Redis，uptime/memory/clients/hit 等字段恒空；此前前端把这些空值
    /// 渲染成 `0s`/`0 B`/`0`（把"不适用"误呈现为"真实的 0"），本字段消除该误导。
    pub store_kind: String,
    /// 进程运行秒数（uptime_in_seconds）
    pub uptime_seconds: String,
    /// 已连接客户端数（connected_clients）
    pub connected_clients: String,
    /// 已使用内存字节（used_memory）
    pub used_memory_bytes: String,
    /// 峰值内存字节（used_memory_peak）
    pub used_memory_peak_bytes: String,
    /// 命中键数（keyspace_hits）
    pub keyspace_hits: String,
    /// 未命中键数（keyspace_misses）
    pub keyspace_misses: String,
    /// 累计处理命令数（total_commands_processed）
    pub total_commands_processed: String,
    /// 累计网络输入字节（total_net_input_bytes）
    pub total_net_input_bytes: String,
    /// 累计网络输出字节（total_net_output_bytes）
    pub total_net_output_bytes: String,
    /// 当前数据库键数量（db0:keys=N）
    pub db_size: String,
}

/// GET /monitor/redis/stats
/// 共享态存储运行指标（真实读取 `store.info_summary()`，脱敏——不含配置/密码段）。
///
/// 展示层档位适配（非语义分叉）：redis 档 info_summary 返回 INFO 原文 → 按既有字段解析；
/// local 档返回计数文本（非 INFO 格式）→ 仅填充 `db_size`（条目数），其余字段留空。
#[utoipa::path(
    get,
    path = "/monitor/redis/stats",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<RedisStats>),
        (status = 500, description = "共享态存储 info_summary 读取失败"),
    ),
    tag = "monitor-observability"
)]
pub async fn redis_stats(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<RedisStats>, AppError> {
    let info_text = state.store.info_summary().await.map_err(|e| {
        tracing::error!(error = %e, "共享态存储 info_summary 查询失败");
        AppError::internal(&crate::tr!("error.cache.info_fetch_failed"))
    })?;

    // local 档：计数文本按 `key=value` 解析，仅 db_size 有真实对应（条目数）
    if state.store.kind() != "redis" {
        let mut map = std::collections::HashMap::new();
        for pair in info_text.split_whitespace() {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        return Ok(AjaxResult::success(RedisStats {
            store_kind: state.store.kind().to_string(),
            db_size: map.get("kv_entries").cloned().unwrap_or_default(),
            ..RedisStats::default()
        }));
    }

    // redis 档：INFO 原文解析（现状等价）
    let mut map = std::collections::HashMap::new();
    for line in info_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let get = |k: &str| map.get(k).cloned().unwrap_or_default();
    // db0:keys=N 提取（至少覆盖 Redis 默认单库）；多库与缓存概览共用同一份解析规则
    let db_size = crate::shared_store::info_db_size(&map)
        .map(|n| n.to_string())
        .unwrap_or_default();

    Ok(AjaxResult::success(RedisStats {
        store_kind: state.store.kind().to_string(),
        uptime_seconds: get("uptime_in_seconds"),
        connected_clients: get("connected_clients"),
        used_memory_bytes: get("used_memory"),
        used_memory_peak_bytes: get("used_memory_peak"),
        keyspace_hits: get("keyspace_hits"),
        keyspace_misses: get("keyspace_misses"),
        total_commands_processed: get("total_commands_processed"),
        total_net_input_bytes: get("total_net_input_bytes"),
        total_net_output_bytes: get("total_net_output_bytes"),
        db_size,
    }))
}

// ==================== 工具函数 ====================

/// 由 page_num/page_size 计算 skip/take（内存环形缓冲分页，观测类接口自有 200 行上限）
///
/// 溢出与封顶全部委托 [`crate::common::page::page_args_capped`]：本处的 `as usize` 之前
/// 曾有 `(page_num - 1) as usize` 的独立算式，`offset_of` 的饱和语义一旦被它绕过就
/// 只剩"靠 clamp 侥幸"，故收成一个调用。
fn page_slice(page_num: u64, page_size: u64) -> (usize, usize) {
    let (offset, limit) = crate::common::page::page_args_capped(page_num, page_size, 200);
    (offset.min(usize::MAX as u64) as usize, limit as usize)
}

#[cfg(test)]
mod trace_filter_tests {
    use super::*;
    use crate::observability::trace::TraceSpanRecord;

    fn sample() -> TraceRecord {
        TraceRecord {
            trace_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1".to_string(),
            parent_span_id: None,
            request_id: "req-abc-123".to_string(),
            method: "GET".to_string(),
            path: "/system/user/list".to_string(),
            status: 200,
            duration_ms: 450,
            started_at: "2026-12-19T00:00:00Z".to_string(),
            spans: vec![TraceSpanRecord {
                span_id: "1111111111111111".to_string(),
                parent_span_id: None,
                name: "http.request".to_string(),
                kind: "server".to_string(),
                start_offset_ms: 0,
                duration_ms: 450,
            }],
        }
    }

    fn query() -> TraceQueryDto {
        TraceQueryDto {
            page_num: 1,
            page_size: 10,
            method: None,
            path: None,
            request_id: None,
            status: None,
            min_duration_ms: None,
        }
    }

    #[test]
    fn trace_filters_are_inclusive_and_blank_values_ignored() {
        let rec = sample();
        let mut q = query();
        q.method = Some(" get ".to_string());
        q.path = Some("USER/LIST".to_string());
        q.request_id = Some("ABC".to_string());
        q.status = Some(200);
        q.min_duration_ms = Some(450);
        assert!(trace_matches(&rec, &q));
        assert!(trace_matches(&rec, &query()), "全部空条件必须匹配");

        q.method = Some("POST".to_string());
        assert!(!trace_matches(&rec, &q));
        let mut blank = query();
        blank.method = Some("   ".to_string());
        blank.path = Some(String::new());
        blank.request_id = Some(" ".to_string());
        assert!(trace_matches(&rec, &blank), "空白过滤项视为未提供");

        let mut slow = query();
        slow.min_duration_ms = Some(451);
        assert!(!trace_matches(&rec, &slow));
        let mut status = query();
        status.status = Some(500);
        assert!(!trace_matches(&rec, &status));
    }
}
