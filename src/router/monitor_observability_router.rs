//! 可观测性监控路由注册
//!
//! 路由结构（与 middleware::permission 权限映射一致）：
//! - /monitor/slow-sql/list                — GET    慢请求列表（分页）
//! - /monitor/slow-sql/stats               — GET    慢请求聚合统计
//! - /monitor/slow-sql/clear               — DELETE 清空慢请求缓冲
//! - /monitor/error-log/list               — GET    错误日志列表（过滤 + 分页）
//! - /monitor/error-log/stats              — GET    错误聚合统计
//! - /monitor/error-log/clear              — DELETE 清空错误缓冲
//! - /monitor/trace/list                   — GET    链路追踪列表（过滤 + 分页）
//! - /monitor/trace/{traceId}              — GET    链路详情（span 瀑布）
//! - /monitor/trace/clear                  — DELETE 清空链路缓冲
//! - /monitor/redis/stats                  — GET    Redis 运行指标
//!
//! 多租户安全（§27.13.4 / 原则 B）：慢请求/错误聚合为**跨租户宿主级**观测面
//! （Redis 指标同属平台运维面），挂 [`platform_only_guard`] 请求层守卫，
//! 租户操作者一律 403。

use std::sync::Arc;

use axum::Router;
use axum::routing::{delete, get};

use crate::handler::monitor_observability_handler;
use crate::middleware::platform_guard::platform_only_guard;
use crate::state::AppState;

/// 可观测性监控路由（平台专属）
pub fn observability_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/monitor/slow-sql/list",
            get(monitor_observability_handler::slow_sql_list),
        )
        .route(
            "/monitor/slow-sql/stats",
            get(monitor_observability_handler::slow_sql_stats),
        )
        .route(
            "/monitor/slow-sql/clear",
            delete(monitor_observability_handler::slow_sql_clear),
        )
        .route(
            "/monitor/error-log/list",
            get(monitor_observability_handler::error_log_list),
        )
        .route(
            "/monitor/error-log/stats",
            get(monitor_observability_handler::error_log_stats),
        )
        .route(
            "/monitor/error-log/clear",
            delete(monitor_observability_handler::error_log_clear),
        )
        .route(
            "/monitor/trace/list",
            get(monitor_observability_handler::trace_list),
        )
        .route(
            "/monitor/trace/clear",
            delete(monitor_observability_handler::trace_clear),
        )
        .route(
            "/monitor/trace/{traceId}",
            get(monitor_observability_handler::trace_detail),
        )
        .route(
            "/monitor/redis/stats",
            get(monitor_observability_handler::redis_stats),
        )
        .route_layer(axum::middleware::from_fn(platform_only_guard))
}
