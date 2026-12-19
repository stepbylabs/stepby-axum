// stepby-axum/src/observability/mod.rs
//! 可观测性（Observability）模块
//!
//! 聚合运营可观测能力，全部为**进程内真实实现**（零新增外部依赖），
//! 通过全局静态共享，供 HTTP 中间件写入、`/monitor/*` handler 与 `/metrics` 输出读取：
//!
//! - [`slow`]：慢请求（及慢 SQL）有界环形缓冲 + 聚合（/monitor/slow-sql/*）
//! - [`error_log`]：Tracing Layer 采集 ERROR 日志错误总线（/monitor/error-log/*）
//! - [`metrics`]：轻量 Prometheus 文本指标（HTTP counter + histogram）
//! - [`trace`]：请求链路追踪（中间件/handler span 瀑布 + W3C traceparent）
//! - [`otlp`]：可选 OTLP/HTTP（JSON / protobuf）外部导出（traces/metrics/logs；Exemplars、采样；默认 off，b646/b650）
//!
//! handler 通过 `state.observability` 或各类 `global()` 访问同一底层实例。

pub mod error_log;
pub mod metrics;
pub mod otlp;
mod otlp_proto;
pub mod slow;
pub mod trace;

use std::sync::{Arc, OnceLock};

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use std::time::Instant;

/// 应用级可观测性句柄（聚合各子模块的全局实例）
pub struct Observability {
    pub slow: Arc<slow::SlowRequestBus>,
    pub error_log: Arc<error_log::ErrorLogBus>,
    pub metrics: Arc<metrics::MetricsRegistry>,
    pub traces: Arc<trace::TraceBus>,
}

/// 全局可观测性根实例
static GLOBAL: OnceLock<Arc<Observability>> = OnceLock::new();

impl Observability {
    /// 获取全局可观测性句柄
    pub fn global() -> Arc<Self> {
        GLOBAL
            .get_or_init(|| {
                Arc::new(Observability {
                    slow: slow::SlowRequestBus::global(),
                    error_log: error_log::ErrorLogBus::global(),
                    metrics: metrics::MetricsRegistry::global(),
                    traces: trace::TraceBus::global(),
                })
            })
            .clone()
    }
}

/// 全局监控中间件：为每个请求
/// 1. 记录 Prometheus HTTP counter + duration histogram
/// 2. 记录超阈值（默认 300ms）的慢请求到慢请求缓冲
///
/// 作为全局 layer 注册（见 router::build_app），顺序尽量靠内以贴近真实处理耗时，
/// 同时能拿到响应状态码。
pub async fn monitoring_middleware(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    // 优先路由模板，避免查询参数/动态 ID 导致高基数标签；
    // 归一化 nest 前缀（/prod-api|/dev-api|/stage-api），避免同一路由产生两套指标标签。
    // b355：fallback/未匹配请求**没有** MatchedPath（axum 只对命中路由注入）——此前
    // 回落成 raw path 直接做标签 ⇒ 扫描器对任意随机路径的每次探测都会创建一个新
    // 指标序列（无界基数）。折叠成常量标签：总量/状态码口径保留，路径维度不再膨胀。
    let path = match req.extensions().get::<MatchedPath>() {
        Some(m) => crate::middleware::normalize_api_prefix(m.as_str()).to_string(),
        None => "unmatched".to_string(),
    };

    let resp = next.run(req).await;

    let duration = start.elapsed();
    let status = resp.status().as_u16();
    let obs = Observability::global();

    // 指标记录（counter + histogram，秒）。b650：request_id_middleware 已把采样上下文快照写入
    // 响应 extensions，即使 monitoring_middleware 位于 trace task-local 作用域之外也能采集 Exemplar。
    let trace_ctx = resp
        .extensions()
        .get::<trace::TraceSamplingSnapshot>()
        .cloned();
    obs.metrics.record_with_trace(
        method.as_str(),
        status,
        &path,
        duration.as_secs_f64(),
        trace_ctx.as_ref(),
    );
    // 慢请求记录（毫秒，超阈值才入缓冲）
    obs.slow
        .record(method.as_str(), &path, status, duration.as_millis() as u64);

    resp
}

#[cfg(test)]
mod layer_shape_locks {
    /// b355：metrics 路径标签的无界基数防线——`MatchedPath` 缺失（fallback/未匹配，
    /// axum 不对 fallback 注入）必须折叠成 `"unmatched"` 常量，不得回落 raw path
    ///（扫描器对任意随机路径的每次探测都会创建一个新指标序列）。
    /// 变异实证：把 None 臂改回 `req.uri().path()` ⇒ 两断言红。
    #[test]
    fn monitoring_path_label_collapses_unmatched_requests() {
        let text = crate::common::prod_scan::prod_file(
            "src/observability/mod.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let body = crate::common::prod_scan::fn_body(&text, "pub async fn monitoring_middleware(")
            .expect("monitoring_middleware 必须存在且花括号闭合");
        assert!(
            body.contains(r#""unmatched".to_string()"#),
            "MatchedPath 缺失必须折叠成 unmatched 常量标签"
        );
        assert!(
            !body.contains("req.uri().path()"),
            "不得回落 raw path 做 metrics 标签（无界基数）"
        );
    }
}
