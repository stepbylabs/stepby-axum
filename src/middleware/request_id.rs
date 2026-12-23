// stepby-axum/src/middleware/request_id.rs

use axum::extract::{MatchedPath, Request};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use std::time::Instant;
use tracing::Instrument;

use crate::observability::trace;

/// 请求 ID（注入到 request extensions，供 handler 提取）
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

// G-13a：当前请求的 request_id（task-local 传播）
//
// 背景：错误响应出口 [`crate::common::error::AppError::into_response`] 拿不到
// request 上下文（Extensions 在那里已不可达），无法把 request_id 填进
// `body.trace_id`。axum/tower 中间件链与 handler 在同一 tokio task 上逐层
// await，故用 `task_local` 作用域传播是零依赖且语义精确的通道：
// - handler 正常/错误返回路径都在 scope 内，读取恒成功；
// - 脱离请求上下文（后台任务/定时器）读取失败 → `try_with` 返回 Err，
//   调用方按"无 trace_id"处理（skip 序列化），不会误填。
tokio::task_local! {
    pub static CURRENT_REQUEST_ID: String;
    /// b282：当前请求路径的**低基数**形态（数字段/UUID 段折成占位符），供错误总线
    /// 在 `tracing` 事件没有内联 `path` 字段时归因，避免按原始路径聚合时基数爆炸。
    pub static CURRENT_REQUEST_PATH: String;
}

/// 把请求路径折成可聚合形态：纯数字段 → `{id}`、UUID 段 → `{uuid}`。
/// 只处理路径段（调用方传 `uri().path()`，本函数不解析 query），
/// 模板路径（`/system/user/{id}`）原样保留。
pub fn normalize_path_for_telemetry(path: &str) -> String {
    // b645：公开下载令牌是 bearer 级凭证（出现在 URL 路径里），遥测/错误归因路径
    // 绝不能保留原值。命中公开下载前缀时把令牌段折叠为 `{token}`（含 nest 前缀形态）。
    if let Some(idx) = path.find("/public/async-download/") {
        let prefix_end = idx + "/public/async-download/".len();
        let prefix = &path[..prefix_end];
        let rest = &path[prefix_end..];
        let tail = rest.split('/').next().unwrap_or("");
        if !tail.is_empty() {
            return format!("{prefix}{{token}}");
        }
    }
    path.split('/')
        .map(|seg| {
            if seg.is_empty() {
                return "";
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                return "{id}";
            }
            if seg.len() == 36 && seg.matches('-').count() == 4 {
                return "{uuid}";
            }
            seg
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// 读取当前请求路径（低基数形态）；不在请求作用域内返回 None（后台任务不得编造归因）。
pub fn current_request_path() -> Option<String> {
    CURRENT_REQUEST_PATH
        .try_with(|p| p.clone())
        .ok()
        .filter(|s| !s.is_empty())
}

/// 请求 ID 中间件：为每个请求生成 UUID 并写入响应头 X-Request-Id
///
/// 优先复用入站 X-Request-Id 头（用于多服务链路追踪），缺失时生成新 UUID。
/// 同时将 request_id 注入 tracing span，使后续 handler/中间件的日志自动携带 request_id 字段（P2-10），
/// 便于通过日志关联同一请求的所有处理步骤。
/// G-13a：并注入 task-local 作用域，供错误响应出口读取（`body.trace_id`）。
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    // 优先复用入站 X-Request-Id（用于多服务链路追踪）
    // 校验长度（≤128）和字符集（字母/数字/连字符），防止日志注入和响应头注入
    let request_id = req
        .headers()
        .get("X-Request-Id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        .map(|s| s.to_string())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    req.extensions_mut().insert(RequestId(request_id.clone()));

    // b631：W3C traceparent 解析/生成 + 请求级链路采集（阶段 span 由各中间件 RAII 写入）
    let trace_ctx = trace::resolve_trace_context(req.headers());
    let trace_path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| crate::middleware::normalize_api_prefix(m.as_str()).to_string())
        .unwrap_or_else(|| normalize_path_for_telemetry(req.uri().path()));
    let method = req.method().as_str().to_string();
    let collector = trace::TraceCollector::new(
        trace_ctx.trace_id.clone(),
        request_id.clone(),
        trace_ctx.span_id.clone(),
        chrono::Utc::now().to_rfc3339(),
        trace_ctx.sampled,
        trace_ctx.parent_span_id.clone(),
    );
    let started = Instant::now();

    // 将 request_id 注入 tracing span，使后续 handler/中间件的日志自动携带 request_id 字段（P2-10）
    let span = tracing::info_span!("request", request_id = %request_id);
    // G-13a：task-local scope 与 tracing instrument 同一 future 叠加，
    // handler 及其内部（含 AppError::into_response）均可读取当前 request_id
    let telemetry_path = normalize_path_for_telemetry(req.uri().path());
    let mut response = CURRENT_REQUEST_ID
        .scope(
            request_id.clone(),
            CURRENT_REQUEST_PATH.scope(
                telemetry_path,
                trace::CURRENT_TRACE.scope(collector.clone(), next.run(req).instrument(span)),
            ),
        )
        .await;

    let duration_ms = started.elapsed().as_millis() as u64;
    // b650：把请求采样上下文快照写入响应 extensions，供外层 monitoring_middleware 采集 Exemplar
    // （外层拿到 response 时 CURRENT_TRACE task-local 已退出作用域）。
    response
        .extensions_mut()
        .insert(collector.sampling_snapshot());
    if let Some(record) = collector.finish(
        &method,
        &trace_path,
        response.status().as_u16(),
        duration_ms,
    ) {
        trace::TraceBus::global().record(record);
    }

    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("X-Request-Id", val);
    }
    trace::write_trace_headers(&mut response, &trace_ctx);
    response
}

/// 读取当前请求的 request_id（G-13a）
///
/// 返回 `None` 表示当前不在请求作用域内（后台任务/测试直调等场景），
/// 调用方应跳过 trace_id 填充（而非编造值）。
pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST_ID
        .try_with(|id| id.clone())
        .ok()
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::get;
    use tower::ServiceExt;

    // 覆盖意图：
    // - RequestId 生成（缺失/非法入站头时回退 UUID）
    // - 合法入站头原样复用（链路追踪）
    // - 非法入站头（超长/含非法字符/空）被丢弃并生成新 ID
    // - 响应头 X-Request-Id 回写与 request extensions 传播（handler 可提取）

    fn app() -> Router {
        async fn handler(req: Request<Body>) -> (axum::http::HeaderMap, String) {
            let ext = req
                .extensions()
                .get::<RequestId>()
                .map(|r| r.0.clone())
                .unwrap_or_default();
            (axum::http::HeaderMap::new(), ext)
        }
        Router::new()
            .route("/", get(handler))
            .layer(axum::middleware::from_fn(request_id_middleware))
    }

    /// 发起请求并返回 (响应头, 响应体字符串)
    async fn call(req: Request<Body>) -> (axum::http::response::Parts, String) {
        let res = app().oneshot(req).await.unwrap();
        let (parts, body) = res.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (parts, text)
    }

    fn valid_uuid(id: &str) -> bool {
        id.len() == 36 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }

    #[tokio::test]
    async fn test_generates_uuid_when_no_inbound_header() {
        let req = Request::builder().uri("/").body(Body::empty()).unwrap();
        let (parts, body) = call(req).await;
        assert_eq!(parts.status, StatusCode::OK);
        // 响应头已回写
        let rid = parts
            .headers
            .get("X-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(valid_uuid(&rid), "应生成 UUID: {rid}");
        // extensions 与响应头一致（handler 从 extensions 读取到的值）
        assert_eq!(body, rid);
    }

    #[tokio::test]
    async fn test_reuses_valid_inbound_header() {
        let inbound = "trace-abc-123";
        let req = Request::builder()
            .uri("/")
            .header("X-Request-Id", inbound)
            .body(Body::empty())
            .unwrap();
        let (parts, body) = call(req).await;
        let rid = parts
            .headers
            .get("X-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_eq!(rid, inbound, "合法入站头应原样复用");
        assert_eq!(body, inbound);
    }

    #[tokio::test]
    async fn test_reuses_valid_inbound_header_with_digits_and_dash() {
        let inbound = "req-20260718-001";
        let req = Request::builder()
            .uri("/")
            .header("X-Request-Id", inbound)
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        assert_eq!(
            parts.headers.get("X-Request-Id").unwrap().to_str().unwrap(),
            inbound
        );
    }

    #[tokio::test]
    async fn test_rejects_too_long_inbound_header() {
        let inbound = "x".repeat(129);
        let req = Request::builder()
            .uri("/")
            .header("X-Request-Id", &inbound)
            .body(Body::empty())
            .unwrap();
        let (parts, body) = call(req).await;
        let rid = parts
            .headers
            .get("X-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_ne!(rid, inbound, "超长入站头应被丢弃");
        assert!(valid_uuid(&rid), "应生成新 UUID");
        assert_eq!(body, rid);
    }

    #[tokio::test]
    async fn test_rejects_invalid_chars_inbound_header() {
        for bad in ["with space", "with\tspace", "with/unicode-中"] {
            let req = Request::builder()
                .uri("/")
                .header("X-Request-Id", bad)
                .body(Body::empty())
                .unwrap();
            let (parts, body) = call(req).await;
            let rid = parts
                .headers
                .get("X-Request-Id")
                .and_then(|v| v.to_str().ok())
                .unwrap()
                .to_string();
            assert_ne!(rid, bad, "含非法字符的入站头应被丢弃: {bad:?}");
            assert!(valid_uuid(&rid));
            assert_eq!(body, rid);
        }
    }

    #[tokio::test]
    async fn test_rejects_empty_inbound_header() {
        let req = Request::builder()
            .uri("/")
            .header("X-Request-Id", "")
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        let rid = parts
            .headers
            .get("X-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(valid_uuid(&rid), "空入站头应生成新 UUID");
    }

    #[tokio::test]
    async fn test_response_header_set_for_all_requests() {
        // 任何请求都应带 X-Request-Id 响应头
        let req = Request::builder()
            .uri("/")
            .header(header::ACCEPT, "application/json")
            .body(Body::empty())
            .unwrap();
        let (parts, _) = call(req).await;
        assert!(parts.headers.contains_key("X-Request-Id"));
    }

    /// G-13a：错误响应 body 必须携带与响应头同源的 trace_id
    /// （task-local 传播 → AppError::into_response 填充），报障即可凭该 ID grep 日志。
    #[tokio::test]
    async fn test_error_body_carries_trace_id_matching_header() {
        use crate::common::{AjaxResult, AppError};

        async fn failing_handler() -> Result<AjaxResult<crate::common::NoData>, AppError> {
            Err(AppError::internal("boom"))
        }
        let app = Router::new()
            .route("/fail", get(failing_handler))
            .layer(axum::middleware::from_fn(request_id_middleware));

        let res = app
            .oneshot(Request::builder().uri("/fail").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (parts, body) = res.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        let header_id = parts
            .headers
            .get("X-Request-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_eq!(
            json.get("trace_id").and_then(|v| v.as_str()),
            Some(header_id.as_str()),
            "body.trace_id 必须与响应头 X-Request-Id 同值"
        );
        assert_eq!(json.get("code").and_then(|v| v.as_i64()), Some(500));
    }

    /// G-13a：成功响应**不得**输出 trace_id 字段（skip_serializing_if 兼容口径）
    #[tokio::test]
    async fn test_success_body_omits_trace_id() {
        use crate::common::{AjaxResult, AppError};

        async fn ok_handler() -> Result<AjaxResult<&'static str>, AppError> {
            Ok(AjaxResult::success("ok"))
        }
        let app = Router::new()
            .route("/ok", get(ok_handler))
            .layer(axum::middleware::from_fn(request_id_middleware));

        let res = app
            .oneshot(Request::builder().uri("/ok").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(json.get("trace_id").is_none(), "成功响应不应输出 trace_id");
    }

    /// G-13a：非请求作用域内（后台任务）读取 request_id 必须返回 None，不得编造值
    #[tokio::test]
    async fn test_current_request_id_none_outside_scope() {
        assert!(current_request_id().is_none());
        CURRENT_REQUEST_ID
            .scope("scoped-id".to_string(), async {
                assert_eq!(current_request_id().as_deref(), Some("scoped-id"));
            })
            .await;
    }

    /// b282：路径归一化折叠数字/UUID 段，保留模板段与空段；不是把整个路径截断。
    #[test]
    fn test_normalize_path_for_telemetry() {
        assert_eq!(
            normalize_path_for_telemetry("/system/user/12345/detail"),
            "/system/user/{id}/detail"
        );
        assert_eq!(
            normalize_path_for_telemetry("/open/v1/550e8400-e29b-41d4-a716-446655440000"),
            "/open/v1/{uuid}"
        );
        assert_eq!(
            normalize_path_for_telemetry("/system/user/{id}/list"),
            "/system/user/{id}/list",
            "已是模板的路径不得二次改写"
        );
        assert_eq!(normalize_path_for_telemetry("/health"), "/health");
        // b645：公开下载令牌是 bearer 级凭证，任何站点前缀形态都必须把令牌段折叠掉
        let token = "sbdl.7.dl_0123456789abcdef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            normalize_path_for_telemetry(&format!("/public/async-download/{token}")),
            "/public/async-download/{token}"
        );
        assert_eq!(
            normalize_path_for_telemetry(&format!("/prod-api/public/async-download/{token}")),
            "/prod-api/public/async-download/{token}"
        );
        assert_eq!(
            normalize_path_for_telemetry("/public/async-download"),
            "/public/async-download"
        );
    }

    /// b282：错误总线的 path 归因通道必须在请求 scope 内可读、scope 外为空。
    #[tokio::test]
    async fn test_current_request_path_scope() {
        assert!(current_request_path().is_none());
        CURRENT_REQUEST_PATH
            .scope("/monitor/operlog/clean".to_string(), async {
                assert_eq!(
                    current_request_path().as_deref(),
                    Some("/monitor/operlog/clean")
                );
                // 与 request_id 双层 scope 共存（中间件的真实嵌套形态）
                CURRENT_REQUEST_ID
                    .scope("req-1".to_string(), async {
                        assert_eq!(current_request_id().as_deref(), Some("req-1"));
                        assert!(current_request_path().is_some());
                    })
                    .await;
            })
            .await;
        assert!(current_request_path().is_none());
    }

    /// b631：合法 W3C traceparent 必须沿用 trace-id、回写 X-Trace-Id/traceparent，
    /// 并把该请求写入链路缓冲（根 span 可在列表中按 trace-id 查到）。
    #[tokio::test]
    async fn test_traceparent_reused_and_trace_recorded_with_headers() {
        let trace_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1";
        let req = Request::builder()
            .uri("/")
            .header("X-Request-Id", "req-trace-1")
            .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        assert_eq!(
            parts
                .headers
                .get("X-Trace-Id")
                .and_then(|v| v.to_str().ok()),
            Some(trace_id),
            "响应头 X-Trace-Id 必须与入站 trace-id 一致"
        );
        let returned_tp = parts
            .headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .expect("响应必须回写 traceparent");
        assert!(returned_tp.starts_with(&format!("00-{trace_id}-")));
        assert!(returned_tp.ends_with("-01"));
        let record = crate::observability::trace::TraceBus::global()
            .find(trace_id)
            .expect("采样请求应写入链路缓冲");
        assert_eq!(record.request_id, "req-trace-1");
        assert_eq!(record.status, 200);
        assert_eq!(record.spans[0].name, "http.request");
    }

    /// b631：非法 traceparent 被丢弃并生成新 trace-id；入站 flags=00 表示不采样，
    /// 响应仍沿用其 trace-id 但不写入缓冲。
    #[tokio::test]
    async fn test_invalid_traceparent_regenerated_and_unsampled_skipped() {
        let req = Request::builder()
            .uri("/")
            .header("traceparent", "00-not-a-valid-traceparent")
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        let generated = parts
            .headers
            .get("X-Trace-Id")
            .and_then(|v| v.to_str().ok())
            .expect("必须生成 X-Trace-Id");
        assert_eq!(generated.len(), 32);
        assert!(generated.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(generated, "not-a-valid-traceparent");

        let unsampled_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2";
        let req = Request::builder()
            .uri("/")
            .header(
                "traceparent",
                format!("00-{unsampled_id}-00f067aa0ba902b7-00"),
            )
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        assert_eq!(
            parts
                .headers
                .get("X-Trace-Id")
                .and_then(|v| v.to_str().ok()),
            Some(unsampled_id)
        );
        assert!(
            crate::observability::trace::TraceBus::global()
                .find(unsampled_id)
                .is_none(),
            "flags=00 的请求不得写入链路缓冲"
        );
    }

    /// b650：响应 extensions 必须携带请求采样上下文快照，供外层 monitoring_middleware
    /// 在 task-local 作用域外采集 Exemplar（修复运行态探针发现的 Exemplar 永不记录缺陷）。
    #[tokio::test]
    async fn test_response_carries_trace_sampling_snapshot_for_monitoring() {
        use crate::observability::trace::TraceSamplingSnapshot;
        let trace_id = "ccccccccccccccccccccccccccccccc3";
        let req = Request::builder()
            .uri("/health")
            .header("traceparent", format!("00-{trace_id}-00f067aa0ba902b7-01"))
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        let snapshot = parts
            .extensions
            .get::<TraceSamplingSnapshot>()
            .expect("响应必须携带 TraceSamplingSnapshot 扩展");
        assert_eq!(snapshot.trace_id, trace_id);
        assert_eq!(snapshot.span_id.len(), 16);
        assert!(snapshot.has_parent);
        assert!(snapshot.locally_sampled);

        let unsampled_id = "ddddddddddddddddddddddddddddddd4";
        let req = Request::builder()
            .uri("/health")
            .header(
                "traceparent",
                format!("00-{unsampled_id}-00f067aa0ba902b7-00"),
            )
            .body(Body::empty())
            .unwrap();
        let (parts, _body) = call(req).await;
        let snapshot = parts
            .extensions
            .get::<TraceSamplingSnapshot>()
            .expect("未采样父链路同样需要快照（locally_sampled=false）");
        assert_eq!(snapshot.trace_id, unsampled_id);
        assert!(!snapshot.locally_sampled);
    }
}
