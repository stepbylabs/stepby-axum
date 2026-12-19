//! b646：外部 APM / OTLP/HTTP（JSON）可观测性导出。
//!
//! ## 目标
//!
//! 让系统既有的三类**真实信号**可以被任何兼容 OpenTelemetry OTLP/HTTP 的 APM 采集：
//!
//! - **traces**：`middleware::request_id` 采集的每条 W3C 链路（`TraceBus`，根 span + 中间件/处理器子 span，
//!   入站 `traceparent` 的 parent-span-id 原样挂回上游链路）；
//! - **metrics**：`/metrics` 同一份 `MetricsRegistry::render_prometheus()` 快照（counter/gauge/histogram
//!   全量逐条转换为 OTLP Metrics JSON，避免"另一套漏掉指标的假导出"）；
//! - **logs**：`ErrorCaptureLayer` 进入 `ErrorLogBus` 的 ERROR 级事件（附带当前请求 traceId/spanId；
//!   导出前统一脱敏：路径折叠、query 值、JSON/表单敏感键、Bearer/JWT 令牌）。
//!
//! ## 为什么不是继续用旧的 `feature = "otlp"`（G-13b）
//!
//! 旧的 gRPC/tonic 编译期层只在 `cargo build --features otlp` 时存在、只覆盖 tracing span、不支持
//! metrics/logs、无法在运行期灰度开关；且与现有进程内 TraceSpan 数据是两套口径。b646 改为运行期
//! 可选（默认 `mode = "off"`）的 **OTLP/HTTP JSON** 实现：
//!
//! - 零新增 crate 依赖（复用既有 `reqwest` 与 `common::outbound_client` 的 TLS 回落策略）；
//! - 不跟随重定向（`Policy::none()`），鉴权头只发往管理员配置的 Collector 基础地址，避免 3xx 外带；
//! - 有界队列 + `try_send`：队列满直接丢弃并计入 `stepby_otlp_exports_total{outcome="dropped"}`，
//!   绝不阻塞请求线程；导出失败只计数并限频 WARN，不影响业务响应；
//! - 失败不重试堆积（下一周期的新批次自然重试；metrics 是累计快照，天然幂等）；
//! - 主进程优雅停机时 `shutdown()` 会在超时预算内刷出剩余批次。
//!
//! ## 配置
//!
//! `[monitor.otlp]`（见 `config/settings.rs::OtlpConfig`），或标准环境变量
//! `OTEL_EXPORTER_OTLP_ENDPOINT`（自动开启）、`OTEL_SERVICE_NAME`、
//! `OTEL_EXPORTER_OTLP_TIMEOUT`（毫秒）、`OTEL_METRIC_EXPORT_INTERVAL`（毫秒）。
//! 凭据类请求头只从环境变量 `OTEL_EXPORTER_OTLP_HEADERS` 与
//! `OTEL_EXPORTER_OTLP_{TRACES,METRICS,LOGS}_HEADERS`（分信号覆盖通用头）读取，不写入 Settings / 配置文件。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::common::outbound_client;
use crate::config::settings::OtlpConfig;
use crate::observability::error_log::ErrorEntry;
use crate::observability::metrics::MetricsRegistry;
use crate::observability::trace::{TraceRecord, TraceSpanRecord, current_trace_ids};

/// OTLP Logs severity number：ERROR（OpenTelemetry Logs Data Model）
const SEVERITY_NUMBER_ERROR: u32 = 17;
/// OTLP Span Kind：SERVER / INTERNAL（opentelemetry-proto SpanKind）
const SPAN_KIND_INTERNAL: u32 = 1;
const SPAN_KIND_SERVER: u32 = 2;
/// OTLP aggregation temporality：CUMULATIVE（opentelemetry-proto AggregationTemporality）
const TEMPORALITY_CUMULATIVE: u32 = 2;
/// 导出失败 WARN 限频间隔（避免 Collector 长时间不可达时每个周期刷屏）
const ERROR_WARN_INTERVAL: Duration = Duration::from_secs(60);
/// 优雅停机等待 OTLP 刷出的预算
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

/// 导出队列条目（traces / logs；metrics 按周期直接快照，不经过队列）
#[derive(Debug)]
enum ExportItem {
    Trace(Box<TraceRecord>),
    Log(Box<ExportedLog>),
}

/// 日志导出包装：在请求作用域内捕获 trace_id/root_span_id，随错误事件一起入队
#[derive(Debug, Clone)]
struct ExportedLog {
    entry: ErrorEntry,
    trace_id: Option<String>,
    span_id: Option<String>,
}

/// 解析后的运行期配置（已校验 URL / 夹取边界；凭据 headers 不进此结构）
#[derive(Debug, Clone)]
struct ResolvedOtlpConfig {
    endpoint: String,
    service_name: String,
    timeout: Duration,
    interval: Duration,
    batch_size: usize,
    queue_capacity: usize,
    export_traces: bool,
    export_metrics: bool,
    export_logs: bool,
}

/// 三类信号各自解析好的请求头（通用头 + 分信号覆盖）
#[derive(Clone, Default)]
struct SignalHeaders {
    traces: HeaderMap,
    metrics: HeaderMap,
    logs: HeaderMap,
}

impl std::fmt::Debug for SignalHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 请求头可能含 APM API Key：Debug 只报告条数，绝不输出键值
        f.debug_struct("SignalHeaders")
            .field("traces", &self.traces.len())
            .field("metrics", &self.metrics.len())
            .field("logs", &self.logs.len())
            .finish()
    }
}

/// 全局入队发送端（仅在 `init_from_settings` 成功启用后设置；未启用时 notify 直接返回）
static ITEMS_TX: OnceLock<mpsc::Sender<ExportItem>> = OnceLock::new();

/// 全局运行期句柄（停机刷出 + 等待关闭）
static RUNTIME: OnceLock<RuntimeHandles> = OnceLock::new();

/// 已启用的信号位图（traces/logs 入队前先看这里，关闭的信号不占用队列也不白克隆）
const SIGNAL_TRACES: u8 = 0b001;
const SIGNAL_METRICS: u8 = 0b010;
const SIGNAL_LOGS: u8 = 0b100;
static ENABLED_SIGNALS: AtomicU8 = AtomicU8::new(0);

struct RuntimeHandles {
    shutdown: tokio::sync::Mutex<Option<oneshot::Sender<()>>>,
    join: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

/// 是否已启用 OTLP 导出（供启动日志/诊断使用）
pub fn is_enabled() -> bool {
    ITEMS_TX.get().is_some()
}

/// 向导出队列投递一条链路（未启用时不克隆；队列满计入 dropped，不阻塞）
pub(crate) fn notify_trace(record: &TraceRecord) {
    if ENABLED_SIGNALS.load(Ordering::Relaxed) & SIGNAL_TRACES == 0 {
        return;
    }
    let Some(tx) = ITEMS_TX.get() else {
        return;
    };
    enqueue_or_count(tx, ExportItem::Trace(Box::new(record.clone())), "traces");
}

/// 向导出队列投递一条 ERROR 日志（附带当前请求 trace 关联；未启用时不克隆）
pub(crate) fn notify_log(entry: &ErrorEntry) {
    if ENABLED_SIGNALS.load(Ordering::Relaxed) & SIGNAL_LOGS == 0 {
        return;
    }
    let Some(tx) = ITEMS_TX.get() else {
        return;
    };
    let (trace_id, span_id) = match current_trace_ids() {
        Some((t, s)) => (Some(t), Some(s)),
        None => (None, None),
    };
    enqueue_or_count(
        tx,
        ExportItem::Log(Box::new(ExportedLog {
            entry: entry.clone(),
            trace_id,
            span_id,
        })),
        "logs",
    );
}

fn enqueue_or_count(tx: &mpsc::Sender<ExportItem>, item: ExportItem, signal: &str) {
    if tx.try_send(item).is_err() {
        let metrics = MetricsRegistry::global();
        metrics.record_otlp_export(signal, "dropped");
        // b648：登记近期事件，供告警指标 otlp_export_dropped_5m 采集（累计 counter 无法回答窗口问题）
        metrics.record_recent_event(crate::observability::metrics::RECENT_EVENT_OTLP_DROPPED);
        // 统一出站指标（B.4）：OTLP 有独立的按信号桶，同时按组件计入统一出口，供通用看板消费。
        metrics.record_outbound("otlp", "dropped", 0.0);
    }
}

/// 解析并校验配置。`Ok(None)` = 明确关闭（零出站）；`Err` = 配置非法（调用方告警并回落关闭）。
fn resolve_config(cfg: &OtlpConfig) -> Result<Option<ResolvedOtlpConfig>, String> {
    let mode = cfg.mode.trim().to_ascii_lowercase();
    if mode == "off" {
        return Ok(None);
    }
    if mode != "otlp-http" {
        return Err(format!(
            "不支持的 monitor.otlp.mode={:?}（仅支持 \"off\" 或 \"otlp-http\"）",
            cfg.mode
        ));
    }
    let endpoint_raw = cfg.endpoint.trim();
    if endpoint_raw.is_empty() {
        return Err("mode=otlp-http 但 endpoint 为空".to_string());
    }
    let parsed =
        reqwest::Url::parse(endpoint_raw).map_err(|e| format!("endpoint URL 解析失败: {e}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("endpoint scheme 仅支持 http/https".to_string());
    }
    if parsed.host_str().is_none() {
        return Err("endpoint 缺少主机名".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "endpoint 不得内嵌账号密码；鉴权请改用 OTEL_EXPORTER_OTLP_HEADERS 环境变量".to_string(),
        );
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("endpoint 不得携带 query 或 fragment".to_string());
    }
    let path = parsed.path().trim_end_matches('/');
    if path.ends_with("/v1/traces") || path.ends_with("/v1/metrics") || path.ends_with("/v1/logs") {
        return Err(
            "endpoint 应为 Collector 基础地址（如 http://collector:4318），不要包含 /v1/* 路径"
                .to_string(),
        );
    }
    if !cfg.export_traces && !cfg.export_metrics && !cfg.export_logs {
        return Err(
            "export_traces/export_metrics/export_logs 全部为 false，无信号可导出".to_string(),
        );
    }
    let service_name = {
        let trimmed = cfg.service_name.trim();
        let base = if trimmed.is_empty() {
            "stepby-axum"
        } else {
            trimmed
        };
        base.chars().take(128).collect::<String>()
    };
    Ok(Some(ResolvedOtlpConfig {
        endpoint: parsed.as_str().trim_end_matches('/').to_string(),
        service_name,
        timeout: Duration::from_secs(cfg.timeout_secs.clamp(1, 60)),
        interval: Duration::from_secs(cfg.interval_secs.clamp(1, 300)),
        batch_size: cfg.batch_size.clamp(1, 2000),
        queue_capacity: cfg.queue_capacity.clamp(64, 65_536),
        export_traces: cfg.export_traces,
        export_metrics: cfg.export_metrics,
        export_logs: cfg.export_logs,
    }))
}

/// 构造 OTLP 出站客户端：永不 panic；不跟随重定向；带总超时与独立 UA。
fn build_client(timeout: Duration) -> Result<reqwest::Client, String> {
    outbound_client::build_with("otlp", |b| {
        b.connect_timeout(timeout.min(Duration::from_secs(3)))
            .timeout(timeout)
            // 鉴权头只允许发往管理员显式配置的 Collector；3xx 不跟随，避免跨主机外带 headers
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("stepby-axum-otlp/{}", env!("CARGO_PKG_VERSION")))
    })
}

/// 解析 `OTEL_EXPORTER_OTLP_HEADERS` 形态的 `k=v,k2=v2`（不打印值）。
fn parse_header_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|seg| {
            let seg = seg.trim();
            if seg.is_empty() {
                return None;
            }
            let (k, v) = seg.split_once('=')?;
            let k = k.trim();
            if k.is_empty() {
                return None;
            }
            Some((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

fn headers_from_pairs(pairs: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    let mut invalid = 0usize;
    for (k, v) in pairs {
        let name = HeaderName::from_bytes(k.as_bytes());
        let value = HeaderValue::from_str(v);
        match (name, value) {
            (Ok(n), Ok(val)) => {
                map.insert(n, val);
            }
            _ => invalid += 1,
        }
    }
    if invalid > 0 {
        tracing::warn!(
            invalid_headers = invalid,
            "OTLP 请求头环境变量含非法条目，已忽略（未输出值）"
        );
    }
    map
}

fn merge_headers(base: &HeaderMap, overlay: &HeaderMap) -> HeaderMap {
    let mut out = base.clone();
    for (k, v) in overlay {
        out.insert(k.clone(), v.clone());
    }
    out
}

fn headers_with_env() -> SignalHeaders {
    let general = std::env::var("OTEL_EXPORTER_OTLP_HEADERS")
        .map(|raw| headers_from_pairs(&parse_header_pairs(&raw)))
        .unwrap_or_default();
    let per_signal = |name: &str| {
        std::env::var(name)
            .map(|raw| headers_from_pairs(&parse_header_pairs(&raw)))
            .unwrap_or_default()
    };
    SignalHeaders {
        traces: merge_headers(&general, &per_signal("OTEL_EXPORTER_OTLP_TRACES_HEADERS")),
        metrics: merge_headers(&general, &per_signal("OTEL_EXPORTER_OTLP_METRICS_HEADERS")),
        logs: merge_headers(&general, &per_signal("OTEL_EXPORTER_OTLP_LOGS_HEADERS")),
    }
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn rfc3339_to_nanos(raw: &str) -> Option<u64> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
        .and_then(|n| u64::try_from(n).ok())
}

fn normalize_hex_id(raw: &str, expected_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == expected_len && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn kv_str(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

fn kv_int(key: &str, value: i64) -> Value {
    json!({"key": key, "value": {"intValue": value.to_string()}})
}

fn resource_value(service_name: &str) -> Value {
    json!({
        "attributes": [
            kv_str("service.name", service_name),
            kv_str("service.version", env!("CARGO_PKG_VERSION")),
            kv_str("telemetry.sdk.name", "stepby-axum-otlp"),
            kv_str("telemetry.sdk.language", "rust"),
            kv_str("telemetry.sdk.version", env!("CARGO_PKG_VERSION")),
        ]
    })
}

fn scope_value() -> Value {
    json!({"name": "stepby-axum", "version": env!("CARGO_PKG_VERSION")})
}

fn span_to_json(
    record: &TraceRecord,
    span: &TraceSpanRecord,
    is_root: bool,
    trace_id: &str,
    root_start: u64,
) -> Option<Value> {
    let span_id = normalize_hex_id(&span.span_id, 16)?;
    let parent_span_id = if is_root {
        record
            .parent_span_id
            .as_deref()
            .and_then(|p| normalize_hex_id(p, 16))
    } else {
        span.parent_span_id
            .as_deref()
            .and_then(|p| normalize_hex_id(p, 16))
    };
    let start = root_start.saturating_add(span.start_offset_ms.saturating_mul(1_000_000));
    let end = start.saturating_add(span.duration_ms.saturating_mul(1_000_000));
    let mut obj = Map::new();
    obj.insert("traceId".to_string(), json!(trace_id));
    obj.insert("spanId".to_string(), json!(span_id));
    if let Some(parent) = parent_span_id {
        obj.insert("parentSpanId".to_string(), json!(parent));
    }
    obj.insert(
        "name".to_string(),
        json!(if is_root {
            format!("{} {}", record.method, record.path)
        } else {
            span.name.clone()
        }),
    );
    obj.insert(
        "kind".to_string(),
        json!(if is_root {
            SPAN_KIND_SERVER
        } else {
            SPAN_KIND_INTERNAL
        }),
    );
    obj.insert("startTimeUnixNano".to_string(), json!(start.to_string()));
    obj.insert("endTimeUnixNano".to_string(), json!(end.to_string()));
    let attributes = if is_root {
        json!([
            kv_str("http.request.method", &record.method),
            kv_str("url.path", &record.path),
            kv_str("http.route", &record.path),
            kv_int("http.response.status_code", i64::from(record.status)),
            kv_str("request.id", &record.request_id),
            kv_str("stepby.span.kind", &span.kind),
        ])
    } else {
        json!([kv_str("stepby.span.kind", &span.kind)])
    };
    obj.insert("attributes".to_string(), attributes);
    if is_root {
        let status = if record.status >= 500 {
            json!({"code": 2, "message": format!("HTTP {}", record.status)})
        } else {
            json!({"code": 1})
        };
        obj.insert("status".to_string(), status);
    } else {
        obj.insert("status".to_string(), json!({"code": 0}));
    }
    obj.insert("flags".to_string(), json!(1));
    Some(Value::Object(obj))
}

/// 把一批 `TraceRecord` 组装成 OTLP Trace JSON（`resourceSpans`）。
fn build_traces_payload(records: &[TraceRecord], service_name: &str, fallback_now: u64) -> Value {
    let mut spans = Vec::new();
    for record in records {
        let Some(trace_id) = normalize_hex_id(&record.trace_id, 32) else {
            continue;
        };
        if record.spans.is_empty() {
            continue;
        }
        let root_start = rfc3339_to_nanos(&record.started_at).unwrap_or(fallback_now);
        for (idx, span) in record.spans.iter().enumerate() {
            if let Some(value) = span_to_json(record, span, idx == 0, &trace_id, root_start) {
                spans.push(value);
            }
        }
    }
    if spans.is_empty() {
        return json!({"resourceSpans": []});
    }
    json!({
        "resourceSpans": [{
            "resource": resource_value(service_name),
            "scopeSpans": [{
                "scope": scope_value(),
                "spans": spans
            }]
        }]
    })
}

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}").expect("BEARER_RE 是编译期常量正则")
});
static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
        .expect("JWT_RE 是编译期常量正则")
});
/// 纯文本里的 `password=xxx` / `token: xxx` / `Authorization: Bearer xxx` 等键值对脱敏
/// （`sanitize_param` 只处理 JSON 结构，纯文本错误消息必须单独兜底）
static SENSITIVE_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization)\s*[:=]\s*(?:(?:bearer|basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;&]+)"#,
    )
    .expect("SENSITIVE_KV_RE 是编译期常量正则")
});

/// 导出前文本脱敏（日志 message / 任意字符串字段）：
/// Bearer/JWT 令牌 → 纯文本敏感键值对 → 折叠 query 参数值 → 折叠文件系统绝对路径 →
/// 复用 oper_log 的 JSON 敏感键脱敏与截断。
pub fn sanitize_telemetry_text(raw: &str) -> String {
    let masked = BEARER_RE.replace_all(raw, "Bearer ***");
    let masked = JWT_RE.replace_all(&masked, "***");
    let masked = SENSITIVE_KV_RE.replace_all(&masked, "${1}=***");
    let redacted = crate::common::redact::redact_query_values(&masked);
    let folded = crate::common::redact::fold_abs_paths(&redacted);
    crate::middleware::oper_log::sanitize_param(folded)
}

/// 把一批 ERROR 日志组装成 OTLP Logs JSON（`resourceLogs`）。
fn build_logs_payload(entries: &[ExportedLog], service_name: &str, fallback_now: u64) -> Value {
    let mut records = Vec::with_capacity(entries.len());
    for item in entries {
        let entry = &item.entry;
        let time = rfc3339_to_nanos(&entry.at).unwrap_or(fallback_now);
        let message = sanitize_telemetry_text(&entry.message);
        let request_id = sanitize_telemetry_text(&entry.request_id);
        let path = sanitize_telemetry_text(&entry.path);
        let module = sanitize_telemetry_text(&entry.module);
        let mut rec = Map::new();
        rec.insert("timeUnixNano".to_string(), json!(time.to_string()));
        rec.insert(
            "observedTimeUnixNano".to_string(),
            json!(fallback_now.to_string()),
        );
        rec.insert("severityNumber".to_string(), json!(SEVERITY_NUMBER_ERROR));
        rec.insert("severityText".to_string(), json!("ERROR"));
        rec.insert("body".to_string(), json!({"stringValue": message}));
        rec.insert(
            "attributes".to_string(),
            json!([
                kv_str("log.target", &module),
                kv_str("log.level", &entry.level),
                kv_str("request.id", &request_id),
                kv_str("url.path", &path),
            ]),
        );
        if let Some(trace_id) = item
            .trace_id
            .as_deref()
            .and_then(|t| normalize_hex_id(t, 32))
        {
            rec.insert("traceId".to_string(), json!(trace_id));
            if let Some(span_id) = item
                .span_id
                .as_deref()
                .and_then(|s| normalize_hex_id(s, 16))
            {
                rec.insert("spanId".to_string(), json!(span_id));
            }
        }
        records.push(Value::Object(rec));
    }
    if records.is_empty() {
        return json!({"resourceLogs": []});
    }
    json!({
        "resourceLogs": [{
            "resource": resource_value(service_name),
            "scopeLogs": [{
                "scope": scope_value(),
                "logRecords": records
            }]
        }]
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromKind {
    Counter,
    Gauge,
    Histogram,
}

#[derive(Debug, Clone)]
struct PromSample {
    name: String,
    labels: Vec<(String, String)>,
    value: f64,
}

fn parse_labels(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = raw[key_start..i].trim().to_string();
        i += 1; // '='
        if i >= bytes.len() || bytes[i] != b'"' {
            break;
        }
        i += 1;
        let mut val = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => {
                    let next = bytes[i + 1];
                    match next {
                        b'n' => val.push('\n'),
                        b'\\' => val.push('\\'),
                        b'"' => val.push('"'),
                        other => val.push(other as char),
                    }
                    i += 2;
                }
                b'"' => {
                    i += 1;
                    break;
                }
                other => {
                    val.push(other as char);
                    i += 1;
                }
            }
        }
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

/// 解析 Prometheus 文本格式中的一行样本（返回 name/labels/value）。无法解析返回 None。
fn parse_prom_sample_line(line: &str) -> Option<PromSample> {
    let open = line.find('{');
    let (name, rest, labels) = if let Some(open) = open {
        let name = line[..open].trim();
        let close = line[open + 1..].find('}')? + open + 1;
        let labels = parse_labels(&line[open + 1..close]);
        (name.to_string(), &line[close + 1..], labels)
    } else {
        let mut parts = line.split_whitespace();
        let name = parts.next()?.to_string();
        let rest_str = line[name.len()..].trim_start();
        (name, rest_str, Vec::new())
    };
    let value_token = rest.split_whitespace().next()?;
    let value = value_token.parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(PromSample {
        name,
        labels,
        value,
    })
}

fn labels_attributes(labels: &[(String, String)]) -> Value {
    let attrs: Vec<Value> = labels.iter().map(|(k, v)| kv_str(k, v)).collect();
    Value::Array(attrs)
}

fn non_le_labels(labels: &[(String, String)]) -> (Vec<(String, String)>, Option<String>) {
    let mut out = Vec::new();
    let mut le = None;
    for (k, v) in labels {
        if k == "le" {
            le = Some(v.clone());
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    (out, le)
}

fn labels_key(labels: &[(String, String)]) -> String {
    let mut normalized = labels.to_vec();
    normalized.sort();
    normalized
        .iter()
        .map(|(k, v)| format!("{k}\u{1f}{v}"))
        .collect::<Vec<_>>()
        .join("\u{1e}")
}

#[derive(Default)]
struct HistogramGroup {
    labels: Vec<(String, String)>,
    buckets: Vec<(f64, u64)>,
    sum: Option<f64>,
    count: Option<u64>,
}

/// 把 `MetricsRegistry::render_prometheus()` 的文本解析成 OTLP Metrics JSON。
///
/// 覆盖本项目全部三类指标：counter → Sum(CUMULATIVE, monotonic=true)、gauge → Gauge、
/// histogram → Histogram(CUMULATIVE，含 explicitBounds/bucketCounts/sum/count)。
fn build_metrics_payload(
    prometheus_text: &str,
    service_name: &str,
    start_nanos: u64,
    now_nanos: u64,
) -> Value {
    let mut helps: BTreeMap<String, String> = BTreeMap::new();
    let mut kinds: BTreeMap<String, PromKind> = BTreeMap::new();
    let mut samples: Vec<PromSample> = Vec::new();
    for raw_line in prometheus_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                let parsed = match kind {
                    "counter" => Some(PromKind::Counter),
                    "gauge" => Some(PromKind::Gauge),
                    "histogram" => Some(PromKind::Histogram),
                    _ => None,
                };
                if let Some(kind) = parsed {
                    kinds.insert(name.to_string(), kind);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            if let Some((name, help)) = rest.split_once(char::is_whitespace) {
                helps.insert(name.to_string(), help.trim().to_string());
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(sample) = parse_prom_sample_line(line) {
            samples.push(sample);
        }
    }

    let mut metrics: Vec<Value> = Vec::new();
    for (name, kind) in &kinds {
        let help = helps.get(name).cloned();
        let unit = if name.ends_with("_seconds") {
            Some("s")
        } else {
            None
        };
        let mut metric = Map::new();
        metric.insert("name".to_string(), json!(name));
        if let Some(help) = help.as_ref().filter(|h| !h.is_empty()) {
            metric.insert("description".to_string(), json!(help));
        }
        if let Some(unit) = unit {
            metric.insert("unit".to_string(), json!(unit));
        }
        match kind {
            PromKind::Counter | PromKind::Gauge => {
                let mut points = Vec::new();
                for sample in samples.iter().filter(|s| &s.name == name) {
                    points.push(json!({
                        "attributes": labels_attributes(&sample.labels),
                        "startTimeUnixNano": start_nanos.to_string(),
                        "timeUnixNano": now_nanos.to_string(),
                        "asDouble": sample.value,
                    }));
                }
                if points.is_empty() {
                    continue;
                }
                if *kind == PromKind::Counter {
                    metric.insert(
                        "sum".to_string(),
                        json!({
                            "dataPoints": points,
                            "aggregationTemporality": TEMPORALITY_CUMULATIVE,
                            "isMonotonic": true,
                        }),
                    );
                } else {
                    metric.insert("gauge".to_string(), json!({"dataPoints": points}));
                }
            }
            PromKind::Histogram => {
                let bucket_prefix = format!("{name}_bucket");
                let sum_name = format!("{name}_sum");
                let count_name = format!("{name}_count");
                let mut groups: BTreeMap<String, HistogramGroup> = BTreeMap::new();
                for sample in &samples {
                    if sample.name.as_str() != bucket_prefix
                        && sample.name.as_str() != sum_name
                        && sample.name.as_str() != count_name
                    {
                        continue;
                    }
                    let (base_labels, le) = if sample.name == bucket_prefix {
                        non_le_labels(&sample.labels)
                    } else {
                        (sample.labels.clone(), None)
                    };
                    let group =
                        groups
                            .entry(labels_key(&base_labels))
                            .or_insert_with(|| HistogramGroup {
                                labels: base_labels,
                                ..HistogramGroup::default()
                            });
                    if sample.name == bucket_prefix {
                        let le_str = le.as_deref().unwrap_or("+Inf");
                        let bound = if le_str.eq_ignore_ascii_case("+inf") {
                            f64::INFINITY
                        } else {
                            match le_str.parse::<f64>() {
                                Ok(v) => v,
                                Err(_) => continue,
                            }
                        };
                        group.buckets.push((bound, sample.value.max(0.0) as u64));
                    } else if sample.name == sum_name {
                        group.sum = Some(sample.value);
                    } else if sample.name == count_name {
                        group.count = Some(sample.value.max(0.0) as u64);
                    }
                }
                let mut points = Vec::new();
                for group in groups.values() {
                    if group.buckets.is_empty() && group.count.is_none() {
                        continue;
                    }
                    let mut buckets = group.buckets.clone();
                    buckets
                        .sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                    let mut explicit_bounds = Vec::new();
                    let mut bucket_counts = Vec::new();
                    for (bound, count) in &buckets {
                        bucket_counts.push(count.to_string());
                        if bound.is_finite() {
                            explicit_bounds.push(*bound);
                        }
                    }
                    let count = group
                        .count
                        .or_else(|| buckets.last().map(|(_, c)| *c))
                        .unwrap_or(0);
                    points.push(json!({
                        "attributes": labels_attributes(&group.labels),
                        "startTimeUnixNano": start_nanos.to_string(),
                        "timeUnixNano": now_nanos.to_string(),
                        "count": count.to_string(),
                        "sum": group.sum.unwrap_or(0.0),
                        "bucketCounts": bucket_counts,
                        "explicitBounds": explicit_bounds,
                    }));
                }
                if points.is_empty() {
                    continue;
                }
                metric.insert(
                    "histogram".to_string(),
                    json!({
                        "dataPoints": points,
                        "aggregationTemporality": TEMPORALITY_CUMULATIVE,
                    }),
                );
            }
        }
        metrics.push(Value::Object(metric));
    }
    json!({
        "resourceMetrics": [{
            "resource": resource_value(service_name),
            "scopeMetrics": [{
                "scope": scope_value(),
                "metrics": metrics
            }]
        }]
    })
}

struct SignalHealth {
    last_error_warn: Option<Instant>,
    was_failing: bool,
}

impl SignalHealth {
    fn new() -> Self {
        Self {
            last_error_warn: None,
            was_failing: false,
        }
    }
}

struct WorkerConfig {
    endpoint: String,
    service_name: String,
    interval: Duration,
    batch_size: usize,
    export_traces: bool,
    export_metrics: bool,
    export_logs: bool,
    client: reqwest::Client,
    headers: SignalHeaders,
    metrics: Arc<MetricsRegistry>,
    started_nanos: u64,
}

async fn post_signal(
    cfg: &WorkerConfig,
    signal: &str,
    path_suffix: &str,
    headers: &HeaderMap,
    payload: &Value,
    health: &mut SignalHealth,
) -> bool {
    let started = Instant::now();
    let path_suffix = path_suffix.trim_start_matches('/');
    let url = format!("{}/{path_suffix}", cfg.endpoint);
    let result = cfg
        .client
        .post(&url)
        .headers(headers.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(payload)
        .send()
        .await;
    let outcome = match result {
        Ok(response) if response.status().is_success() => {
            if health.was_failing {
                health.was_failing = false;
                tracing::info!(
                    signal,
                    endpoint = %cfg.endpoint,
                    "OTLP 导出已恢复（Collector 重新可达）"
                );
            }
            health.last_error_warn = None;
            "ok"
        }
        Ok(response) => {
            let status = response.status().as_u16();
            health.was_failing = true;
            let now = Instant::now();
            if health
                .last_error_warn
                .is_none_or(|t| now.duration_since(t) >= ERROR_WARN_INTERVAL)
            {
                health.last_error_warn = Some(now);
                tracing::warn!(
                    signal,
                    endpoint = %cfg.endpoint,
                    status,
                    "OTLP 导出返回非 2xx，本批已丢弃（不影响业务；后续周期继续尝试）"
                );
            }
            "error"
        }
        Err(err) => {
            health.was_failing = true;
            let now = Instant::now();
            if health
                .last_error_warn
                .is_none_or(|t| now.duration_since(t) >= ERROR_WARN_INTERVAL)
            {
                health.last_error_warn = Some(now);
                tracing::warn!(
                    signal,
                    endpoint = %cfg.endpoint,
                    error = %err,
                    "OTLP 导出请求失败，本批已丢弃（不影响业务；后续周期继续尝试）"
                );
            }
            "error"
        }
    };
    cfg.metrics.record_otlp_export(signal, outcome);
    // b648：非成功批次登记近期事件，供告警指标 otlp_export_errors_5m 采集
    if outcome != "ok" {
        cfg.metrics
            .record_recent_event(crate::observability::metrics::RECENT_EVENT_OTLP_ERROR);
    }
    // 统一出站指标（B.4）：同时按 component=otlp 记一次，通用看板与告警无需了解内部信号分桶。
    cfg.metrics
        .record_outbound("otlp", outcome, started.elapsed().as_secs_f64());
    outcome == "ok"
}

async fn flush_traces(
    cfg: &WorkerConfig,
    traces: &mut Vec<TraceRecord>,
    health: &mut SignalHealth,
) {
    if traces.is_empty() || !cfg.export_traces {
        traces.clear();
        return;
    }
    let records: Vec<TraceRecord> = std::mem::take(traces);
    let now = now_unix_nanos();
    let payload = build_traces_payload(&records, &cfg.service_name, now);
    let empty = payload
        .get("resourceSpans")
        .and_then(|v| v.as_array())
        .is_none_or(|a| a.is_empty());
    if empty {
        return;
    }
    post_signal(
        cfg,
        "traces",
        "v1/traces",
        &cfg.headers.traces,
        &payload,
        health,
    )
    .await;
}

async fn flush_logs(cfg: &WorkerConfig, logs: &mut Vec<ExportedLog>, health: &mut SignalHealth) {
    if logs.is_empty() || !cfg.export_logs {
        logs.clear();
        return;
    }
    let entries: Vec<ExportedLog> = std::mem::take(logs);
    let now = now_unix_nanos();
    let payload = build_logs_payload(&entries, &cfg.service_name, now);
    let empty = payload
        .get("resourceLogs")
        .and_then(|v| v.as_array())
        .is_none_or(|a| a.is_empty());
    if empty {
        return;
    }
    post_signal(cfg, "logs", "v1/logs", &cfg.headers.logs, &payload, health).await;
}

async fn flush_metrics(cfg: &WorkerConfig, health: &mut SignalHealth) {
    if !cfg.export_metrics {
        return;
    }
    let prometheus_text = cfg.metrics.render_prometheus();
    let now = now_unix_nanos();
    let payload =
        build_metrics_payload(&prometheus_text, &cfg.service_name, cfg.started_nanos, now);
    let count = payload
        .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
        .and_then(|v| v.as_array())
        .map_or(0, |a| a.len());
    if count == 0 {
        return;
    }
    post_signal(
        cfg,
        "metrics",
        "v1/metrics",
        &cfg.headers.metrics,
        &payload,
        health,
    )
    .await;
}

fn push_item(item: ExportItem, traces: &mut Vec<TraceRecord>, logs: &mut Vec<ExportedLog>) {
    match item {
        ExportItem::Trace(record) => traces.push(*record),
        ExportItem::Log(log) => logs.push(*log),
    }
}

async fn run_worker(
    mut rx: mpsc::Receiver<ExportItem>,
    mut shutdown: oneshot::Receiver<()>,
    cfg: WorkerConfig,
) {
    let mut ticker = tokio::time::interval(cfg.interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut traces: Vec<TraceRecord> = Vec::new();
    let mut logs: Vec<ExportedLog> = Vec::new();
    let mut trace_health = SignalHealth::new();
    let mut log_health = SignalHealth::new();
    let mut metric_health = SignalHealth::new();

    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                while let Ok(item) = rx.try_recv() {
                    push_item(item, &mut traces, &mut logs);
                    if traces.len() >= cfg.batch_size {
                        flush_traces(&cfg, &mut traces, &mut trace_health).await;
                    }
                    if logs.len() >= cfg.batch_size {
                        flush_logs(&cfg, &mut logs, &mut log_health).await;
                    }
                }
                flush_traces(&cfg, &mut traces, &mut trace_health).await;
                flush_logs(&cfg, &mut logs, &mut log_health).await;
                flush_metrics(&cfg, &mut metric_health).await;
                break;
            }
            _ = ticker.tick() => {
                flush_traces(&cfg, &mut traces, &mut trace_health).await;
                flush_logs(&cfg, &mut logs, &mut log_health).await;
                flush_metrics(&cfg, &mut metric_health).await;
            }
            item = rx.recv() => {
                match item {
                    Some(item) => {
                        push_item(item, &mut traces, &mut logs);
                        if traces.len() >= cfg.batch_size {
                            flush_traces(&cfg, &mut traces, &mut trace_health).await;
                        }
                        if logs.len() >= cfg.batch_size {
                            flush_logs(&cfg, &mut logs, &mut log_health).await;
                        }
                    }
                    None => {
                        flush_traces(&cfg, &mut traces, &mut trace_health).await;
                        flush_logs(&cfg, &mut logs, &mut log_health).await;
                        flush_metrics(&cfg, &mut metric_health).await;
                        break;
                    }
                }
            }
        }
    }
}

/// 从 Settings 的 `OtlpConfig` 初始化全局导出器（应用启动时调用一次）。
///
/// 返回是否真正启用。任何解析/客户端构造失败只 WARN 并禁用，绝不阻断启动。
pub fn init_from_settings(cfg: &OtlpConfig) -> bool {
    let resolved = match resolve_config(cfg) {
        Ok(Some(r)) => r,
        Ok(None) => return false,
        Err(reason) => {
            tracing::warn!(
                reason = %reason,
                "OTLP 导出配置非法，已禁用外部导出（沿用进程内可观测性）"
            );
            return false;
        }
    };
    let client = match build_client(resolved.timeout) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "OTLP 出站客户端构造失败，已禁用外部导出（进程内可观测性不受影响）"
            );
            return false;
        }
    };
    let headers = headers_with_env();
    let queue_capacity = resolved.queue_capacity;
    let worker_cfg = WorkerConfig {
        endpoint: resolved.endpoint.clone(),
        service_name: resolved.service_name.clone(),
        interval: resolved.interval,
        batch_size: resolved.batch_size,
        export_traces: resolved.export_traces,
        export_metrics: resolved.export_metrics,
        export_logs: resolved.export_logs,
        client,
        headers,
        metrics: MetricsRegistry::global(),
        started_nanos: now_unix_nanos(),
    };
    let (tx, rx) = mpsc::channel(queue_capacity);
    let mut signal_bits = 0u8;
    if resolved.export_traces {
        signal_bits |= SIGNAL_TRACES;
    }
    if resolved.export_metrics {
        signal_bits |= SIGNAL_METRICS;
    }
    if resolved.export_logs {
        signal_bits |= SIGNAL_LOGS;
    }
    ENABLED_SIGNALS.store(signal_bits, Ordering::Relaxed);
    if ITEMS_TX.set(tx).is_err() {
        tracing::warn!("OTLP 导出器已初始化过，忽略重复初始化");
        return false;
    }
    let headers_debug = format!("{:?}", worker_cfg.headers);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let join = tokio::spawn(run_worker(rx, shutdown_rx, worker_cfg));
    if RUNTIME
        .set(RuntimeHandles {
            shutdown: tokio::sync::Mutex::new(Some(shutdown_tx)),
            join: tokio::sync::Mutex::new(Some(join)),
        })
        .is_err()
    {
        // 写入失败说明运行期句柄已被另一初始化占据；按守卫要求不能静默丢弃结局。
        tracing::warn!("OTLP 运行期句柄已初始化过，忽略重复写入");
    }
    tracing::info!(
        endpoint = %resolved.endpoint,
        service_name = %resolved.service_name,
        signals = ?format_args!(
            "traces={},metrics={},logs={}",
            resolved.export_traces,
            resolved.export_metrics,
            resolved.export_logs
        ),
        interval_secs = resolved.interval.as_secs(),
        timeout_secs = resolved.timeout.as_secs(),
        batch_size = resolved.batch_size,
        queue_capacity,
        headers = ?headers_debug,
        "OTLP/HTTP 外部导出已启用（b646）"
    );
    true
}

/// 优雅停机：通知后台导出任务把已入队批次与最新指标快照刷出（最多等待 6 秒，超时后中止等待）。
pub async fn shutdown() {
    let Some(runtime) = RUNTIME.get() else {
        return;
    };
    let sender = runtime.shutdown.lock().await.take();
    if let Some(tx) = sender {
        let _ = tx.send(());
    }
    let handle = runtime.join.lock().await.take();
    if let Some(handle) = handle {
        match tokio::time::timeout(SHUTDOWN_TIMEOUT, handle).await {
            Ok(_) => {}
            Err(_) => tracing::warn!(
                timeout_secs = SHUTDOWN_TIMEOUT.as_secs(),
                "OTLP 导出器关闭超时，已放弃等待（未刷出的尾部批次在元数据中最多丢失一个周期）"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::trace::TraceSpanRecord;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn sample_trace(status: u16) -> TraceRecord {
        TraceRecord {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            parent_span_id: Some("00f067aa0ba902b7".to_string()),
            request_id: "req-b646".to_string(),
            method: "GET".to_string(),
            path: "/system/user/list".to_string(),
            status,
            duration_ms: 12,
            started_at: "2026-12-19T00:00:00Z".to_string(),
            spans: vec![
                TraceSpanRecord {
                    span_id: "1111111111111111".to_string(),
                    parent_span_id: None,
                    name: "http.request".to_string(),
                    kind: "server".to_string(),
                    start_offset_ms: 0,
                    duration_ms: 12,
                },
                TraceSpanRecord {
                    span_id: "2222222222222222".to_string(),
                    parent_span_id: Some("1111111111111111".to_string()),
                    name: "handler".to_string(),
                    kind: "handler".to_string(),
                    start_offset_ms: 2,
                    duration_ms: 8,
                },
            ],
        }
    }

    #[test]
    fn resolve_config_default_off_is_zero_egress() {
        let cfg = OtlpConfig::default();
        assert!(resolve_config(&cfg).unwrap().is_none());
    }

    #[test]
    fn resolve_config_validates_endpoint_and_clamps() {
        let mut cfg = OtlpConfig {
            mode: "otlp-http".to_string(),
            endpoint: "https://collector.example.com:4318/".to_string(),
            timeout_secs: 0,
            interval_secs: 999,
            batch_size: 0,
            queue_capacity: 1,
            ..OtlpConfig::default()
        };
        let resolved = resolve_config(&cfg).unwrap().unwrap();
        assert_eq!(resolved.endpoint, "https://collector.example.com:4318");
        assert_eq!(resolved.timeout, Duration::from_secs(1));
        assert_eq!(resolved.interval, Duration::from_secs(300));
        assert_eq!(resolved.batch_size, 1);
        assert_eq!(resolved.queue_capacity, 64);

        for (mode, endpoint) in [
            ("grpc", "http://collector:4318"),
            ("otlp-http", ""),
            ("otlp-http", "ftp://collector:4318"),
            ("otlp-http", "http://user:pass@collector:4318"),
            ("otlp-http", "http://collector:4318?x=1"),
            ("otlp-http", "http://collector:4318/v1/traces"),
            ("otlp-http", "not-a-url"),
        ] {
            cfg.mode = mode.to_string();
            cfg.endpoint = endpoint.to_string();
            assert!(
                resolve_config(&cfg).is_err(),
                "must reject mode={mode:?} endpoint={endpoint:?}"
            );
        }

        cfg.mode = "otlp-http".to_string();
        cfg.endpoint = "http://127.0.0.1:4318".to_string();
        cfg.export_traces = false;
        cfg.export_metrics = false;
        cfg.export_logs = false;
        assert!(
            resolve_config(&cfg).is_err(),
            "no enabled signals must reject"
        );
    }

    #[test]
    fn parse_header_pairs_handles_commas_and_equals_without_leaking() {
        let pairs = parse_header_pairs("x-api-key=abc123==, x-tenant = team-a ,,");
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0], ("x-api-key".to_string(), "abc123==".to_string()));
        assert_eq!(pairs[1], ("x-tenant".to_string(), "team-a".to_string()));
        let map = headers_from_pairs(&pairs);
        assert_eq!(map.get("x-api-key").unwrap(), "abc123==");
        // 实际写入日志/诊断用的是 SignalHeaders 的 Debug：只报告条数，绝不输出凭据值
        let debug = format!(
            "{:?}",
            SignalHeaders {
                traces: map.clone(),
                metrics: map.clone(),
                logs: map,
            }
        );
        assert!(debug.contains("SignalHeaders"), "debug={debug}");
        assert!(debug.contains("traces: 2"), "debug={debug}");
        assert!(!debug.contains("abc123"));
    }

    #[test]
    fn traces_payload_keeps_w3c_parent_status_and_span_tree() {
        let payload = build_traces_payload(&[sample_trace(502)], "stepby-test", 1);
        let spans = payload
            .pointer("/resourceSpans/0/scopeSpans/0/spans")
            .and_then(|v| v.as_array())
            .expect("spans array");
        assert_eq!(spans.len(), 2);
        let root = &spans[0];
        assert_eq!(root["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(root["spanId"], "1111111111111111");
        assert_eq!(root["parentSpanId"], "00f067aa0ba902b7");
        assert_eq!(root["kind"], 2);
        assert_eq!(root["name"], "GET /system/user/list");
        assert_eq!(root["status"]["code"], 2);
        assert_eq!(root["status"]["message"], "HTTP 502");
        assert_eq!(root["attributes"][3]["key"], "http.response.status_code");
        assert_eq!(root["attributes"][3]["value"]["intValue"], "502");
        let child = &spans[1];
        assert_eq!(child["spanId"], "2222222222222222");
        assert_eq!(child["parentSpanId"], "1111111111111111");
        assert_eq!(child["kind"], 1);
        assert_eq!(child["status"]["code"], 0);
        let start = root["startTimeUnixNano"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let end = root["endTimeUnixNano"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert_eq!(end - start, 12_000_000);
        let resource = payload
            .pointer("/resourceSpans/0/resource/attributes")
            .unwrap();
        assert!(
            resource.as_array().unwrap().iter().any(
                |kv| kv["key"] == "service.name" && kv["value"]["stringValue"] == "stepby-test"
            )
        );

        let ok_payload = build_traces_payload(&[sample_trace(200)], "svc", 1);
        assert_eq!(
            ok_payload.pointer("/resourceSpans/0/scopeSpans/0/spans/0/status/code"),
            Some(&json!(1))
        );
    }

    #[test]
    fn logs_payload_sanitizes_secrets_and_paths_and_links_trace() {
        let entry = ErrorEntry {
            request_id: "req-123".to_string(),
            path: "/api/login".to_string(),
            message: "login failed password=SuperSecret123 token=abcd1234 \
                      Authorization: Bearer eyTokenValue12345 \
                      jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk \
                      file=C:\\Users\\alice\\secret.txt query=https://x.test/a?token=querySecret"
                .to_string(),
            module: "stepby_axum::service::auth".to_string(),
            level: "ERROR".to_string(),
            at: "2026-12-19T00:00:00Z".to_string(),
        };
        let wrapped = vec![ExportedLog {
            entry,
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
            span_id: Some("1111111111111111".to_string()),
        }];
        let payload = build_logs_payload(&wrapped, "svc", 42);
        let text = serde_json::to_string(&payload).unwrap();
        for forbidden in [
            "SuperSecret123",
            "eyTokenValue12345",
            "eyJhbGciOiJIUzI1NiJ9",
            "alice",
            "querySecret",
            "abcd1234",
        ] {
            assert!(
                !text.contains(forbidden),
                "telemetry log leaked forbidden content {forbidden:?}: {text}"
            );
        }
        let rec = payload
            .pointer("/resourceLogs/0/scopeLogs/0/logRecords/0")
            .expect("log record");
        assert_eq!(rec["severityText"], "ERROR");
        assert_eq!(rec["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(rec["spanId"], "1111111111111111");
        assert_eq!(rec["timeUnixNano"], "1797638400000000000");
    }

    #[test]
    fn sanitize_telemetry_text_masks_and_truncates() {
        let masked =
            sanitize_telemetry_text("Authorization: bearer abcdef123456 and Bearer zyxwvu987654");
        assert!(!masked.contains("abcdef123456"));
        assert!(!masked.contains("zyxwvu987654"));
        assert!(masked.contains("Bearer ***"));
        let long = format!("{}END", "x".repeat(5000));
        assert!(sanitize_telemetry_text(&long).len() <= 2000);
    }

    #[test]
    fn metrics_payload_translates_counter_gauge_histogram() {
        let prom = "\
# HELP stepby_http_requests_total 总请求\n\
# TYPE stepby_http_requests_total counter\n\
stepby_http_requests_total{method=\"GET\",status=\"200\",path=\"/health\"} 7\n\
# HELP go_goroutines 协程\n\
# TYPE go_goroutines gauge\n\
go_goroutines 42.5\n\
# HELP stepby_http_request_duration_seconds 耗时\n\
# TYPE stepby_http_request_duration_seconds histogram\n\
stepby_http_request_duration_seconds_bucket{path=\"/health\",le=\"0.005\"} 1\n\
stepby_http_request_duration_seconds_bucket{path=\"/health\",le=\"0.01\"} 3\n\
stepby_http_request_duration_seconds_bucket{path=\"/health\",le=\"+Inf\"} 4\n\
stepby_http_request_duration_seconds_sum{path=\"/health\"} 0.25\n\
stepby_http_request_duration_seconds_count{path=\"/health\"} 4\n";
        let payload = build_metrics_payload(prom, "svc", 100, 200);
        let metrics = payload
            .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
            .and_then(|v| v.as_array())
            .expect("metrics array");
        assert_eq!(metrics.len(), 3);
        let counter = metrics
            .iter()
            .find(|m| m["name"] == "stepby_http_requests_total")
            .unwrap();
        assert_eq!(counter["sum"]["isMonotonic"], true);
        assert_eq!(counter["sum"]["aggregationTemporality"], 2);
        assert_eq!(counter["sum"]["dataPoints"][0]["asDouble"], 7.0);
        assert_eq!(
            counter["sum"]["dataPoints"][0]["attributes"][0],
            json!({"key": "method", "value": {"stringValue": "GET"}})
        );
        let gauge = metrics
            .iter()
            .find(|m| m["name"] == "go_goroutines")
            .unwrap();
        assert_eq!(gauge["gauge"]["dataPoints"][0]["asDouble"], 42.5);
        let hist = metrics
            .iter()
            .find(|m| m["name"] == "stepby_http_request_duration_seconds")
            .unwrap();
        assert_eq!(hist["histogram"]["aggregationTemporality"], 2);
        let dp = &hist["histogram"]["dataPoints"][0];
        assert_eq!(dp["explicitBounds"], json!([0.005, 0.01]));
        assert_eq!(dp["bucketCounts"], json!(["1", "3", "4"]));
        assert_eq!(dp["count"], "4");
        assert_eq!(dp["sum"], 0.25);
        assert_eq!(dp["attributes"][0]["value"]["stringValue"], "/health");
    }

    #[test]
    fn notify_without_init_does_not_clone_or_block() {
        // 本用例进程中全局未初始化导出器（测试进程不调用 init_from_settings）
        assert!(!is_enabled());
        notify_trace(&sample_trace(200));
        notify_log(&ErrorEntry {
            request_id: "r".to_string(),
            path: "/x".to_string(),
            message: "m".to_string(),
            module: "t".to_string(),
            level: "ERROR".to_string(),
            at: "2026-12-19T00:00:00Z".to_string(),
        });
    }

    #[derive(Clone, Debug)]
    struct Captured {
        path: String,
        headers: HashMap<String, String>,
        body: String,
    }

    /// 极简本地 HTTP Collector：记录收到的请求，按脚本返回 200 或 302。
    fn spawn_capture_server(
        redirect_once: bool,
    ) -> (
        std::net::SocketAddr,
        Arc<Mutex<Vec<Captured>>>,
        Arc<std::sync::atomic::AtomicBool>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind capture server");
        let addr = listener.local_addr().unwrap();
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking capture server");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured_clone = captured.clone();
        let stop_clone = stop.clone();
        let handle = tokio::spawn(async move {
            loop {
                if stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let captured_inner = captured_clone.clone();
                        let _ = stream.set_nonblocking(false);
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_length = 0usize;
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let head = String::from_utf8_lossy(&buf[..pos]);
                                        for line in head.lines() {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.eq_ignore_ascii_case("content-length")
                                            {
                                                content_length = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(end) = header_end
                                        && buf.len() >= end + content_length
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let Some(end) = header_end else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end - 4]).to_string();
                        let mut lines = head.lines();
                        let request_line = lines.next().unwrap_or_default();
                        let path = request_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        let mut headers = HashMap::new();
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                            }
                        }
                        let body = String::from_utf8_lossy(&buf[end..]).to_string();
                        let is_redirect_target = path == "/v1/traces" && redirect_once;
                        captured_inner.lock().unwrap().push(Captured {
                            path: path.clone(),
                            headers,
                            body,
                        });
                        let response = if is_redirect_target {
                            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                        };
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, captured, stop, handle)
    }

    fn test_worker_config(
        addr: std::net::SocketAddr,
        metrics: Arc<MetricsRegistry>,
        interval: Duration,
    ) -> WorkerConfig {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer collector-secret"),
        );
        let mut traces_headers = HeaderMap::new();
        traces_headers.insert(
            HeaderName::from_static("x-trace-header"),
            HeaderValue::from_static("trace-only"),
        );
        WorkerConfig {
            endpoint: format!("http://{addr}"),
            service_name: "stepby-axum-test".to_string(),
            interval,
            batch_size: 16,
            export_traces: true,
            export_metrics: true,
            export_logs: true,
            client: build_client(Duration::from_secs(2)).expect("test otlp client"),
            headers: SignalHeaders {
                traces: merge_headers(&headers, &traces_headers),
                metrics: headers.clone(),
                logs: headers,
            },
            metrics,
            started_nanos: now_unix_nanos(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pipeline_exports_traces_metrics_logs_with_headers_to_collector() {
        let (addr, captured, stop, server) = spawn_capture_server(false);
        let registry = Arc::new(MetricsRegistry::default());
        registry.record("GET", 200, "/health", 0.001);
        let cfg = test_worker_config(addr, registry.clone(), Duration::from_millis(20));
        let (tx, rx) = mpsc::channel(64);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let worker = tokio::spawn(run_worker(rx, shutdown_rx, cfg));

        let tr = sample_trace(200);
        let log_entry = ErrorEntry {
            request_id: "req-log".to_string(),
            path: "/health".to_string(),
            message: "test error Bearer secretToken123456".to_string(),
            module: "test::mod".to_string(),
            level: "ERROR".to_string(),
            at: "2026-12-19T00:00:00Z".to_string(),
        };
        tx.send(ExportItem::Trace(Box::new(tr))).await.unwrap();
        tx.send(ExportItem::Log(Box::new(ExportedLog {
            entry: log_entry,
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
            span_id: Some("1111111111111111".to_string()),
        })))
        .await
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let paths: Vec<String> = captured
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.path.clone())
                .collect();
            if paths.iter().any(|p| p == "/v1/traces")
                && paths.iter().any(|p| p == "/v1/metrics")
                && paths.iter().any(|p| p == "/v1/logs")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "collector did not receive all signals: {paths:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = shutdown_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(3), worker).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server.await;

        let requests = captured.lock().unwrap().clone();
        let find = |path: &str| {
            requests
                .iter()
                .find(|c| c.path == path)
                .unwrap_or_else(|| panic!("missing {path}: {requests:?}"))
        };
        let traces_req = find("/v1/traces");
        assert_eq!(
            traces_req.headers.get("authorization").map(String::as_str),
            Some("Bearer collector-secret")
        );
        assert_eq!(
            traces_req.headers.get("x-trace-header").map(String::as_str),
            Some("trace-only")
        );
        assert_eq!(
            traces_req.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        let traces_body: Value = serde_json::from_str(&traces_req.body).unwrap();
        assert_eq!(
            traces_body.pointer("/resourceSpans/0/scopeSpans/0/spans/0/traceId"),
            Some(&json!("4bf92f3577b34da6a3ce929d0e0e4736"))
        );
        let metrics_req = find("/v1/metrics");
        assert!(!metrics_req.headers.contains_key("x-trace-header"));
        let metrics_body: Value = serde_json::from_str(&metrics_req.body).unwrap();
        let names: Vec<&str> = metrics_body
            .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["name"].as_str())
            .collect();
        assert!(
            names.contains(&"stepby_http_requests_total"),
            "metrics names: {names:?}"
        );
        let logs_req = find("/v1/logs");
        let logs_body: Value = serde_json::from_str(&logs_req.body).unwrap();
        let rec = logs_body
            .pointer("/resourceLogs/0/scopeLogs/0/logRecords/0")
            .unwrap();
        assert_eq!(rec["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(!logs_req.body.contains("secretToken123456"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_2xx_and_redirect_do_not_follow_or_leak_headers() {
        let (addr, captured, stop, server) = spawn_capture_server(true);
        let registry = Arc::new(MetricsRegistry::default());
        let cfg = test_worker_config(addr, registry.clone(), Duration::from_secs(60));
        let mut health = SignalHealth::new();
        let payload = build_traces_payload(&[sample_trace(200)], "svc", 1);
        let err_before = registry.count_recent_event(
            crate::observability::metrics::RECENT_EVENT_OTLP_ERROR,
            Duration::from_secs(300),
        );
        let ok = post_signal(
            &cfg,
            "traces",
            "v1/traces",
            &cfg.headers.traces,
            &payload,
            &mut health,
        )
        .await;
        assert!(!ok, "302 must be treated as failure");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let requests = captured.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            1,
            "redirect must not be followed: {requests:?}"
        );
        assert_eq!(requests[0].path, "/v1/traces");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server.await;
        let prom = registry.render_prometheus();
        assert!(prom.contains("stepby_otlp_exports_total{signal=\"traces\",outcome=\"error\"} 1"));
        let err_after = registry.count_recent_event(
            crate::observability::metrics::RECENT_EVENT_OTLP_ERROR,
            Duration::from_secs(300),
        );
        assert!(
            err_after > err_before,
            "OTLP 导出失败必须登记近期错误事件供 otlp_export_errors_5m 告警（before={err_before}, after={err_after}）"
        );
    }

    /// b648：队列满丢弃路径除累计 counter 外必须登记近期事件，供 `otlp_export_dropped_5m`
    /// 告警采集（真实走 `enqueue_or_count` 的 try_send 失败分支，不直接调用指标方法）。
    #[tokio::test]
    async fn queue_full_records_recent_dropped_event_for_alert_metric() {
        let (tx, _rx) = mpsc::channel(1);
        let tr = sample_trace(500);
        tx.try_send(ExportItem::Trace(Box::new(tr.clone())))
            .expect("first enqueue fills capacity=1");
        let before = MetricsRegistry::global().count_recent_event(
            crate::observability::metrics::RECENT_EVENT_OTLP_DROPPED,
            Duration::from_secs(300),
        );
        enqueue_or_count(&tx, ExportItem::Trace(Box::new(tr)), "traces");
        let after = MetricsRegistry::global().count_recent_event(
            crate::observability::metrics::RECENT_EVENT_OTLP_DROPPED,
            Duration::from_secs(300),
        );
        assert!(
            after > before,
            "队列满丢弃必须登记近期事件供告警采集（before={before}, after={after}）"
        );
        assert!(
            MetricsRegistry::global()
                .render_prometheus()
                .contains("stepby_otlp_exports_total{signal=\"traces\",outcome=\"dropped\"}")
        );
    }
}
