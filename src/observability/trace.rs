// stepby-axum/src/observability/trace.rs
//! 请求链路追踪（进程内有界采样，零新增外部依赖）
//!
//! 目标：在现有 `request_id` + 进程内可观测性体系上补齐**请求时间线**能力，
//! 不引入外部 APM/OTLP 依赖也能在后台“运行监控”页看到一次请求经过的中间件链
//! 与耗时瀑布；同时遵循 W3C Trace Context（`traceparent`）以便接入网关/上游链路。
//!
//! ## 设计
//! - [`TraceCollector`] 随 `request_id_middleware` 的作用域创建，挂在 task-local
//!   [`CURRENT_TRACE`] 上；下游中间件通过 [`stage`] / [`handler_span`] 记录阶段 span，
//!   不用为每个 handler 手写埋点也能拿到整条中间件链（handler 阶段由挂载在最内层的
//!   `handler_stage_middleware` 采集）。
//! - span 采用 RAII guard：阶段入口创建 guard，离开作用域（含提前返回错误）自动落一条
//!   带 startOffsetMs / durationMs 的 span；parent 取当前活动栈顶，形成真实嵌套瀑布。
//! - 每条请求完成后写入全局 [`TraceBus`] 的有界环形缓冲（默认 200 条、每请求最多 64 span），
//!   按时间倒序查询；容量固定且有界，不因异常路径无限增长。
//! - 采样：无入站 `traceparent` 时默认采样；合法入站 `traceparent` 沿用 trace-id 与其
//!   sampled 标志位（flags bit0=0 时不入缓冲，但响应仍回写同一 trace-id 便于上游关联）。
//! - 出站响应统一回写 `X-Trace-Id` 与 `traceparent`，错误响应体里的 `trace_id` 仍沿用
//!   既有 `X-Request-Id` 契约，不破坏历史调用方。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// 默认保留最近 N 条请求链路
pub const DEFAULT_CAPACITY: usize = 200;
/// 单条链路最多保留的子 span 数（不含根 span），防止异常循环写入撑爆内存
pub const MAX_SPANS_PER_TRACE: usize = 64;

/// 链路中的一段 span（前端瀑布图消费）
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceSpanRecord {
    /// span 唯一 ID（16 位十六进制）
    pub span_id: String,
    /// 父 span ID；根 span 无父
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// 阶段名（如 `timeout` / `auth` / `permission` / `handler`）
    pub name: String,
    /// 类型：`server`（根）| `middleware` | `handler`
    pub kind: String,
    /// 相对链路起点的偏移（毫秒，向下取整）
    pub start_offset_ms: u64,
    /// 阶段耗时（毫秒，向下取整）
    pub duration_ms: u64,
}

/// 一次完整请求的链路记录
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TraceRecord {
    /// W3C trace-id（32 位小写十六进制）
    pub trace_id: String,
    /// b646：上游 W3C traceparent 的 parent-span-id（若有合法入站链路）；
    /// 供 OTLP trace 导出把根 span 正确挂回上游链路（前端瀑布图不需要此字段）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// 既有请求 ID（X-Request-Id，错误体 trace_id 同源）
    pub request_id: String,
    /// HTTP 方法
    pub method: String,
    /// 请求路径（优先路由模板，避免高基数）
    pub path: String,
    /// 响应状态码
    pub status: u16,
    /// 请求总耗时（毫秒）
    pub duration_ms: u64,
    /// 发生时间（RFC3339）
    pub started_at: String,
    /// 根 span 在首位，其余按开始偏移升序
    pub spans: Vec<TraceSpanRecord>,
}

/// 内部可变状态
struct Inner {
    capacity: usize,
    entries: VecDeque<TraceRecord>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_CAPACITY,
            entries: VecDeque::with_capacity(DEFAULT_CAPACITY),
        }
    }
}

/// 进程内链路追踪总线（有界环形缓冲）
pub struct TraceBus {
    inner: RwLock<Inner>,
}

impl Default for TraceBus {
    fn default() -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
        }
    }
}

/// 全局共享实例
static GLOBAL: OnceLock<Arc<TraceBus>> = OnceLock::new();

impl TraceBus {
    /// 全局共享实例（懒初始化）
    pub fn global() -> Arc<Self> {
        GLOBAL.get_or_init(|| Arc::new(TraceBus::default())).clone()
    }

    /// 写入一条链路记录（超出容量丢弃最旧）
    ///
    /// b646：提交给本地 OTLP exporter（若启用）在锁外完成克隆与入队，锁内只做缓冲写入。
    pub fn record(&self, record: TraceRecord) {
        crate::observability::otlp::notify_trace(&record);
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.entries.push_back(record);
        while inner.entries.len() > inner.capacity {
            inner.entries.pop_front();
        }
    }

    /// 返回全部记录（最新在前）
    pub fn list(&self) -> Vec<TraceRecord> {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut entries: Vec<TraceRecord> = inner.entries.iter().cloned().collect();
        entries.reverse();
        entries
    }

    /// 按 trace-id 或 request-id 查找（精确匹配，trace-id 大小写不敏感）
    pub fn find(&self, id: &str) -> Option<TraceRecord> {
        let needle = id.trim();
        if needle.is_empty() {
            return None;
        }
        let inner = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner
            .entries
            .iter()
            .rev()
            .find(|r| r.trace_id.eq_ignore_ascii_case(needle) || r.request_id == needle)
            .cloned()
    }

    /// 清空缓冲，返回清空条数
    pub fn clear(&self) -> usize {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cleared = inner.entries.len();
        inner.entries.clear();
        cleared
    }

    /// 当前缓冲条数（测试与运维探针使用）
    pub fn len(&self) -> usize {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.entries.len()
    }

    /// 是否为空
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 解析后的入站 W3C `traceparent`
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTraceparent {
    trace_id: String,
    parent_span_id: String,
    sampled: bool,
}

/// 生成 32 位十六进制 trace-id（非全零）
pub fn new_trace_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// 生成 16 位十六进制 span-id（非全零）
pub fn new_span_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

/// 解析 W3C `traceparent`：`version-traceid-parentid-flags`
///
/// 仅接受规范长度与十六进制字符；全零 trace-id/parent-id 与 `ff` 版本拒绝。
/// `00` 版本严格要求 4 段；更高版本按规范允许追加字段（忽略尾部）。
fn parse_traceparent(raw: &str) -> Option<ParsedTraceparent> {
    let value = raw.trim();
    if value.len() > 256 {
        return None;
    }
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() < 4 {
        return None;
    }
    let version = parts[0];
    let trace_id = parts[1];
    let parent_span_id = parts[2];
    let flags = parts[3];
    if version.len() != 2 || trace_id.len() != 32 || parent_span_id.len() != 16 || flags.len() != 2
    {
        return None;
    }
    if !version.bytes().all(|b| b.is_ascii_hexdigit())
        || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !parent_span_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !flags.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    if version.eq_ignore_ascii_case("ff") {
        return None;
    }
    if version.eq_ignore_ascii_case("00") && parts.len() != 4 {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }
    let flags_value = u8::from_str_radix(flags, 16).ok()?;
    Some(ParsedTraceparent {
        trace_id: trace_id.to_ascii_lowercase(),
        parent_span_id: parent_span_id.to_ascii_lowercase(),
        sampled: flags_value & 1 == 1,
    })
}

/// 本次请求最终采用的链路上下文
#[derive(Debug, Clone)]
pub struct ResolvedTrace {
    /// 32 位十六进制 trace-id
    pub trace_id: String,
    /// 本次服务端根 span-id（16 位十六进制）
    pub span_id: String,
    /// 是否采样入缓冲
    pub sampled: bool,
    /// 上游 parent-span-id（若有合法入站 traceparent）
    pub parent_span_id: Option<String>,
}

/// 从请求头解析/生成链路上下文：合法 `traceparent` 沿用其 trace-id 与采样位，
/// 缺失或非法时生成新 trace-id 并默认采样。
pub fn resolve_trace_context(headers: &HeaderMap) -> ResolvedTrace {
    if let Some(parsed) = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_traceparent)
    {
        return ResolvedTrace {
            trace_id: parsed.trace_id,
            span_id: new_span_id(),
            sampled: parsed.sampled,
            parent_span_id: Some(parsed.parent_span_id),
        };
    }
    ResolvedTrace {
        trace_id: new_trace_id(),
        span_id: new_span_id(),
        sampled: true,
        parent_span_id: None,
    }
}

/// 单条请求的链路采集器（作用域内共享）
pub struct TraceCollector {
    trace_id: String,
    request_id: String,
    sampled: bool,
    started_at: String,
    /// b646：上游 parent-span-id（根 span 的父，用于 OTLP 导出链路连续性）
    root_parent_span_id: Option<String>,
    state: Mutex<CollectorState>,
}

struct CollectorState {
    start_instant: Instant,
    root_span_id: String,
    spans: Vec<TraceSpanRecord>,
    /// 活动 span 栈：栈顶即下一个 span 的 parent
    active: Vec<String>,
}

impl TraceCollector {
    /// 创建采集器并压入根 span
    pub fn new(
        trace_id: String,
        request_id: String,
        root_span_id: String,
        started_at: String,
        sampled: bool,
        root_parent_span_id: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            trace_id,
            request_id,
            sampled,
            started_at,
            root_parent_span_id,
            state: Mutex::new(CollectorState {
                start_instant: Instant::now(),
                active: vec![root_span_id.clone()],
                root_span_id,
                spans: Vec::new(),
            }),
        })
    }

    /// 开启一个子 span（RAII guard，离开作用域自动记录）
    pub fn begin_span(self: &Arc<Self>, name: &'static str, kind: &'static str) -> SpanGuard {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let parent_span_id = state.active.last().cloned();
        let span_id = new_span_id();
        state.active.push(span_id.clone());
        drop(state);
        SpanGuard {
            collector: self.clone(),
            span_id,
            parent_span_id,
            name,
            kind,
            start: Instant::now(),
        }
    }

    /// 结束采集并产出可入库记录；未采样时返回 None。
    pub fn finish(
        &self,
        method: &str,
        path: &str,
        status: u16,
        duration_ms: u64,
    ) -> Option<TraceRecord> {
        if !self.sampled {
            return None;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut children = std::mem::take(&mut state.spans);
        children.sort_by(|a, b| {
            a.start_offset_ms
                .cmp(&b.start_offset_ms)
                .then_with(|| b.duration_ms.cmp(&a.duration_ms))
        });
        let mut spans = Vec::with_capacity(children.len().min(MAX_SPANS_PER_TRACE) + 1);
        spans.push(TraceSpanRecord {
            span_id: state.root_span_id.clone(),
            parent_span_id: None,
            name: "http.request".to_string(),
            kind: "server".to_string(),
            start_offset_ms: 0,
            duration_ms,
        });
        spans.extend(children.into_iter().take(MAX_SPANS_PER_TRACE));
        Some(TraceRecord {
            trace_id: self.trace_id.clone(),
            parent_span_id: self.root_parent_span_id.clone(),
            request_id: self.request_id.clone(),
            method: method.to_string(),
            path: path.to_string(),
            status,
            duration_ms,
            started_at: self.started_at.clone(),
            spans,
        })
    }

    /// 是否采样
    pub fn sampled(&self) -> bool {
        self.sampled
    }

    /// b646：读取当前请求的 (trace_id, root_span_id)（日志导出关联用；不在请求作用域返回 None）
    pub fn ids(&self) -> (String, String) {
        (
            self.trace_id.clone(),
            self.state
                .lock()
                .map(|s| s.root_span_id.clone())
                .unwrap_or_default(),
        )
    }

    /// b650：读取采样决策所需的请求上下文（trace_id, root_span_id, 是否有上游父链路, 本地是否采样）。
    pub fn sampling_context(&self) -> (String, String, bool, bool) {
        let snapshot = self.sampling_snapshot();
        (
            snapshot.trace_id,
            snapshot.span_id,
            snapshot.has_parent,
            snapshot.locally_sampled,
        )
    }

    /// b650：采样上下文快照（由 `request_id_middleware` 写入响应 extensions，
    /// 供位于 trace 作用域之外的 `monitoring_middleware` 采集 Exemplar）。
    pub fn sampling_snapshot(&self) -> TraceSamplingSnapshot {
        let (trace_id, span_id) = self.ids();
        TraceSamplingSnapshot {
            trace_id,
            span_id,
            has_parent: self.root_parent_span_id.is_some(),
            locally_sampled: self.sampled,
        }
    }
}

/// b650：跨中间件传递的请求采样上下文（响应 extensions 载体）。
///
/// `monitoring_middleware` 位于 `request_id_middleware` 之外：其 `next.run(req).await` 返回后
/// `CURRENT_TRACE` task-local 已退出作用域。若只在监控中间件里读取 task-local，
/// Exemplar 将永远采集不到；由 `request_id_middleware` 将快照写入响应扩展，监控中间件读取。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceSamplingSnapshot {
    pub trace_id: String,
    pub span_id: String,
    pub has_parent: bool,
    pub locally_sampled: bool,
}

/// b646：读取当前请求的 (trace_id, root_span_id)；后台任务/无请求作用域返回 None。
pub fn current_trace_ids() -> Option<(String, String)> {
    CURRENT_TRACE.try_with(|c| c.ids()).ok()
}

/// b650：读取当前请求的采样上下文（Exemplar 采集与 OTLP trace 采样共用同一判定）；
/// 后台任务/无请求作用域返回 None。
pub(crate) fn current_trace_sampling_context() -> Option<(String, String, bool, bool)> {
    CURRENT_TRACE.try_with(|c| c.sampling_context()).ok()
}

// 当前请求的链路采集器（task-local；后台任务/无请求上下文时不存在）
tokio::task_local! {
    pub static CURRENT_TRACE: Arc<TraceCollector>;
}

/// 阶段 span guard：drop 时自动按当前活动栈顶归属父 span 并落一条记录
pub struct SpanGuard {
    collector: Arc<TraceCollector>,
    span_id: String,
    parent_span_id: Option<String>,
    name: &'static str,
    kind: &'static str,
    start: Instant,
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        let mut state = self
            .collector
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pos) = state.active.iter().rposition(|id| id == &self.span_id) {
            state.active.remove(pos);
        }
        if state.spans.len() >= MAX_SPANS_PER_TRACE {
            return;
        }
        let start_offset_ms = self
            .start
            .saturating_duration_since(state.start_instant)
            .as_millis() as u64;
        let duration_ms = self.start.elapsed().as_millis() as u64;
        state.spans.push(TraceSpanRecord {
            span_id: self.span_id.clone(),
            parent_span_id: self.parent_span_id.clone(),
            name: self.name.to_string(),
            kind: self.kind.to_string(),
            start_offset_ms,
            duration_ms,
        });
    }
}

/// 记录一个中间件阶段 span；不在链路作用域内时返回 None（零副作用）。
pub fn stage(name: &'static str) -> Option<SpanGuard> {
    let collector = CURRENT_TRACE.try_with(Clone::clone).ok()?;
    Some(collector.begin_span(name, "middleware"))
}

/// 记录 handler 执行 span（由最内层 handler_stage_middleware 调用）。
pub fn handler_span() -> Option<SpanGuard> {
    let collector = CURRENT_TRACE.try_with(Clone::clone).ok()?;
    Some(collector.begin_span("handler", "handler"))
}

/// 最内层 handler 阶段中间件：仅负责给真实 handler 包一个 `handler` span。
pub async fn handler_stage_middleware(req: Request, next: Next) -> Response {
    let _trace_stage = handler_span();
    next.run(req).await
}

/// 给响应写入链路响应头（`X-Trace-Id` / `traceparent`）；非法头值静默跳过。
pub fn write_trace_headers(response: &mut Response, trace: &ResolvedTrace) {
    if let Ok(val) = HeaderValue::from_str(&trace.trace_id) {
        response.headers_mut().insert("X-Trace-Id", val);
    }
    let flags = if trace.sampled { "01" } else { "00" };
    if let Ok(val) = HeaderValue::from_str(&format!(
        "00-{}-{}-{}",
        trace.trace_id, trace.span_id, flags
    )) {
        response.headers_mut().insert("traceparent", val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_with_stages() -> TraceRecord {
        let collector = TraceCollector::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "req-1".to_string(),
            "1111111111111111".to_string(),
            "2026-12-19T00:00:00Z".to_string(),
            true,
            None,
        );
        {
            let _outer = collector.begin_span("timeout", "middleware");
            {
                let _inner = collector.begin_span("handler", "handler");
            }
            let _mid = collector.begin_span("permission", "middleware");
        }
        collector
            .finish("GET", "/system/user/list", 200, 12)
            .expect("sampled collector must produce record")
    }

    #[test]
    fn parse_traceparent_accepts_valid_and_rejects_malformed() {
        let ok = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .expect("valid traceparent");
        assert_eq!(ok.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ok.parent_span_id, "00f067aa0ba902b7");
        assert!(ok.sampled);

        for bad in [
            "",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-xyz-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
        ] {
            assert!(parse_traceparent(bad).is_none(), "must reject {bad:?}");
        }
        let unsampled =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00").unwrap();
        assert!(!unsampled.sampled);
    }

    #[test]
    fn resolve_trace_context_reuses_valid_or_generates_fresh() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let reused = resolve_trace_context(&headers);
        assert_eq!(reused.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(reused.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_ne!(reused.span_id, "00f067aa0ba902b7");
        assert_eq!(reused.span_id.len(), 16);
        assert!(reused.sampled);

        let generated = resolve_trace_context(&HeaderMap::new());
        assert_eq!(generated.trace_id.len(), 32);
        assert!(generated.trace_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(generated.span_id.len(), 16);
        assert!(generated.sampled);
        assert!(generated.parent_span_id.is_none());
    }

    #[test]
    fn collector_records_nested_spans_sorted_by_start_offset() {
        let record = collect_with_stages();
        assert_eq!(record.trace_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(record.request_id, "req-1");
        assert_eq!(record.status, 200);
        assert_eq!(record.spans.len(), 4, "root + 3 child spans");
        let root = &record.spans[0];
        assert_eq!(root.name, "http.request");
        assert_eq!(root.kind, "server");
        assert!(root.parent_span_id.is_none());
        assert_eq!(root.start_offset_ms, 0);
        let timeout = record
            .spans
            .iter()
            .find(|s| s.name == "timeout")
            .expect("timeout span");
        let permission = record
            .spans
            .iter()
            .find(|s| s.name == "permission")
            .expect("permission span");
        let handler = record
            .spans
            .iter()
            .find(|s| s.name == "handler")
            .expect("handler span");
        assert_eq!(
            timeout.parent_span_id.as_deref(),
            Some(root.span_id.as_str())
        );
        assert_eq!(
            permission.parent_span_id.as_deref(),
            Some(timeout.span_id.as_str())
        );
        assert_eq!(
            handler.parent_span_id.as_deref(),
            Some(timeout.span_id.as_str())
        );
        for pair in record.spans.windows(2) {
            assert!(
                pair[0].start_offset_ms <= pair[1].start_offset_ms,
                "spans must be sorted by startOffsetMs"
            );
        }
    }

    #[test]
    fn unsampled_collector_emits_no_record() {
        let collector = TraceCollector::new(
            "0123456789abcdef0123456789abcdef".to_string(),
            "req-2".to_string(),
            "2222222222222222".to_string(),
            "2026-12-19T00:00:00Z".to_string(),
            false,
            None,
        );
        assert!(!collector.sampled());
        assert!(collector.finish("GET", "/x", 200, 1).is_none());
    }

    #[test]
    fn bus_is_bounded_newest_first_and_findable_by_either_id() {
        let bus = TraceBus {
            inner: RwLock::new(Inner {
                capacity: 2,
                entries: VecDeque::new(),
            }),
        };
        for i in 0..3 {
            let trace_id = format!("{i:032x}");
            let collector = TraceCollector::new(
                trace_id.clone(),
                format!("req-{i}"),
                "1111111111111111".to_string(),
                "2026-12-19T00:00:00Z".to_string(),
                true,
                None,
            );
            let rec = collector.finish("GET", "/x", 200, i as u64).unwrap();
            bus.record(rec);
            assert_eq!(bus.len().min(2), bus.len());
        }
        assert_eq!(bus.len(), 2, "capacity enforced");
        let list = bus.list();
        assert_eq!(list[0].request_id, "req-2");
        assert_eq!(list[1].request_id, "req-1");
        assert_eq!(bus.find("req-2").unwrap().trace_id, format!("{:032x}", 2));
        assert!(
            bus.find(&format!("{:032X}", 1))
                .expect("trace-id lookup is case-insensitive")
                .request_id
                == "req-1"
        );
        assert!(bus.find("").is_none());
        assert_eq!(bus.clear(), 2);
        assert!(bus.is_empty());
    }

    #[test]
    fn stage_outside_request_scope_is_noop() {
        assert!(stage("auth").is_none());
        assert!(handler_span().is_none());
    }
}
