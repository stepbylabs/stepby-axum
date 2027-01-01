// stepby-axum/src/observability/metrics.rs
//! 轻量 Prometheus 文本格式指标（零外部依赖）
//!
//! 由于后端已有 /metrics 端点（health.rs）暴露进程级指标，本模块补充 **HTTP 业务指标**：
//! - `stepby_http_requests_total{method,status,path}`（counter）
//! - `stepby_http_request_duration_seconds_bucket/sum/count`（histogram）
//!
//! 存储为进程内 `RwLock<HashMap>`，通过全局静态 `OnceLock<Arc<MetricsRegistry>>` 共享。
//! 由 `observability::monitoring_middleware` 在每个请求上记录，
//! 并在 `/metrics` handler 中与健康检查指标合并输出，Prometheus 可直接抓取。
//!
//! 正确性说明：bucket 采用 `value <= le` 的累计计数语义，`+Inf` 桶为总观测数，
//! 符合 Prometheus 直方图约定（可被 rate/histogram_quantile 消费）。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::common::tenant::{TenantGateChannel, TenantGateDecision, TenantGateReason};

/// 直方图采样桶边界（秒）。默认 `[5ms,10,25,50,100,250,500,1000ms]`。
pub const DURATION_BUCKETS_S: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0];

/// R6-Q：AI 请求（含上游 LLM 调用）耗时直方图桶。全局 DURATION_BUCKETS_S 上限 1s，
/// 对 LLM 推理（常 2–30s）会把几乎所有样本堆进 `+Inf`，无法分辨慢在哪一档；
/// 这里按秒级到分钟级重新分桶。
const AI_DURATION_BUCKETS_S: &[f64] = &[0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0];

/// Web Vitals 直方图采样桶边界（秒）。边界对齐 perf-budget.json 运行时预算：
/// FCP ≤ 1.8s、LCP ≤ 2.5s（prometheus histogram_quantile(0.95) 可直接与预算比对）。
pub const VITAL_BUCKETS_S: &[f64] = &[0.1, 0.25, 0.5, 1.0, 1.8, 2.5, 4.0, 8.0];

/// 定时任务耗时直方图采样桶边界（秒，G-09）。
/// 任务耗时量级远大于 HTTP 请求（内置任务普遍 10ms~数分钟），独立桶边界：
/// [100ms, 250ms, 500ms, 1s, 5s, 30s, 60s, 300s]。
pub const JOB_DURATION_BUCKETS_S: &[f64] = &[0.1, 0.25, 0.5, 1.0, 5.0, 30.0, 60.0, 300.0];

/// 时间型 vitals 白名单（CLS 是无量纲分数，走 gauge 单独承载）
pub const VITAL_TIME_NAMES: &[&str] = &["LCP", "FCP", "INP", "TTFB"];
/// 设备类型分桶白名单（FCP-011，与前端 frontendErrorReporter.detectDeviceType 对齐）
pub const VITAL_DEVICES: &[&str] = &["mobile", "tablet", "desktop", "unknown"];

/// 标签组（method + status + path）
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LabelSet {
    method: String,
    status: String,
    path: String,
}

/// 某标签组的直方图累计数据
struct DurationSeries {
    count: u64,
    sum_secs: f64,
    /// 长度 = BUCKET_COUNT，`buckets[i]` = 观测值 <= `bounds[i]` 的条数
    buckets: Vec<u64>,
}
impl Default for DurationSeries {
    fn default() -> Self {
        Self {
            count: 0,
            sum_secs: 0.0,
            buckets: vec![0; DURATION_BUCKETS_S.len()],
        }
    }
}

/// b650：OTLP Exemplar 快照条目（某个指标+标签序列最近一次可导出请求的 trace 关联）。
///
/// 只在 OTLP metrics 导出启用且当前请求 trace 通过采样时写入；`value` 语义由调用方决定：
/// counter 固定为本次增量 1.0，histogram 为本次耗时秒数（OTLP Exemplar.asDouble）。
#[derive(Debug, Clone)]
pub(crate) struct MetricExemplar {
    pub(crate) trace_id: String,
    pub(crate) span_id: String,
    pub(crate) value: f64,
    pub(crate) time_unix_nano: u64,
}

/// Exemplar 有界容量（每个指标+标签序列一条，超出淘汰最旧一条）
const EXEMPLAR_MAX_ENTRIES: usize = 1024;

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

/// b659：通知渠道健康状态（按通道类型聚合；不保存收件人/渠道编码，避免 PII 与基数膨胀）
#[derive(Debug, Clone, Copy)]
struct NotifyChannelState {
    healthy: bool,
    consecutive_failures: u64,
}

/// b659：通知渠道类型固定枚举（与 sys_msg_channel.channel_type 及 webhook 对齐）。
/// 未知/异常输入统一归入 `other`，保证 Prometheus 标签基数有界且不泄露业务值。
pub const NOTIFY_CHANNEL_TYPES: [&str; 7] = [
    "email",
    "sms",
    "site",
    "wecom_robot",
    "dingtalk_robot",
    "webhook",
    "other",
];

fn normalize_notify_channel_type(raw: &str) -> &'static str {
    if raw.eq_ignore_ascii_case("email") {
        "email"
    } else if raw.eq_ignore_ascii_case("sms") {
        "sms"
    } else if raw.eq_ignore_ascii_case("site") {
        "site"
    } else if raw.eq_ignore_ascii_case("wecom_robot") {
        "wecom_robot"
    } else if raw.eq_ignore_ascii_case("dingtalk_robot") {
        "dingtalk_robot"
    } else if raw.eq_ignore_ascii_case("webhook") {
        "webhook"
    } else {
        "other"
    }
}

/// b662：Alertmanager 入站 webhook 结局归一为固定枚举（无 receiver/指纹/告警名标签）。
fn normalize_alertmanager_outcome(raw: &str) -> &'static str {
    match raw {
        "accepted" => "accepted",
        "sent" => "sent",
        "duplicate" => "duplicate",
        "ignored" => "ignored",
        "queued" => "queued",
        "send_failed" => "send_failed",
        "rejected" => "rejected",
        "store_error" => "store_error",
        "misconfigured" => "misconfigured",
        _ => "other",
    }
}

/// 指标注册表
pub struct MetricsRegistry {
    counters: RwLock<HashMap<LabelSet, u64>>,
    durations: RwLock<HashMap<LabelSet, DurationSeries>>,
    total_requests: AtomicU64,
    /// v5-D7：SSO 事件计数（event, outcome）→ 次数（token_issued/token_refreshed/
    /// token_revoked/authorize/logout × ok/各错误码）
    sso_counters: RwLock<HashMap<(String, String), u64>>,
    /// FCP-010：Web Vitals 时间型指标直方图（name ∈ LCP/FCP/INP/TTFB，device ∈ 分桶）
    vitals: RwLock<HashMap<(String, String), VitalSeries>>,
    /// FCP-010：CLS 最新累计值（无量纲分数；会话语义 = "当前页面累计偏移"，gauge 承载）
    cls_gauges: RwLock<HashMap<String, f64>>,
    /// AK 开放 API 请求计数（path, outcome）→ 次数。
    /// outcome：`ok` 或验签失败原因（invalid_signature/timestamp_out_of_window/
    /// nonce_reused/ak_not_found/ak_revoked/expired/owner_disabled/store_unavailable），
    /// 由 `ak_sign` 中间件每请求记录一次。
    ak_counters: RwLock<HashMap<(String, String), u64>>,
    /// AK 开放 API 验签失败计数（reason → 次数；outcome != "ok" 时累计）
    ak_failures: RwLock<HashMap<String, u64>>,
    /// AK 开放 API 耗时直方图（path → 系列，桶边界复用 DURATION_BUCKETS_S）
    ak_durations: RwLock<HashMap<String, DurationSeries>>,
    /// R6-Q：AI 助手请求计数（endpoint, outcome）→ 次数（固定枚举，避免租户/用户高基数）
    ai_counters: RwLock<HashMap<(String, String), u64>>,
    /// R6-Q：AI token 计数（kind ∈ prompt/completion/total/estimated）→ token 数
    ai_tokens: RwLock<HashMap<String, u64>>,
    /// R6-Q：AI 请求耗时直方图（endpoint → 系列，桶边界用 AI_DURATION_BUCKETS_S 秒级分桶）
    ai_durations: RwLock<HashMap<String, DurationSeries>>,
    /// 批七十四 B6：凭据校验计数（algorithm, outcome）→ 次数。
    /// algorithm：`argon2id` / `md5-legacy` / `unknown`（空哈希或哈希串不可解析）；
    /// outcome：`ok` / `mismatch` / `empty_hash` / `malformed_hash`。
    credential_counters: RwLock<HashMap<(String, String), u64>>,
    /// 批七十四 B6：凭据校验耗时直方图（algorithm → 系列，桶边界复用 DURATION_BUCKETS_S）。
    /// 存在的理由：Argon2 的 m/t/p 是**有意的** CPU 成本，参数或依赖一漂移就会悄悄改变
    /// 登录延迟；没有观测面时只能等用户报"登录变慢"（B6 的"可观测"半边）。
    credential_durations: RwLock<HashMap<String, DurationSeries>>,
    /// G-09：定时任务执行计数（job_name, status）→ 次数。
    /// status："0"=成功 / "1"=失败（与 sys_job_log.status 口径一致）。
    job_counters: RwLock<HashMap<(String, String), u64>>,
    /// G-09：定时任务耗时直方图（job_name → 系列，桶边界 JOB_DURATION_BUCKETS_S）
    job_durations: RwLock<HashMap<String, JobDurationSeries>>,
    /// b72（AGENTS #4 组件级指标）：出站依赖 / 后台任务计数（component,outcome）→ 次数。
    /// outcome：`ok` / `error` / `timeout` / `panic` / `rejected`（背压或闸门拒绝）
    outbound_counters: RwLock<HashMap<(String, String), u64>>,
    /// b646：OTLP 导出批次计数（signal, outcome）→ 次数。
    /// signal：`traces` / `metrics` / `logs`；outcome：`ok` / `error` / `dropped` / `sampled_out`。
    /// 与 `outbound_counters` 分开：导出器自身成败不能让业务出站故障率失真。
    otlp_exports: RwLock<HashMap<(String, String), u64>>,
    /// b650：OTLP Exemplar 快照（key = 指标名 + 排序后标签键；有界，仅启用 OTLP metrics 时写入）
    exemplars: Mutex<HashMap<String, MetricExemplar>>,
    /// b72：出站依赖 / 后台任务耗时直方图（component → 系列）
    outbound_durations: RwLock<HashMap<String, OutboundDurationSeries>>,
    /// b147：操作录制链路事件计数（phase, outcome）→ 次数。
    ///
    /// phase：`capture`（中间件把一次请求记进录制）/ `preview`（预检）/ `replay`（真执行）；
    /// outcome：采集侧 `recorded|not_mutating|excluded|bad_path|full|error`，
    /// 执行侧 `success|failed|partial`。
    ///
    /// 为什么不复用 `outbound_counters`：那一族的语义是"出站依赖的健康度"，
    /// 把"这次请求因为路径在排除清单里所以没录"记进去，会让出站故障率出现
    /// 与自己无关的噪声（AGENTS B.4「口径失真比缺指标更糟」）。
    recording_counters: RwLock<HashMap<(String, String), u64>>,
    /// b657：租户运行时门禁判定计数（channel, decision, reason）→ 次数。
    ///
    /// 三个维度都来自 `common::tenant` 的固定枚举（类型层面禁止租户 id/用户名/
    /// 错误原文进入标签），与 `outbound_counters` 分开：门禁跳过是**业务保护**，
    /// 不是出站依赖故障，混入会让 `stepby_outbound_requests_total` 的故障率失真。
    tenant_gate_counters: RwLock<HashMap<(&'static str, &'static str, &'static str), u64>>,
    /// b659：通知渠道投递结局（channel_type, outcome）→ 次数。
    ///
    /// `channel_type` 经固定白名单归一（未知值落入 `other`），绝不使用渠道编码/收件人/
    /// 错误原文作标签；`outcome` 只有 `ok` / `failed`。与 `outbound_counters` 分开：
    /// 出站族衡量外部依赖，本族衡量业务侧"通知渠道是否送达"（含配置/收件人校验失败）。
    notify_deliveries: RwLock<HashMap<(&'static str, &'static str), u64>>,
    /// b659：通知渠道最近一次投递健康状态与连续失败次数（按 channel_type 聚合）。
    notify_health: RwLock<HashMap<&'static str, NotifyChannelState>>,
    /// b659：通知渠道进入死信/重试耗尽的终态失败计数（channel_type）。
    notify_dead_letters: RwLock<HashMap<&'static str, u64>>,
    /// b662：Alertmanager 入站 webhook 结局计数（outcome 固定枚举，无 receiver/指纹标签）。
    alertmanager_events: RwLock<HashMap<&'static str, u64>>,
    /// 告警指标源：最近 5xx 响应时间戳环形缓冲（真实记录点 =
    /// [`MetricsRegistry::record`]，由 monitoring_middleware 每请求调用）。
    ///
    /// 累计 counter（`counters`）无法回答"最近 N 分钟"窗口问题，故单独维护
    /// 有界时间戳队列：`count_recent_5xx` 按窗口过滤计数。进程内口径
    /// （重启清零、多实例各自统计），与 Prometheus 抓取口径互补不冲突。
    recent_5xx: Mutex<VecDeque<std::time::Instant>>,
    /// b648：通用最近事件时间戳环形缓冲（告警指标源）。
    ///
    /// 键必须是编译期常量（`&'static str`），因此不存在按请求路径/用户拼接导致 Map 无界增长的
    /// 风险。当前键：`otlp_export_error` / `otlp_export_dropped` / `https_rejected` /
    /// `backup_failure_unlogged` / `notify_channel_failed` / `notify_channel_dead_letter`，
    /// 分别服务告警指标 `otlp_export_errors_5m` / `otlp_export_dropped_5m` / `https_rejected_5m` /
    /// `backup_failed_24h` / `notify_failed_5m` / `notify_dead_letter_5m` 的进程内窗口计数。
    recent_events: Mutex<HashMap<&'static str, VecDeque<std::time::Instant>>>,
    /// b648：HTTPS 强约束拒绝累计次数（Prometheus `stepby_https_rejections_total`）。
    https_rejections_total: AtomicU64,
}

/// b648：最近事件键（跨模块共用的单一事实源，避免告警采集与埋点各写一份字面量）
pub const RECENT_EVENT_OTLP_ERROR: &str = "otlp_export_error";
pub const RECENT_EVENT_OTLP_DROPPED: &str = "otlp_export_dropped";
pub const RECENT_EVENT_HTTPS_REJECTED: &str = "https_rejected";
/// 未落 `sys_backup_log` 失败行的备份前置失败（如磁盘余量闸/路径校验/数据库类型解析失败）。
pub const RECENT_EVENT_BACKUP_FAILURE_UNLOGGED: &str = "backup_failure_unlogged";
/// b667：通知渠道投递失败（`record_notify_channel_delivery(_, false)`）最近事件键，
/// 服务告警指标 `notify_failed_5m`（覆盖 SMTP/SMS/IM/WebHook 等全部通知渠道）。
pub const RECENT_EVENT_NOTIFY_FAILED: &str = "notify_channel_failed";
/// b667：通知渠道进入死信/重试耗尽终态（`record_notify_channel_dead_letter`）最近事件键，
/// 服务告警指标 `notify_dead_letter_5m`（"自动重试 → 死信 → 告警"闭环的指标源）。
pub const RECENT_EVENT_NOTIFY_DEAD_LETTER: &str = "notify_channel_dead_letter";

/// 5xx 环形缓冲容量上限（超出丢弃最旧记录）：
/// 极端场景（5 分钟内 >4096 个 5xx）下告警已必然触发，无需无限累积。
const RECENT_5XX_MAX_ENTRIES: usize = 4096;
/// b648：每个事件键的近期时间戳容量上限（与 5xx 缓冲同口径）。
const RECENT_EVENT_MAX_ENTRIES: usize = 4096;

/// Web Vitals 直方图系列（桶边界与 DurationSeries 不同，独立类型避免长度耦合）
struct VitalSeries {
    count: u64,
    sum_secs: f64,
    buckets: Vec<u64>,
}

impl VitalSeries {
    fn new() -> Self {
        Self {
            count: 0,
            sum_secs: 0.0,
            buckets: vec![0; VITAL_BUCKETS_S.len()],
        }
    }
}

/// G-09：定时任务耗时直方图系列（桶边界 JOB_DURATION_BUCKETS_S，与 HTTP/vitals 独立）
struct JobDurationSeries {
    count: u64,
    sum_secs: f64,
    buckets: Vec<u64>,
}

/// b72：出站依赖 / 后台任务耗时直方图系列。
///
/// 复用 [`JOB_DURATION_BUCKETS_S`]（0.1s~300s）而非 HTTP 的 5ms~1s 桶：
/// SMTP/S3/LLM 推理这类调用天然在秒级~分钟级，用 HTTP 桶会把全部样本挤进 `+Inf`，
/// 直方图失去区分度（"有指标"不等于"指标可用"）。
type OutboundDurationSeries = JobDurationSeries;

impl JobDurationSeries {
    fn new() -> Self {
        Self {
            count: 0,
            sum_secs: 0.0,
            buckets: vec![0; JOB_DURATION_BUCKETS_S.len()],
        }
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self {
            counters: RwLock::new(HashMap::new()),
            durations: RwLock::new(HashMap::new()),
            total_requests: AtomicU64::new(0),
            sso_counters: RwLock::new(HashMap::new()),
            vitals: RwLock::new(HashMap::new()),
            cls_gauges: RwLock::new(HashMap::new()),
            ak_counters: RwLock::new(HashMap::new()),
            ak_failures: RwLock::new(HashMap::new()),
            ak_durations: RwLock::new(HashMap::new()),
            ai_counters: RwLock::new(HashMap::new()),
            ai_tokens: RwLock::new(HashMap::new()),
            ai_durations: RwLock::new(HashMap::new()),
            credential_counters: RwLock::new(HashMap::new()),
            credential_durations: RwLock::new(HashMap::new()),
            job_counters: RwLock::new(HashMap::new()),
            job_durations: RwLock::new(HashMap::new()),
            outbound_counters: RwLock::new(HashMap::new()),
            otlp_exports: RwLock::new(HashMap::new()),
            exemplars: Mutex::new(HashMap::new()),
            recording_counters: RwLock::new(HashMap::new()),
            tenant_gate_counters: RwLock::new(HashMap::new()),
            notify_deliveries: RwLock::new(HashMap::new()),
            notify_health: RwLock::new(HashMap::new()),
            notify_dead_letters: RwLock::new(HashMap::new()),
            alertmanager_events: RwLock::new(HashMap::new()),
            outbound_durations: RwLock::new(HashMap::new()),
            recent_5xx: Mutex::new(VecDeque::new()),
            recent_events: Mutex::new(HashMap::new()),
            https_rejections_total: AtomicU64::new(0),
        }
    }
}

/// 全局共享实例
static GLOBAL: OnceLock<Arc<MetricsRegistry>> = OnceLock::new();

/// b72：出站遥测的 **RAII 守卫**，用于有多个 `?` 提前返回的出站函数（LLM 推理 / IdP 令牌交换）。
///
/// 为什么用它而不是在每个出口写一次 `record_outbound`：这类函数常有 5~6 条失败出口
/// （未配置 / 发送失败 / 非 2xx / 解析失败 / 字段缺失），逐出口埋点**必然漏**且新增分支不会提醒；
/// 守卫在 `Drop` 时按"是否显式 `succeeded()`"定性，保证任何路径都计数一次。
///
/// 用法（伪码，非可编译示例）：
/// ```text
/// let mut tel = OutboundGuard::start("ai");
/// …? ;
/// tel.succeeded();
/// Ok(value)
/// ```
pub struct OutboundGuard {
    component: &'static str,
    started: std::time::Instant,
    ok: bool,
}

impl OutboundGuard {
    pub fn start(component: &'static str) -> Self {
        Self {
            component,
            started: std::time::Instant::now(),
            ok: false,
        }
    }

    /// 标记本次出站**成功**（不调用则按 `error` 记录）
    pub fn succeeded(&mut self) {
        self.ok = true;
    }
}

impl Drop for OutboundGuard {
    fn drop(&mut self) {
        MetricsRegistry::global().record_outbound(
            self.component,
            if self.ok { "ok" } else { "error" },
            self.started.elapsed().as_secs_f64(),
        );
    }
}

impl MetricsRegistry {
    /// 获取全局共享实例
    pub fn global() -> Arc<Self> {
        GLOBAL
            .get_or_init(|| Arc::new(MetricsRegistry::default()))
            .clone()
    }

    /// 记录一次请求
    pub fn record(&self, method: &str, status: u16, path: &str, duration_secs: f64) {
        self.record_with_trace(method, status, path, duration_secs, None);
    }

    /// b650：记录一次请求并可携带请求采样上下文快照（由 `monitoring_middleware` 从响应 extensions 读取）。
    /// `trace` 为 `None` 时回退到当前 task-local `CURRENT_TRACE`（直接调用/集成测试作用域内仍可采集）。
    pub(crate) fn record_with_trace(
        &self,
        method: &str,
        status: u16,
        path: &str,
        duration_secs: f64,
        trace: Option<&crate::observability::trace::TraceSamplingSnapshot>,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        // b650：在请求 trace 作用域内且导出与采样都允许时，为 HTTP counter/histogram 采集 Exemplar。
        // OTLP 关闭时 exemplar_trace_ids 只做一次原子位图判断即返回，不产生额外锁/克隆开销。
        let exemplar_ids = crate::observability::otlp::exemplar_trace_ids(status, trace);
        let key = LabelSet {
            method: method.to_string(),
            status: status.to_string(),
            path: path.to_string(),
        };
        // counter
        let mut counters = match self.counters.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters.entry(key.clone()).or_insert(0) += 1;
        drop(counters);

        // 5xx 窗口缓冲（告警指标源 http_5xx_5m）：真实响应状态 >= 500 时登记时间戳。
        // 锁持有时间极短（push/pop，不跨 await），中毒时恢复 Guard 防连锁 panic。
        if status >= 500 {
            let mut ring = match self.recent_5xx.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if ring.len() >= RECENT_5XX_MAX_ENTRIES {
                ring.pop_front();
            }
            ring.push_back(std::time::Instant::now());
        }

        // histogram
        let mut durations = match self.durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations.entry(key).or_default();
        series.count += 1;
        series.sum_secs += duration_secs;
        for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
            if duration_secs <= *bound {
                series.buckets[i] += 1;
            }
        }
        drop(durations);

        if let Some((trace_id, span_id)) = exemplar_ids {
            let labels = vec![
                ("method".to_string(), method.to_string()),
                ("status".to_string(), status.to_string()),
                ("path".to_string(), path.to_string()),
            ];
            let now = now_unix_nanos();
            self.record_exemplar(
                "stepby_http_requests_total",
                &labels,
                &trace_id,
                &span_id,
                1.0,
                now,
            );
            self.record_exemplar(
                "stepby_http_request_duration_seconds",
                &labels,
                &trace_id,
                &span_id,
                duration_secs,
                now,
            );
        }
    }

    /// b650：写入一条指标 Exemplar（同指标+标签序列后写覆盖前写；容量满淘汰最旧一条）。
    pub(crate) fn record_exemplar(
        &self,
        metric_name: &str,
        labels: &[(String, String)],
        trace_id: &str,
        span_id: &str,
        value: f64,
        time_unix_nano: u64,
    ) {
        if !value.is_finite() {
            return;
        }
        let key = crate::observability::otlp::exemplar_key(metric_name, labels);
        let mut map = match self.exemplars.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !map.contains_key(&key)
            && map.len() >= EXEMPLAR_MAX_ENTRIES
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, e)| e.time_unix_nano)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(
            key,
            MetricExemplar {
                trace_id: trace_id.to_string(),
                span_id: span_id.to_string(),
                value,
                time_unix_nano,
            },
        );
    }

    /// b650：获取 Exemplar 快照（供 OTLP metrics 组装；克隆量受 EXEMPLAR_MAX_ENTRIES 限定）。
    pub(crate) fn exemplar_snapshot(&self) -> HashMap<String, MetricExemplar> {
        match self.exemplars.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// 累计请求总数（无标签）
    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    /// 最近 `window` 时间窗内的 5xx 响应计数（告警指标 http_5xx_5m 的数据源）。
    ///
    /// 顺带清理窗口外过期记录（惰性收缩，避免长尾低流量场景内存滞留）。
    pub fn count_recent_5xx(&self, window: std::time::Duration) -> u64 {
        let mut ring = match self.recent_5xx.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        while let Some(front) = ring.front() {
            if front.elapsed() > window {
                ring.pop_front();
            } else {
                break;
            }
        }
        ring.len() as u64
    }

    /// b648：登记一次近期事件（告警窗口指标源；键必须为静态常量）。
    pub fn record_recent_event(&self, key: &'static str) {
        let mut events = match self.recent_events.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let ring = events.entry(key).or_default();
        if ring.len() >= RECENT_EVENT_MAX_ENTRIES {
            ring.pop_front();
        }
        ring.push_back(std::time::Instant::now());
    }

    /// b648：最近 `window` 时间窗内指定事件的次数（惰性清理过期记录）。
    pub fn count_recent_event(&self, key: &str, window: std::time::Duration) -> u64 {
        let mut events = match self.recent_events.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let Some(ring) = events.get_mut(key) else {
            return 0;
        };
        while let Some(front) = ring.front() {
            if front.elapsed() > window {
                ring.pop_front();
            } else {
                break;
            }
        }
        ring.len() as u64
    }

    /// b648：记录一次入站 HTTPS 强约束拒绝（累计 + 近期窗口双写，供 Prometheus 与告警指标消费）。
    pub fn record_https_rejection(&self) {
        self.https_rejections_total.fetch_add(1, Ordering::Relaxed);
        self.record_recent_event(RECENT_EVENT_HTTPS_REJECTED);
    }

    /// b648：HTTPS 强约束拒绝累计次数（供契约测试与诊断读取）。
    pub fn https_rejections_total(&self) -> u64 {
        self.https_rejections_total.load(Ordering::Relaxed)
    }

    /// v5-D7：记录一次 SSO 事件计数（event/outcome 标签组）
    ///
    /// event：`token_issued`（授权码兑换）/`token_refreshed`（RT 轮换）/
    /// `token_revoked`（RFC 7009）/`authorize`（授权端点判定）/`logout`（end_session）
    /// outcome：`ok` 或 OIDC 错误码（invalid_grant/invalid_client/login_required/...）
    pub fn record_sso_event(&self, event: &str, outcome: &str) {
        let mut counters = match self.sso_counters.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters
            .entry((event.to_string(), outcome.to_string()))
            .or_insert(0) += 1;
    }

    /// FCP-010：记录一次时间型 Web Vitals 观测（value 单位**秒**）。
    ///
    /// name 仅接受 LCP/FCP/INP/TTFB（白名单外忽略，防标签基数膨胀）；
    /// device 仅接受 mobile/tablet/desktop（未知设备归入 unknown 分桶）。
    /// 值域防御：非有限值或 <=0 忽略；>60s 记为 60s（防离群值撑爆存储）。
    pub fn record_frontend_vital(&self, name: &str, device: &str, value_secs: f64) {
        if !VITAL_TIME_NAMES.contains(&name) || !value_secs.is_finite() || value_secs <= 0.0 {
            return;
        }
        let device = if VITAL_DEVICES.contains(&device) {
            device
        } else {
            "unknown"
        };
        let clamped = value_secs.min(60.0);
        let mut vitals = match self.vitals.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = vitals
            .entry((name.to_string(), device.to_string()))
            .or_insert_with(VitalSeries::new);
        series.count += 1;
        series.sum_secs += clamped;
        for (i, bound) in VITAL_BUCKETS_S.iter().enumerate() {
            if clamped <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// FCP-010：更新 CLS 最新累计值（无量纲；按设备分桶取最新值）。
    pub fn set_frontend_cls(&self, device: &str, value: f64) {
        if !value.is_finite() || value < 0.0 {
            return;
        }
        let device = if VITAL_DEVICES.contains(&device) {
            device
        } else {
            "unknown"
        };
        let mut gauges = match self.cls_gauges.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        gauges.insert(device.to_string(), value.min(100.0));
    }

    /// 凭据校验指标（批七十四 B6）：`utils::password` 每次校验记录一次。
    ///
    /// - 计数：`stepby_credential_verify_total{algorithm,outcome}`
    /// - 耗时：`stepby_credential_verify_duration_seconds{algorithm}`
    ///
    /// 为什么值得单独一族（而不是只靠 `/auth/login` 的 HTTP 直方图）：HTTP 桶把"查库 +
    /// 限流 + Argon2"混在一个耗时里，**Argon2 参数漂移看不出来**（登录 120ms→300ms 会被
    /// 当成"数据库慢了"）。这一族只包校验本身，`{algorithm}` 还能看见存量旧 MD5 哈希的
    /// 残余占比（升级进度）。
    pub fn record_credential_verify(&self, algorithm: &str, outcome: &str, duration_secs: f64) {
        {
            let mut counters = match self.credential_counters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters
                .entry((algorithm.to_string(), outcome.to_string()))
                .or_insert(0) += 1;
        }
        let mut durations = match self.credential_durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations.entry(algorithm.to_string()).or_default();
        series.count += 1;
        series.sum_secs += duration_secs;
        for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
            if duration_secs <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// 渲染凭据校验指标（Prometheus 文本格式）
    fn render_credential_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.credential_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let durations = match self.credential_durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_credential_verify_total 凭据校验次数（algorithm,outcome）\n");
        s.push_str("# TYPE stepby_credential_verify_total counter\n");
        let mut keys: Vec<(&(String, String), u64)> =
            counters.iter().map(|(k, v)| (k, *v)).collect();
        keys.sort();
        for ((algorithm, outcome), c) in &keys {
            s.push_str(&format!(
                "stepby_credential_verify_total{{algorithm=\"{}\",outcome=\"{}\"}} {}\n",
                escape_label(algorithm),
                escape_label(outcome),
                c
            ));
        }
        s.push_str("# HELP stepby_credential_verify_duration_seconds 凭据校验耗时分布（秒）\n");
        s.push_str("# TYPE stepby_credential_verify_duration_seconds histogram\n");
        let mut algos: Vec<&String> = durations.keys().collect();
        algos.sort();
        for algorithm in &algos {
            if let Some(series) = durations.get(*algorithm) {
                for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_credential_verify_duration_seconds_bucket{{algorithm=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(algorithm),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_credential_verify_duration_seconds_bucket{{algorithm=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(algorithm),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_credential_verify_duration_seconds_sum{{algorithm=\"{}\"}} {}\n",
                    escape_label(algorithm),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_credential_verify_duration_seconds_count{{algorithm=\"{}\"}} {}\n",
                    escape_label(algorithm),
                    series.count
                ));
            }
        }
        s
    }

    /// b657：记录一次租户运行时门禁判定（脱敏固定枚举标签）。
    ///
    /// 与 `record_recording` 同族（独立计数族，不并入出站健康度）。标签值全部来自
    /// `TenantGateChannel/Decision/Reason::as_str` 的编译期常量，天然不含租户 id、
    /// 用户名、URL 或错误原文；渲染按元组排序，输出稳定。
    pub fn record_tenant_runtime_gate(
        &self,
        channel: TenantGateChannel,
        decision: TenantGateDecision,
        reason: TenantGateReason,
    ) {
        let mut counters = match self.tenant_gate_counters.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters
            .entry((channel.as_str(), decision.as_str(), reason.as_str()))
            .or_insert(0) += 1;
    }

    /// b657：读取某个固定标签组合的累计值（测试与运维诊断用；标签为枚举，无基数面）。
    pub fn tenant_gate_count(
        &self,
        channel: TenantGateChannel,
        decision: TenantGateDecision,
        reason: TenantGateReason,
    ) -> u64 {
        let counters = match self.tenant_gate_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        counters
            .get(&(channel.as_str(), decision.as_str(), reason.as_str()))
            .copied()
            .unwrap_or(0)
    }

    /// b657：渲染租户运行时门禁判定指标（Prometheus 文本格式）。
    fn render_tenant_gate_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.tenant_gate_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str(
            "# HELP stepby_tenant_runtime_gate_decisions_total 租户运行时门禁判定次数（channel,decision,reason；脱敏固定枚举）\n",
        );
        s.push_str("# TYPE stepby_tenant_runtime_gate_decisions_total counter\n");
        let mut keys: Vec<&(&'static str, &'static str, &'static str)> = counters.keys().collect();
        keys.sort();
        for key in keys {
            if let Some(c) = counters.get(key) {
                s.push_str(&format!(
                    "stepby_tenant_runtime_gate_decisions_total{{channel=\"{}\",decision=\"{}\",reason=\"{}\"}} {}\n",
                    escape_label(key.0),
                    escape_label(key.1),
                    escape_label(key.2),
                    c
                ));
            }
        }
        s
    }

    /// b659：记录一次通知渠道投递结局并更新健康状态/连续失败次数。
    ///
    /// - `email` 统一在 `MailerService::send` 记录（覆盖消息中心、通知公告、报表订阅、告警邮件）；
    /// - 其余消息渠道在 `SysMsgService::dispatch` 记录；WebHook 在 `record_webhook_outcome` 记录。
    ///
    /// b667：失败结局同时写入近期事件窗口（[`RECENT_EVENT_NOTIFY_FAILED`]），
    /// 供站内告警指标 `notify_failed_5m` 的 5 分钟窗口计数消费——埋点在本方法单点完成，
    /// 所有调用方（SMTP/短信/IM/WebHook）自动覆盖，不需要各自记得再记一次。
    pub fn record_notify_channel_delivery(&self, channel_type: &str, ok: bool) {
        let channel = normalize_notify_channel_type(channel_type);
        let outcome = if ok { "ok" } else { "failed" };
        {
            let mut counters = match self.notify_deliveries.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters.entry((channel, outcome)).or_insert(0) += 1;
        }
        {
            let mut health = match self.notify_health.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let state = health.entry(channel).or_insert(NotifyChannelState {
                healthy: true,
                consecutive_failures: 0,
            });
            state.healthy = ok;
            if ok {
                state.consecutive_failures = 0;
            } else {
                state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            }
        }
        if !ok {
            self.record_recent_event(RECENT_EVENT_NOTIFY_FAILED);
        }
    }

    /// b659：记录通知渠道进入死信/重试耗尽的终态失败（WebHook 死信、消息重试达上限）。
    ///
    /// b667：同时写入近期事件窗口（[`RECENT_EVENT_NOTIFY_DEAD_LETTER`]），
    /// 供站内告警指标 `notify_dead_letter_5m` 消费。
    pub fn record_notify_channel_dead_letter(&self, channel_type: &str) {
        let channel = normalize_notify_channel_type(channel_type);
        {
            let mut counters = match self.notify_dead_letters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters.entry(channel).or_insert(0) += 1;
        }
        self.record_recent_event(RECENT_EVENT_NOTIFY_DEAD_LETTER);
    }

    /// b659：测试/诊断读取某渠道类型累计投递次数（固定枚举键，无基数风险）。
    pub fn notify_channel_delivery_count(&self, channel_type: &str, outcome: &str) -> u64 {
        let channel = normalize_notify_channel_type(channel_type);
        let outcome: &'static str = if outcome == "ok" { "ok" } else { "failed" };
        let counters = match self.notify_deliveries.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        counters.get(&(channel, outcome)).copied().unwrap_or(0)
    }

    /// b659：测试/诊断读取某渠道类型连续失败次数。
    pub fn notify_channel_consecutive_failures(&self, channel_type: &str) -> u64 {
        let channel = normalize_notify_channel_type(channel_type);
        let health = match self.notify_health.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        health
            .get(channel)
            .map(|s| s.consecutive_failures)
            .unwrap_or(0)
    }

    /// b667：全部通知渠道中的最大连续失败次数（任一渠道成功只归零该渠道；无记录时为 0）。
    /// 服务站内告警指标 `notify_consecutive_failures`（"是否有渠道在持续失败"）。
    pub fn notify_channel_max_consecutive_failures(&self) -> u64 {
        let health = match self.notify_health.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        health
            .values()
            .map(|s| s.consecutive_failures)
            .max()
            .unwrap_or(0)
    }

    /// b659：测试/诊断读取某渠道类型累计死信/终态失败次数。
    pub fn notify_channel_dead_letter_count(&self, channel_type: &str) -> u64 {
        let channel = normalize_notify_channel_type(channel_type);
        let counters = match self.notify_dead_letters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        counters.get(channel).copied().unwrap_or(0)
    }

    /// b659：渲染通知渠道健康与失败告警指标（固定枚举标签 + 有界基数）。
    fn render_notify_channel_prometheus(&self) -> String {
        let mut s = String::new();
        s.push_str(
            "# HELP stepby_notify_channel_deliveries_total 通知渠道投递结局次数（channel_type,outcome；固定枚举，无收件人/渠道编码标签）\n",
        );
        s.push_str("# TYPE stepby_notify_channel_deliveries_total counter\n");
        let deliveries = match self.notify_deliveries.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut keys: Vec<&(&'static str, &'static str)> = deliveries.keys().collect();
        keys.sort();
        for key in keys {
            if let Some(count) = deliveries.get(key) {
                s.push_str(&format!(
                    "stepby_notify_channel_deliveries_total{{channel_type=\"{}\",outcome=\"{}\"}} {}\n",
                    escape_label(key.0),
                    escape_label(key.1),
                    count
                ));
            }
        }

        s.push_str(
            "# HELP stepby_notify_channel_health 通知渠道最近一次投递健康状态（1=成功 0=失败；按 channel_type 聚合）\n",
        );
        s.push_str("# TYPE stepby_notify_channel_health gauge\n");
        let health = match self.notify_health.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut channels: Vec<&'static str> = health.keys().copied().collect();
        channels.sort();
        for channel in &channels {
            if let Some(state) = health.get(channel) {
                s.push_str(&format!(
                    "stepby_notify_channel_health{{channel_type=\"{}\"}} {}\n",
                    escape_label(channel),
                    if state.healthy { 1 } else { 0 }
                ));
            }
        }

        s.push_str(
            "# HELP stepby_notify_channel_consecutive_failures 通知渠道连续投递失败次数（成功归零；按 channel_type 聚合）\n",
        );
        s.push_str("# TYPE stepby_notify_channel_consecutive_failures gauge\n");
        for channel in &channels {
            if let Some(state) = health.get(channel) {
                s.push_str(&format!(
                    "stepby_notify_channel_consecutive_failures{{channel_type=\"{}\"}} {}\n",
                    escape_label(channel),
                    state.consecutive_failures
                ));
            }
        }

        s.push_str(
            "# HELP stepby_notify_channel_dead_letters_total 通知渠道进入死信/重试耗尽的终态失败次数（channel_type）\n",
        );
        s.push_str("# TYPE stepby_notify_channel_dead_letters_total counter\n");
        let dead = match self.notify_dead_letters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut dead_channels: Vec<&'static str> = dead.keys().copied().collect();
        dead_channels.sort();
        for channel in dead_channels {
            if let Some(count) = dead.get(channel) {
                s.push_str(&format!(
                    "stepby_notify_channel_dead_letters_total{{channel_type=\"{}\"}} {}\n",
                    escape_label(channel),
                    count
                ));
            }
        }
        s
    }

    /// b662：记录一次 Alertmanager 入站 webhook 结局（固定枚举，无高基数/敏感标签）。
    pub fn record_alertmanager_event(&self, outcome: &str) {
        let outcome = normalize_alertmanager_outcome(outcome);
        let mut counters = match self.alertmanager_events.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters.entry(outcome).or_insert(0) += 1;
    }

    /// 测试/诊断读取 Alertmanager webhook 指定结局的累计次数。
    pub fn alertmanager_event_count(&self, outcome: &str) -> u64 {
        let outcome = normalize_alertmanager_outcome(outcome);
        let counters = match self.alertmanager_events.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        counters.get(outcome).copied().unwrap_or(0)
    }

    /// b662：渲染 Alertmanager 入站 webhook 结局指标。
    fn render_alertmanager_prometheus(&self) -> String {
        let mut s = String::new();
        s.push_str(
            "# HELP stepby_alertmanager_webhook_events_total Alertmanager 入站 webhook 结局次数（outcome；固定枚举，无 receiver/指纹/告警名标签）\n",
        );
        s.push_str("# TYPE stepby_alertmanager_webhook_events_total counter\n");
        let counters = match self.alertmanager_events.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut keys: Vec<&'static str> = counters.keys().copied().collect();
        keys.sort();
        for key in keys {
            if let Some(count) = counters.get(key) {
                s.push_str(&format!(
                    "stepby_alertmanager_webhook_events_total{{outcome=\"{}\"}} {}\n",
                    escape_label(key),
                    count
                ));
            }
        }
        s
    }

    /// 操作录制链路事件计数（phase, outcome）→ `stepby_recording_events_total`。
    ///
    /// 调用点两处：采集中间件（每次带 `X-Record-Into` 的非读请求一条）与回放执行器
    /// （每趟回放一条终局）。**不记耗时**：采集的 DB 写已经异步化，记时长会得到
    /// "0.2ms"这种与使用者体感无关的数字，反而让人以为它很便宜。
    pub fn record_recording(&self, phase: &str, outcome: &str) {
        let mut counters = match self.recording_counters.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters
            .entry((phase.to_string(), outcome.to_string()))
            .or_insert(0) += 1;
    }

    /// AK 开放 API 指标：`ak_sign` 中间件每请求记录一次
    ///
    /// - 请求总量：`stepby_ak_requests_total{path,outcome}`
    /// - 验签失败计数：`stepby_ak_verify_failures_total{reason}`（outcome != "ok" 时累计）
    /// - 耗时直方图：`stepby_ak_request_duration_seconds{path}`（桶边界复用全局 DURATION_BUCKETS_S）
    pub fn record_ak_request(&self, path: &str, outcome: &str, duration_secs: f64) {
        // 请求总量（path, outcome）
        {
            let mut counters = match self.ak_counters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters
                .entry((path.to_string(), outcome.to_string()))
                .or_insert(0) += 1;
        }
        // 验签失败计数（reason = outcome，ok 不计入）
        if outcome != "ok" {
            let mut failures = match self.ak_failures.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *failures.entry(outcome.to_string()).or_insert(0) += 1;
        }
        // 耗时直方图
        let mut durations = match self.ak_durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations.entry(path.to_string()).or_default();
        series.count += 1;
        series.sum_secs += duration_secs;
        for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
            if duration_secs <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// R6-Q：AI 助手指标（chat/replay 每次请求记录一次结局 + 耗时）
    ///
    /// - 请求量/失败率：`stepby_ai_requests_total{endpoint,outcome}`（outcome 固定枚举：
    ///   success / failed / rejected_disabled / rejected_pat / rejected_capability /
    ///   rejected_busy / rejected_quota_requests / rejected_quota_tokens /
    ///   rejected_quota_unavailable；非枚举值折叠为 other，防止高基数标签）
    /// - 耗时：`stepby_ai_request_duration_seconds{endpoint}` 直方图（桶用 AI_DURATION_BUCKETS_S 秒级档）
    pub fn record_ai_request(&self, endpoint: &str, outcome: &str, duration_secs: f64) {
        let endpoint = match endpoint {
            "chat" => "chat",
            "replay" => "replay",
            _ => "other",
        };
        let outcome = match outcome {
            "success"
            | "failed"
            | "rejected_disabled"
            | "rejected_pat"
            | "rejected_capability"
            | "rejected_busy"
            | "rejected_quota_requests"
            | "rejected_quota_tokens"
            | "rejected_quota_unavailable" => outcome,
            _ => "other",
        };
        {
            let mut counters = match self.ai_counters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters
                .entry((endpoint.to_string(), outcome.to_string()))
                .or_insert(0) += 1;
        }
        let duration_secs = if duration_secs.is_finite() && duration_secs >= 0.0 {
            duration_secs
        } else {
            0.0
        };
        let mut durations = match self.ai_durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations
            .entry(endpoint.to_string())
            .or_insert_with(|| DurationSeries {
                count: 0,
                sum_secs: 0.0,
                buckets: vec![0; AI_DURATION_BUCKETS_S.len()],
            });
        series.count += 1;
        series.sum_secs += duration_secs;
        for (i, bound) in AI_DURATION_BUCKETS_S.iter().enumerate() {
            if duration_secs <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// R6-Q：AI token 指标（实耗 p/c/total；provider 未上报时 estimated 记估算扣减量）。
    /// 负值按 0 处理；`total_tokens` 可传 effective_total（total 缺失时已由调用方退化为 p+c）。
    pub fn record_ai_tokens(
        &self,
        prompt_tokens: i64,
        completion_tokens: i64,
        total_tokens: i64,
        estimated_tokens: i64,
    ) {
        let mut tokens = match self.ai_tokens.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for (kind, value) in [
            ("prompt", prompt_tokens),
            ("completion", completion_tokens),
            ("total", total_tokens),
            ("estimated", estimated_tokens),
        ] {
            if value > 0 {
                *tokens.entry(kind.to_string()).or_insert(0) += value as u64;
            }
        }
    }

    /// 渲染 R6-Q AI 指标（Prometheus 文本格式）
    fn render_ai_prometheus(&self) -> String {
        let mut s = String::new();
        s.push_str(
            "# HELP stepby_ai_requests_total AI 助手请求数（endpoint,outcome；outcome 固定枚举）\n",
        );
        s.push_str("# TYPE stepby_ai_requests_total counter\n");
        let counters = match self.ai_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut req_keys: Vec<(&(String, String), u64)> =
            counters.iter().map(|(k, v)| (k, *v)).collect();
        req_keys.sort();
        for ((endpoint, outcome), c) in &req_keys {
            s.push_str(&format!(
                "stepby_ai_requests_total{{endpoint=\"{}\",outcome=\"{}\"}} {}\n",
                escape_label(endpoint),
                escape_label(outcome),
                c
            ));
        }
        drop(counters);

        s.push_str(
            "# HELP stepby_ai_tokens_total AI 助手 token 数（kind=prompt/completion/total/estimated）\n",
        );
        s.push_str("# TYPE stepby_ai_tokens_total counter\n");
        let tokens = match self.ai_tokens.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut kinds = ["prompt", "completion", "total", "estimated"];
        for kind in kinds.iter_mut() {
            let value = tokens.get(*kind).copied().unwrap_or(0);
            s.push_str(&format!(
                "stepby_ai_tokens_total{{kind=\"{}\"}} {}\n",
                kind, value
            ));
        }
        drop(tokens);

        s.push_str(
            "# HELP stepby_ai_request_duration_seconds AI 助手请求耗时（秒；含被拒绝请求的入口耗时）\n",
        );
        s.push_str("# TYPE stepby_ai_request_duration_seconds histogram\n");
        let durations = match self.ai_durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut eps: Vec<(&String, &DurationSeries)> = durations.iter().collect();
        eps.sort_by(|a, b| a.0.cmp(b.0));
        for (endpoint, series) in eps {
            for (i, bound) in AI_DURATION_BUCKETS_S.iter().enumerate() {
                let count: u64 = series.buckets.get(i).copied().unwrap_or(0);
                s.push_str(&format!(
                    "stepby_ai_request_duration_seconds_bucket{{endpoint=\"{}\",le=\"{}\"}} {}\n",
                    escape_label(endpoint),
                    bound,
                    count
                ));
            }
            s.push_str(&format!(
                "stepby_ai_request_duration_seconds_bucket{{endpoint=\"{}\",le=\"+Inf\"}} {}\n",
                escape_label(endpoint),
                series.count
            ));
            s.push_str(&format!(
                "stepby_ai_request_duration_seconds_sum{{endpoint=\"{}\"}} {}\n",
                escape_label(endpoint),
                series.sum_secs
            ));
            s.push_str(&format!(
                "stepby_ai_request_duration_seconds_count{{endpoint=\"{}\"}} {}\n",
                escape_label(endpoint),
                series.count
            ));
        }
        s
    }

    /// 渲染 AK 开放 API 指标（Prometheus 文本格式）
    fn render_ak_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.ak_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let failures = match self.ak_failures.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let durations = match self.ak_durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        // ===== b147 操作录制链路事件 =====
        // 采集面由 `record_recording` 的实际调用决定。三相位各自成组，使"录不进去"
        // 与"回放不通过"在监控上是两件可分的事（同名一个 outcome 会互相淹没）。
        //
        // b474：锁中毒必须与同文件其余读点**同口径**（`Err(p) => p.into_inner()` 恢复），
        // 不得 `if let Ok(..)` 整块跳过——一次 panic 中毒会让 `/metrics` 永久少输出整族
        // `stepby_recording_*`，Prometheus 侧表现为序列消失（而非报错），运维只能看到
        // "指标没了"却查不到原因。
        let recording_counters = match self.recording_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        {
            s.push_str(
                "# HELP stepby_recording_events_total 操作录制链路事件数（phase,outcome）\n",
            );
            s.push_str("# TYPE stepby_recording_events_total counter\n");
            let mut rec_keys: Vec<&(String, String)> = recording_counters.keys().collect();
            rec_keys.sort();
            for k in rec_keys {
                if let Some(c) = recording_counters.get(k) {
                    s.push_str(&format!(
                        "stepby_recording_events_total{{phase=\"{}\",outcome=\"{}\"}} {}\n",
                        escape_label(&k.0),
                        escape_label(&k.1),
                        c
                    ));
                }
            }
        }

        s.push_str("# HELP stepby_ak_requests_total AK 开放 API 请求数（path,outcome）\n");
        s.push_str("# TYPE stepby_ak_requests_total counter\n");
        let mut req_keys: Vec<(&(String, String), u64)> =
            counters.iter().map(|(k, v)| (k, *v)).collect();
        req_keys.sort();
        for ((path, outcome), c) in &req_keys {
            s.push_str(&format!(
                "stepby_ak_requests_total{{path=\"{}\",outcome=\"{}\"}} {}\n",
                escape_label(path),
                escape_label(outcome),
                c
            ));
        }

        s.push_str("# HELP stepby_ak_verify_failures_total AK 验签失败计数（reason）\n");
        s.push_str("# TYPE stepby_ak_verify_failures_total counter\n");
        let mut fail_keys: Vec<&String> = failures.keys().collect();
        fail_keys.sort();
        for reason in &fail_keys {
            if let Some(c) = failures.get(*reason) {
                s.push_str(&format!(
                    "stepby_ak_verify_failures_total{{reason=\"{}\"}} {}\n",
                    escape_label(reason),
                    c
                ));
            }
        }

        s.push_str("# HELP stepby_ak_request_duration_seconds AK 开放 API 请求耗时分布（秒）\n");
        s.push_str("# TYPE stepby_ak_request_duration_seconds histogram\n");
        let mut dur_keys: Vec<&String> = durations.keys().collect();
        dur_keys.sort();
        for path in &dur_keys {
            if let Some(series) = durations.get(*path) {
                for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_ak_request_duration_seconds_bucket{{path=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(path),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_ak_request_duration_seconds_bucket{{path=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(path),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_ak_request_duration_seconds_sum{{path=\"{}\"}} {}\n",
                    escape_label(path),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_ak_request_duration_seconds_count{{path=\"{}\"}} {}\n",
                    escape_label(path),
                    series.count
                ));
            }
        }
        s
    }

    /// FCP-010：渲染 Web Vitals 指标（`stepby_frontend_vital_seconds` histogram +
    /// `stepby_frontend_cls` gauge），供 Prometheus 前端性能退化告警消费。
    fn render_vitals_prometheus(&self) -> String {
        let mut s = String::new();
        let vitals = match self.vitals.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str(
            "# HELP stepby_frontend_vital_seconds Web Vitals 时间型指标分布（秒，name,device）\n",
        );
        s.push_str("# TYPE stepby_frontend_vital_seconds histogram\n");
        let mut keys: Vec<&(String, String)> = vitals.keys().collect();
        keys.sort();
        for key in &keys {
            if let Some(series) = vitals.get(*key) {
                let (name, device) = (*key).clone();
                for (i, bound) in VITAL_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_frontend_vital_seconds_bucket{{name=\"{}\",device=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(&name),
                        escape_label(&device),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_frontend_vital_seconds_bucket{{name=\"{}\",device=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(&name),
                    escape_label(&device),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_frontend_vital_seconds_sum{{name=\"{}\",device=\"{}\"}} {}\n",
                    escape_label(&name),
                    escape_label(&device),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_frontend_vital_seconds_count{{name=\"{}\",device=\"{}\"}} {}\n",
                    escape_label(&name),
                    escape_label(&device),
                    series.count
                ));
            }
        }
        let gauges = match self.cls_gauges.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_frontend_cls 最新 CLS 累计值（无量纲，device 分桶）\n");
        s.push_str("# TYPE stepby_frontend_cls gauge\n");
        let mut devs: Vec<&String> = gauges.keys().collect();
        devs.sort();
        for dev in devs {
            if let Some(v) = gauges.get(dev) {
                s.push_str(&format!(
                    "stepby_frontend_cls{{device=\"{}\"}} {}\n",
                    escape_label(dev),
                    v
                ));
            }
        }
        s
    }

    /// v5-D7：渲染 SSO 事件计数（`stepby_sso_events_total{event,outcome}`）
    fn render_sso_prometheus(&self) -> String {
        let mut s = String::new();
        s.push_str("# HELP stepby_sso_events_total SSO 协议事件计数（event,outcome）\n");
        s.push_str("# TYPE stepby_sso_events_total counter\n");
        let counters = match self.sso_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut keys: Vec<&(String, String)> = counters.keys().collect();
        keys.sort();
        for (event, outcome) in keys {
            if let Some(c) = counters.get(&(event.clone(), outcome.clone())) {
                s.push_str(&format!(
                    "stepby_sso_events_total{{event=\"{}\",outcome=\"{}\"}} {}\n",
                    escape_label(event),
                    escape_label(outcome),
                    c
                ));
            }
        }
        s
    }

    /// G-09：记录一次定时任务执行（job_name/status/duration_ms）
    ///
    /// status："0"=成功 / "1"=失败（与 sys_job_log.status 口径一致，白名单外忽略防标签基数膨胀）。
    /// 由 `crate::scheduler::execute_with_logging` 每次任务执行后记录一次。
    pub fn record_job_execution(&self, job_name: &str, status: &str, duration_ms: u64) {
        if status != "0" && status != "1" {
            return;
        }
        let job_name = job_name.trim();
        if job_name.is_empty() {
            return;
        }
        // counter（job_name, status）
        {
            let mut counters = match self.job_counters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters
                .entry((job_name.to_string(), status.to_string()))
                .or_insert(0) += 1;
        }
        // histogram（秒，独立桶边界）
        let secs = duration_ms as f64 / 1000.0;
        let mut durations = match self.job_durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations
            .entry(job_name.to_string())
            .or_insert_with(JobDurationSeries::new);
        series.count += 1;
        series.sum_secs += secs;
        for (i, bound) in JOB_DURATION_BUCKETS_S.iter().enumerate() {
            if secs <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// G-09：渲染定时任务指标（`stepby_job_executions_total{job_name,status}` +
    /// `stepby_job_duration_seconds{job_name}` histogram）
    fn render_job_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.job_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_job_executions_total 定时任务执行计数（job_name,status）\n");
        s.push_str("# TYPE stepby_job_executions_total counter\n");
        let mut keys: Vec<&(String, String)> = counters.keys().collect();
        keys.sort();
        for (job_name, status) in keys {
            if let Some(c) = counters.get(&(job_name.clone(), status.clone())) {
                s.push_str(&format!(
                    "stepby_job_executions_total{{job_name=\"{}\",status=\"{}\"}} {}\n",
                    escape_label(job_name),
                    escape_label(status),
                    c
                ));
            }
        }

        let durations = match self.job_durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_job_duration_seconds 定时任务耗时分布（秒）\n");
        s.push_str("# TYPE stepby_job_duration_seconds histogram\n");
        let mut dur_keys: Vec<&String> = durations.keys().collect();
        dur_keys.sort();
        for job_name in &dur_keys {
            if let Some(series) = durations.get(*job_name) {
                for (i, bound) in JOB_DURATION_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_job_duration_seconds_bucket{{job_name=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(job_name),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_job_duration_seconds_bucket{{job_name=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(job_name),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_job_duration_seconds_sum{{job_name=\"{}\"}} {}\n",
                    escape_label(job_name),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_job_duration_seconds_count{{job_name=\"{}\"}} {}\n",
                    escape_label(job_name),
                    series.count
                ));
            }
        }
        s
    }

    /// b72（AGENTS #4/#6）：记录一次出站依赖调用或后台受守卫任务的结局。
    ///
    /// - `component`：`mail` / `sms` / `webhook` / `storage` / `ai` / `im_robot` / `oauth`
    ///   以及后台任务的 `bg:<label>`（前缀区分，避免与依赖名混淆）
    /// - `outcome`：`ok` / `error` / `timeout` / `panic` / `rejected`
    ///
    /// 计数与耗时**总是成对写入**（与 `render_prometheus` 的"以直方图标签集为准"口径一致），
    /// 否则 Prometheus 侧会出现 `_count` 与 `_total` 对不上的孤儿系列。
    pub fn record_outbound(&self, component: &str, outcome: &str, duration_secs: f64) {
        {
            let mut counters = match self.outbound_counters.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            *counters
                .entry((component.to_string(), outcome.to_string()))
                .or_insert(0) += 1;
        }
        let mut durations = match self.outbound_durations.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let series = durations
            .entry(component.to_string())
            .or_insert_with(OutboundDurationSeries::new);
        series.count += 1;
        series.sum_secs += duration_secs;
        for (i, bound) in JOB_DURATION_BUCKETS_S.iter().enumerate() {
            if duration_secs <= *bound {
                series.buckets[i] += 1;
            }
        }
    }

    /// b646：记录一次 OTLP 导出批次结局（signal ∈ traces/metrics/logs；outcome ∈ ok/error/dropped）
    pub fn record_otlp_export(&self, signal: &str, outcome: &str) {
        let mut counters = match self.otlp_exports.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *counters
            .entry((signal.to_string(), outcome.to_string()))
            .or_insert(0) += 1;
    }

    /// b646：渲染 OTLP 导出器自身指标（Prometheus 文本格式）
    fn render_otlp_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.otlp_exports.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_otlp_exports_total OTLP 导出批次计数（signal,outcome）\n");
        s.push_str("# TYPE stepby_otlp_exports_total counter\n");
        let mut keys: Vec<&(String, String)> = counters.keys().collect();
        keys.sort();
        for (signal, outcome) in keys {
            if let Some(c) = counters.get(&(signal.clone(), outcome.clone())) {
                s.push_str(&format!(
                    "stepby_otlp_exports_total{{signal=\"{}\",outcome=\"{}\"}} {}\n",
                    escape_label(signal),
                    escape_label(outcome),
                    c
                ));
            }
        }
        s
    }

    /// 渲染出站依赖 / 后台任务指标（Prometheus 文本格式）
    fn render_outbound_prometheus(&self) -> String {
        let mut s = String::new();
        let counters = match self.outbound_counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_outbound_requests_total 出站依赖/后台任务调用计数（component,outcome）\n");
        s.push_str("# TYPE stepby_outbound_requests_total counter\n");
        let mut keys: Vec<&(String, String)> = counters.keys().collect();
        keys.sort();
        for (component, outcome) in keys {
            if let Some(c) = counters.get(&(component.clone(), outcome.clone())) {
                s.push_str(&format!(
                    "stepby_outbound_requests_total{{component=\"{}\",outcome=\"{}\"}} {}\n",
                    escape_label(component),
                    escape_label(outcome),
                    c
                ));
            }
        }

        let durations = match self.outbound_durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        s.push_str("# HELP stepby_outbound_duration_seconds 出站依赖/后台任务耗时分布（秒）\n");
        s.push_str("# TYPE stepby_outbound_duration_seconds histogram\n");
        let mut dur_keys: Vec<&String> = durations.keys().collect();
        dur_keys.sort();
        for component in &dur_keys {
            if let Some(series) = durations.get(*component) {
                for (i, bound) in JOB_DURATION_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_outbound_duration_seconds_bucket{{component=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(component),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_outbound_duration_seconds_bucket{{component=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(component),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_outbound_duration_seconds_sum{{component=\"{}\"}} {}\n",
                    escape_label(component),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_outbound_duration_seconds_count{{component=\"{}\"}} {}\n",
                    escape_label(component),
                    series.count
                ));
            }
        }
        s
    }

    /// 渲染 Prometheus 文本格式的 HTTP 业务指标
    pub fn render_prometheus(&self) -> String {
        let mut s = String::new();
        s.push_str("# HELP stepby_http_requests_total 累计 HTTP 请求数（method,status,path）\n");
        s.push_str("# TYPE stepby_http_requests_total counter\n");

        let counters = match self.counters.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let durations = match self.durations.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        // 以直方图标签集为准，保证同类标签下两指标一致
        let mut keys: Vec<&LabelSet> = durations.keys().collect();
        keys.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.method.cmp(&b.method)));

        for key in &keys {
            if let Some(c) = counters.get(key) {
                s.push_str(&format!(
                    "stepby_http_requests_total{{method=\"{}\",status=\"{}\",path=\"{}\"}} {}\n",
                    escape_label(&key.method),
                    escape_label(&key.status),
                    escape_label(&key.path),
                    c
                ));
            }
        }
        // 全局总数：必须用**独立的指标名**，不能与上面的带标签族 `stepby_http_requests_total`
        // 同名。b285：此前这里输出 `stepby_http_requests_total {} N`，抓取后带上 job 标签与
        // 带标签序列同名；`rules.yml` 的 SLO 分母 `sum(rate(stepby_http_requests_total[1h]))`
        // 把两者相加 ⇒ 分母 2N、错误率减半、可用性告警永不触发（真实 /metrics 抓取坐实）。
        // 独立命名保留"全局总数"这一能力（大而全定位），同时结构上不再污染同名 sum。
        s.push_str(
            "# HELP stepby_http_requests_all_total 累计 HTTP 请求总数（无标签，供总量查询）\n",
        );
        s.push_str("# TYPE stepby_http_requests_all_total counter\n");
        s.push_str(&format!(
            "stepby_http_requests_all_total {}\n",
            self.total_requests()
        ));

        s.push_str("# HELP stepby_http_request_duration_seconds HTTP 请求耗时分布（秒）\n");
        s.push_str("# TYPE stepby_http_request_duration_seconds histogram\n");
        for key in &keys {
            if let Some(series) = durations.get(key) {
                for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
                    s.push_str(&format!(
                        "stepby_http_request_duration_seconds_bucket{{method=\"{}\",status=\"{}\",path=\"{}\",le=\"{}\"}} {}\n",
                        escape_label(&key.method),
                        escape_label(&key.status),
                        escape_label(&key.path),
                        bound,
                        series.buckets[i]
                    ));
                }
                s.push_str(&format!(
                    "stepby_http_request_duration_seconds_bucket{{method=\"{}\",status=\"{}\",path=\"{}\",le=\"+Inf\"}} {}\n",
                    escape_label(&key.method),
                    escape_label(&key.status),
                    escape_label(&key.path),
                    series.count
                ));
                s.push_str(&format!(
                    "stepby_http_request_duration_seconds_sum{{method=\"{}\",status=\"{}\",path=\"{}\"}} {}\n",
                    escape_label(&key.method),
                    escape_label(&key.status),
                    escape_label(&key.path),
                    series.sum_secs
                ));
                s.push_str(&format!(
                    "stepby_http_request_duration_seconds_count{{method=\"{}\",status=\"{}\",path=\"{}\"}} {}\n",
                    escape_label(&key.method),
                    escape_label(&key.status),
                    escape_label(&key.path),
                    series.count
                ));
            }
        }
        // v5-D7：SSO 协议事件计数
        s.push_str(&self.render_sso_prometheus());
        // AK 开放 API：请求总量 / 验签失败 / 耗时直方图
        s.push_str(&self.render_credential_prometheus());
        s.push_str(&self.render_ak_prometheus());
        // R6-Q：AI 助手请求/token/耗时指标（配额超限与失败率告警数据源）
        s.push_str(&self.render_ai_prometheus());
        // FCP-010：Web Vitals（前端性能退化告警数据源）
        s.push_str(&self.render_vitals_prometheus());
        // G-09：定时任务执行计数 / 耗时直方图
        s.push_str(&self.render_job_prometheus());
        // b72：出站依赖 / 后台任务指标（AGENTS #4 组件级内建）
        s.push_str(&self.render_outbound_prometheus());
        // b657：租户运行时门禁判定（独立计数族，不与出站健康度混口径）
        s.push_str(&self.render_tenant_gate_prometheus());
        // b659：通知渠道健康/连续失败/死信（固定枚举标签，供失败告警规则消费）
        s.push_str(&self.render_notify_channel_prometheus());
        // b662：Alertmanager 入站 webhook 结局（固定枚举标签）
        s.push_str(&self.render_alertmanager_prometheus());
        // b646：OTLP 导出器自身批次计数（ok/error/dropped）
        s.push_str(&self.render_otlp_prometheus());
        // b648：HTTPS 强约束拒绝累计数（安全告警与看板共用）
        s.push_str(
            "# HELP stepby_https_rejections_total 入站 HTTPS 强约束拒绝次数（require_https=true 且请求不满足可信 HTTPS）\n",
        );
        s.push_str("# TYPE stepby_https_rejections_total counter\n");
        s.push_str(&format!(
            "stepby_https_rejections_total {}\n",
            self.https_rejections_total()
        ));
        s
    }
}

/// 转义 Prometheus 标签值中的特殊字符（反斜杠 / 引号 / 换行）
fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// 纯函数：把观测值计入 bucket（测试友好）
#[cfg(test)]
fn bucketize(value: f64, out: &mut [u64]) {
    for (i, bound) in DURATION_BUCKETS_S.iter().enumerate() {
        if value <= *bound {
            out[i] += 1;
        }
    }
}

#[cfg(test)]
pub fn test_instance() -> Arc<MetricsRegistry> {
    Arc::new(MetricsRegistry::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recent_5xx_window_counting() {
        let reg = test_instance();
        // 200 不入缓冲；500/502/503 入缓冲
        reg.record("GET", 200, "/ok", 0.01);
        reg.record("GET", 500, "/boom", 0.01);
        reg.record("POST", 502, "/boom", 0.01);
        reg.record("GET", 503, "/boom", 0.01);
        assert_eq!(reg.count_recent_5xx(std::time::Duration::from_secs(300)), 3);
        // 窗口为零时过期记录全部被惰性清理
        assert_eq!(reg.count_recent_5xx(std::time::Duration::ZERO), 0);
        // 清理后计数归零
        assert_eq!(reg.count_recent_5xx(std::time::Duration::from_secs(300)), 0);
    }

    /// b648：近期事件环形缓冲按 key 隔离、窗口过期惰性清理，HTTPS 拒绝双写累计与窗口。
    #[test]
    fn test_recent_event_window_and_https_rejection_metric() {
        let reg = test_instance();
        reg.record_recent_event(RECENT_EVENT_OTLP_ERROR);
        reg.record_recent_event(RECENT_EVENT_OTLP_ERROR);
        reg.record_recent_event(RECENT_EVENT_OTLP_DROPPED);
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_OTLP_ERROR, std::time::Duration::from_secs(300)),
            2
        );
        assert_eq!(
            reg.count_recent_event(
                RECENT_EVENT_OTLP_DROPPED,
                std::time::Duration::from_secs(300)
            ),
            1
        );
        assert_eq!(
            reg.count_recent_event("unknown", std::time::Duration::from_secs(300)),
            0
        );
        // 窗口为零时过期记录被清理
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_OTLP_ERROR, std::time::Duration::ZERO),
            0
        );
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_OTLP_ERROR, std::time::Duration::from_secs(300)),
            0
        );

        let before = reg.https_rejections_total();
        reg.record_https_rejection();
        reg.record_https_rejection();
        assert_eq!(reg.https_rejections_total(), before + 2);
        assert_eq!(
            reg.count_recent_event(
                RECENT_EVENT_HTTPS_REJECTED,
                std::time::Duration::from_secs(300)
            ),
            2
        );
        let text = reg.render_prometheus();
        assert!(
            text.contains(&format!("stepby_https_rejections_total {}", before + 2)),
            "Prometheus 必须输出 HTTPS 拒绝累计值: {text}"
        );
    }

    #[test]
    fn test_bucketize_counts_le_semantics() {
        let mut out = [0u64; DURATION_BUCKETS_S.len()];
        bucketize(0.006, &mut out); // 属于 10ms（0.01）及以上桶
        bucketize(1.5, &mut out); // 超过最大采样桶，仅 +Inf 统计（这里无 max bucket，故不入任何桶）
        // 0.006 <= 0.01..1.0 均计数
        assert_eq!(out[0], 0, "5ms 桶不应含 6ms");
        assert!(out[1] >= 1, "10ms 桶应含 6ms");
    }

    #[test]
    fn test_render_contains_expected_series() {
        let reg = test_instance();
        reg.record("GET", 200, "/health", 0.01);
        reg.record("GET", 500, "/boom", 2.0);
        let text = reg.render_prometheus();
        assert!(text.contains(
            "stepby_http_requests_total{method=\"GET\",status=\"200\",path=\"/health\"} 1"
        ));
        assert!(text.contains("le=\"+Inf\""));
        assert!(text.contains("stepby_http_request_duration_seconds_sum"));
        assert_eq!(reg.total_requests(), 2);
    }

    #[test]
    /// b285 SLO 分母守卫：带标签族不得混入无标签同名样本，否则 Prometheus 的
    /// `sum(rate(stepby_http_requests_total[1h]))` 把聚合行与明细行相加、分母翻倍。
    /// 全局总数保留能力，但必须走独立指标名 `stepby_http_requests_all_total`。
    fn test_no_unlabeled_sample_in_labeled_http_counter_family() {
        let reg = test_instance();
        reg.record("GET", 200, "/health", 0.01);
        reg.record("POST", 500, "/boom", 2.0);
        let text = reg.render_prometheus();
        // 逐行检查：以带标签族名开头的每一行都必须带 '{'（即 method/status/path 标签集）
        for line in text.lines() {
            if line.starts_with("stepby_http_requests_total") {
                assert!(
                    line.starts_with("stepby_http_requests_total{"),
                    "同名族出现无标签/畸形样本会让 SLO 分母二次计入：{line:?}"
                );
            }
        }
        // 负控：全局总数能力仍在，但用独立指标名
        assert!(
            text.contains("stepby_http_requests_all_total 2"),
            "全局总数能力不得丢失，且必须与带标签族异名"
        );
        assert!(text.contains("# TYPE stepby_http_requests_all_total counter"));
    }

    #[test]
    fn test_sso_events_counter_rendering() {
        // v5-D7：SSO 事件计数按 (event,outcome) 聚合并渲染
        let reg = test_instance();
        reg.record_sso_event("token_issued", "ok");
        reg.record_sso_event("token_issued", "ok");
        reg.record_sso_event("token_issued", "invalid_grant");
        reg.record_sso_event("token_refreshed", "ok");
        reg.record_sso_event("authorize", "login");
        reg.record_sso_event("token_revoked", "ok");
        reg.record_sso_event("logout", "ok");
        let text = reg.render_prometheus();
        assert!(text.contains("stepby_sso_events_total{event=\"token_issued\",outcome=\"ok\"} 2"));
        assert!(text.contains(
            "stepby_sso_events_total{event=\"token_issued\",outcome=\"invalid_grant\"} 1"
        ));
        assert!(
            text.contains("stepby_sso_events_total{event=\"token_refreshed\",outcome=\"ok\"} 1")
        );
        assert!(text.contains("event=\"authorize\""));
        assert!(text.contains("event=\"token_revoked\""));
        assert!(text.contains("event=\"logout\""));
    }

    #[test]
    fn test_ak_request_metrics_rendering() {
        // AK 开放 API：请求总量（path,outcome）/ 失败计数（reason）/ 耗时直方图
        let reg = test_instance();
        reg.record_ak_request("/open/v1/profile", "ok", 0.01);
        reg.record_ak_request("/open/v1/profile", "ok", 0.02);
        reg.record_ak_request("/open/v1/profile", "invalid_signature", 0.005);
        reg.record_ak_request("/open/v1/profile", "nonce_reused", 0.005);
        let text = reg.render_prometheus();
        assert!(
            text.contains("stepby_ak_requests_total{path=\"/open/v1/profile\",outcome=\"ok\"} 2")
        );
        assert!(text.contains(
            "stepby_ak_requests_total{path=\"/open/v1/profile\",outcome=\"invalid_signature\"} 1"
        ));
        assert!(text.contains("stepby_ak_verify_failures_total{reason=\"invalid_signature\"} 1"));
        assert!(text.contains("stepby_ak_verify_failures_total{reason=\"nonce_reused\"} 1"));
        assert!(
            text.contains("stepby_ak_request_duration_seconds_count{path=\"/open/v1/profile\"} 4")
        );
        // ok 不计入失败
        assert!(!text.contains("reason=\"ok\""));
    }

    #[test]
    fn test_frontend_vitals_rendering() {
        // FCP-010：时间型 vitals 走直方图、CLS 走 gauge；白名单外 name/设备归一化
        let reg = test_instance();
        reg.record_frontend_vital("LCP", "mobile", 1.2);
        reg.record_frontend_vital("LCP", "mobile", 0.5);
        reg.record_frontend_vital("FCP", "desktop", 0.9);
        reg.record_frontend_vital("LCP", "smart-tv", 3.0); // 非法设备 → unknown
        reg.record_frontend_vital("XXX", "mobile", 1.0); // 非法指标 → 忽略
        reg.record_frontend_vital("LCP", "mobile", -1.0); // 非法值 → 忽略
        reg.set_frontend_cls("tablet", 0.03);
        let text = reg.render_prometheus();
        assert!(text.contains(
            "stepby_frontend_vital_seconds_bucket{name=\"LCP\",device=\"mobile\",le=\"1.8\"} 2"
        ));
        assert!(text.contains(
            "stepby_frontend_vital_seconds_bucket{name=\"LCP\",device=\"mobile\",le=\"+Inf\"} 2"
        ));
        assert!(text.contains(
            "stepby_frontend_vital_seconds_bucket{name=\"FCP\",device=\"desktop\",le=\"1\"} 1"
        ));
        assert!(text.contains(
            "stepby_frontend_vital_seconds_bucket{name=\"LCP\",device=\"unknown\",le=\"4\"} 1"
        ));
        assert!(!text.contains("name=\"XXX\""));
        assert!(text.contains("stepby_frontend_cls{device=\"tablet\"} 0.03"));
    }

    #[test]
    fn test_job_execution_metrics_rendering() {
        // G-09：任务执行计数（job_name,status）+ 耗时直方图（独立桶边界）；
        // 白名单外 status/空 job_name 忽略防标签基数膨胀
        let reg = test_instance();
        reg.record_job_execution("msg_send_retry", "0", 50);
        reg.record_job_execution("msg_send_retry", "0", 150);
        reg.record_job_execution("msg_send_retry", "1", 1200);
        reg.record_job_execution("report_sub_due", "0", 30_000);
        reg.record_job_execution("bad_job", "2", 100); // 非法 status → 忽略
        reg.record_job_execution("   ", "0", 100); // 空名 → 忽略
        let text = reg.render_prometheus();
        assert!(
            text.contains(
                "stepby_job_executions_total{job_name=\"msg_send_retry\",status=\"0\"} 2"
            )
        );
        assert!(
            text.contains(
                "stepby_job_executions_total{job_name=\"msg_send_retry\",status=\"1\"} 1"
            )
        );
        assert!(
            text.contains(
                "stepby_job_executions_total{job_name=\"report_sub_due\",status=\"0\"} 1"
            )
        );
        assert!(!text.contains("bad_job"));
        // 耗时直方图：50ms → 0.1 桶、150ms → 0.25 桶、1200ms → 5s 桶、30s → 60s 桶
        assert!(text.contains(
            "stepby_job_duration_seconds_bucket{job_name=\"msg_send_retry\",le=\"0.1\"} 1"
        ));
        assert!(text.contains(
            "stepby_job_duration_seconds_bucket{job_name=\"msg_send_retry\",le=\"0.25\"} 2"
        ));
        assert!(text.contains(
            "stepby_job_duration_seconds_bucket{job_name=\"msg_send_retry\",le=\"5\"} 3"
        ));
        assert!(text.contains("stepby_job_duration_seconds_count{job_name=\"msg_send_retry\"} 3"));
        assert!(text.contains(
            "stepby_job_duration_seconds_bucket{job_name=\"report_sub_due\",le=\"60\"} 1"
        ));
    }

    #[test]
    fn test_histogram_cumulative_counts() {
        let reg = test_instance();
        reg.record("GET", 200, "/a", 0.05);
        // count 各桶
        let d = reg.durations.read().unwrap();
        let key = LabelSet {
            method: "GET".into(),
            status: "200".into(),
            path: "/a".into(),
        };
        let s = d.get(&key).unwrap();
        // 0.05 <= 0.05,0.1,...；不小于 0.025 及更小
        assert_eq!(s.count, 1);
        assert!(s.buckets[DURATION_BUCKETS_S.len() - 1] >= 1);
        assert_eq!(s.sum_secs, 0.05);
    }

    /// b657：租户运行时门禁指标按固定枚举输出、独立成族，且不污染出站健康度。
    #[test]
    fn b657_tenant_gate_metrics_are_sanitized_and_rendered() {
        let reg = test_instance();
        reg.record_tenant_runtime_gate(
            TenantGateChannel::SchedulerJob,
            TenantGateDecision::Skipped,
            TenantGateReason::Grace,
        );
        reg.record_tenant_runtime_gate(
            TenantGateChannel::SchedulerJob,
            TenantGateDecision::Skipped,
            TenantGateReason::Grace,
        );
        reg.record_tenant_runtime_gate(
            TenantGateChannel::WebhookRetry,
            TenantGateDecision::Rejected,
            TenantGateReason::Disabled,
        );
        reg.record_tenant_runtime_gate(
            TenantGateChannel::ReportSubscription,
            TenantGateDecision::Allowed,
            TenantGateReason::Active,
        );
        assert_eq!(
            reg.tenant_gate_count(
                TenantGateChannel::SchedulerJob,
                TenantGateDecision::Skipped,
                TenantGateReason::Grace
            ),
            2
        );
        let text = reg.render_prometheus();
        assert!(text.contains("# HELP stepby_tenant_runtime_gate_decisions_total"));
        assert!(text.contains("# TYPE stepby_tenant_runtime_gate_decisions_total counter"));
        assert!(text.contains(
            "stepby_tenant_runtime_gate_decisions_total{channel=\"scheduler_job\",decision=\"skipped\",reason=\"grace\"} 2"
        ));
        assert!(text.contains(
            "stepby_tenant_runtime_gate_decisions_total{channel=\"webhook_retry\",decision=\"rejected\",reason=\"disabled\"} 1"
        ));
        assert!(text.contains(
            "stepby_tenant_runtime_gate_decisions_total{channel=\"report_subscription\",decision=\"allowed\",reason=\"active\"} 1"
        ));
        // 门禁保护不是出站故障：不得写进 outbound 族。
        assert!(!text.contains("stepby_outbound_requests_total{component=\"webhook_retry\""));
        // 枚举标签只来自固定常量，不含租户 id / 邮箱 / 错误原文。
        let families: Vec<&str> = TenantGateChannel::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(families.len(), 12);
        let mut dedup = families.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(
            dedup.len(),
            families.len(),
            "channel 标签值必须一一对应且唯一"
        );
        for value in families {
            assert!(
                value.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "标签必须是小写蛇形固定白名单: {value}"
            );
        }
        for d in [
            TenantGateDecision::Allowed,
            TenantGateDecision::Skipped,
            TenantGateDecision::Rejected,
        ] {
            assert!(d.as_str().chars().all(|c| c.is_ascii_lowercase()));
        }
        for r in [
            TenantGateReason::Active,
            TenantGateReason::Grace,
            TenantGateReason::Disabled,
            TenantGateReason::Missing,
            TenantGateReason::ReadError,
        ] {
            assert!(
                r.as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
            );
        }
    }

    /// b659：通知渠道指标固定枚举、未知渠道归入 other、连续失败/健康/死信口径正确，
    /// 且任何业务值（邮箱/渠道编码/错误原文）不得进入标签。
    #[test]
    fn b659_notify_channel_metrics_are_sanitized_and_rendered() {
        let reg = test_instance();
        reg.record_notify_channel_delivery("email", true);
        reg.record_notify_channel_delivery("email", false);
        reg.record_notify_channel_delivery("email", false);
        reg.record_notify_channel_delivery("sms", true);
        // 首次失败 -> health=0；成功 -> 归零。
        reg.record_notify_channel_delivery("webhook", false);
        assert_eq!(reg.notify_channel_consecutive_failures("webhook"), 1);
        reg.record_notify_channel_delivery("webhook", true);
        assert_eq!(reg.notify_channel_consecutive_failures("webhook"), 0);
        // 未知渠道（可能误传渠道编码/邮箱）必须落到 other，且不得原样输出。
        reg.record_notify_channel_delivery("b659-user@example.com", false);
        reg.record_notify_channel_dead_letter("email");
        reg.record_notify_channel_dead_letter("b659-code-with@sign");

        assert_eq!(reg.notify_channel_delivery_count("email", "ok"), 1);
        assert_eq!(reg.notify_channel_delivery_count("email", "failed"), 2);
        assert_eq!(reg.notify_channel_consecutive_failures("email"), 2);
        assert_eq!(reg.notify_channel_dead_letter_count("email"), 1);
        assert_eq!(reg.notify_channel_dead_letter_count("other"), 1);

        let text = reg.render_prometheus();
        for token in [
            "# HELP stepby_notify_channel_deliveries_total",
            "# TYPE stepby_notify_channel_deliveries_total counter",
            "# HELP stepby_notify_channel_health",
            "# TYPE stepby_notify_channel_health gauge",
            "# HELP stepby_notify_channel_consecutive_failures",
            "# TYPE stepby_notify_channel_consecutive_failures gauge",
            "# HELP stepby_notify_channel_dead_letters_total",
            "# TYPE stepby_notify_channel_dead_letters_total counter",
        ] {
            assert!(text.contains(token), "缺少指标元数据: {token}");
        }
        assert!(text.contains(
            "stepby_notify_channel_deliveries_total{channel_type=\"email\",outcome=\"ok\"} 1"
        ));
        assert!(text.contains(
            "stepby_notify_channel_deliveries_total{channel_type=\"email\",outcome=\"failed\"} 2"
        ));
        assert!(text.contains("stepby_notify_channel_health{channel_type=\"email\"} 0"));
        assert!(text.contains("stepby_notify_channel_health{channel_type=\"webhook\"} 1"));
        assert!(text.contains("stepby_notify_channel_health{channel_type=\"other\"} 0"));
        assert!(
            text.contains("stepby_notify_channel_consecutive_failures{channel_type=\"email\"} 2")
        );
        assert!(
            text.contains("stepby_notify_channel_consecutive_failures{channel_type=\"webhook\"} 0")
        );
        assert!(
            text.contains("stepby_notify_channel_dead_letters_total{channel_type=\"email\"} 1")
        );
        assert!(
            text.contains("stepby_notify_channel_dead_letters_total{channel_type=\"other\"} 1")
        );
        // 标签只能出现固定枚举；本轮输入的业务值不得泄漏到 /metrics。
        assert!(!text.contains("example.com"));
        assert!(!text.contains("b659-code-with@sign"));
        let allowed = NOTIFY_CHANNEL_TYPES.join(",");
        for line in text
            .lines()
            .filter(|l| l.starts_with("stepby_notify_channel_"))
        {
            if let Some(start) = line.find("channel_type=\"") {
                let rest = &line[start + "channel_type=\"".len()..];
                let value = rest.split('"').next().unwrap_or("");
                assert!(
                    allowed.split(',').any(|v| v == value),
                    "channel_type 标签不在固定白名单: {line}"
                );
            }
        }
    }

    /// b667：通知渠道投递失败 / 死信必须双写"累计指标 + 近期事件窗口"，
    /// 且 `notify_channel_max_consecutive_failures` 取全渠道最大值、单渠道成功只归零自己。
    /// 站内告警指标 `notify_failed_5m` / `notify_dead_letter_5m` / `notify_consecutive_failures`
    /// 读的就是这三个出口（`sys_alert_service::metric_value`）。
    #[test]
    fn b667_notify_failures_and_dead_letters_feed_recent_event_windows() {
        let reg = test_instance();
        let five_min = std::time::Duration::from_secs(300);
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_FAILED, five_min),
            0
        );
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_DEAD_LETTER, five_min),
            0
        );

        // 成功投递不得计入失败窗口（窗口口径是"失败次数"，不是"投递次数"）。
        reg.record_notify_channel_delivery("email", true);
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_FAILED, five_min),
            0
        );
        assert_eq!(reg.notify_channel_max_consecutive_failures(), 0);

        reg.record_notify_channel_delivery("email", false);
        reg.record_notify_channel_delivery("email", false);
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_FAILED, five_min),
            2
        );
        assert_eq!(reg.notify_channel_consecutive_failures("email"), 2);
        assert_eq!(reg.notify_channel_max_consecutive_failures(), 2);

        // 另一渠道连续失败更多 ⇒ 最大值取 sms=3；email 成功只归零 email，最大值仍由 sms 保持。
        reg.record_notify_channel_delivery("sms", false);
        reg.record_notify_channel_delivery("sms", false);
        reg.record_notify_channel_delivery("sms", false);
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_FAILED, five_min),
            5
        );
        assert_eq!(reg.notify_channel_max_consecutive_failures(), 3);
        reg.record_notify_channel_delivery("email", true);
        assert_eq!(reg.notify_channel_consecutive_failures("email"), 0);
        assert_eq!(reg.notify_channel_max_consecutive_failures(), 3);
        reg.record_notify_channel_delivery("sms", true);
        assert_eq!(reg.notify_channel_max_consecutive_failures(), 0);

        // 死信事件窗口与累计 counter 同步增长（未知渠道归 other，窗口键仍是常量）。
        reg.record_notify_channel_dead_letter("email");
        reg.record_notify_channel_dead_letter("notify-address@example.com");
        assert_eq!(
            reg.count_recent_event(RECENT_EVENT_NOTIFY_DEAD_LETTER, five_min),
            2
        );
        assert_eq!(reg.notify_channel_dead_letter_count("email"), 1);
        assert_eq!(reg.notify_channel_dead_letter_count("other"), 1);
    }

    /// b662：Alertmanager 入站结局指标只接受固定枚举，任意业务值必须折叠为 other。
    #[test]
    fn alertmanager_webhook_metrics_use_bounded_outcomes() {
        let reg = MetricsRegistry::default();
        reg.record_alertmanager_event("accepted");
        reg.record_alertmanager_event("sent");
        reg.record_alertmanager_event("accepted");
        reg.record_alertmanager_event("receiver=team-secret");
        assert_eq!(reg.alertmanager_event_count("accepted"), 2);
        assert_eq!(reg.alertmanager_event_count("sent"), 1);
        assert_eq!(reg.alertmanager_event_count("other"), 1);

        let text = reg.render_prometheus();
        assert!(text.contains("# HELP stepby_alertmanager_webhook_events_total"));
        assert!(text.contains("stepby_alertmanager_webhook_events_total{outcome=\"accepted\"} 2"));
        assert!(text.contains("stepby_alertmanager_webhook_events_total{outcome=\"other\"} 1"));
        assert!(!text.contains("team-secret"));
    }

    /// R6-Q：AI 指标必须带固定枚举标签（高基数值折叠 other），并暴露请求/token/耗时三族。
    #[test]
    fn ai_metrics_render_requests_tokens_and_ai_latency_buckets() {
        let reg = MetricsRegistry::default();
        reg.record_ai_request("chat", "success", 3.2);
        reg.record_ai_request("chat", "success", 0.4);
        reg.record_ai_request("chat", "failed", 1.5);
        reg.record_ai_request("replay", "rejected_quota_requests", 0.01);
        // 高基数值（租户/用户标识或未知 outcome）必须折叠为 other
        reg.record_ai_request("tenant-42-user-99", "leak=secret", 0.1);
        reg.record_ai_tokens(100, 50, 150, 0);
        reg.record_ai_tokens(-1, 0, 0, 25);

        let text = reg.render_prometheus();
        assert!(text.contains("# HELP stepby_ai_requests_total"));
        assert!(text.contains("stepby_ai_requests_total{endpoint=\"chat\",outcome=\"success\"} 2"));
        assert!(text.contains("stepby_ai_requests_total{endpoint=\"chat\",outcome=\"failed\"} 1"));
        assert!(text.contains(
            "stepby_ai_requests_total{endpoint=\"replay\",outcome=\"rejected_quota_requests\"} 1"
        ));
        assert!(text.contains("stepby_ai_requests_total{endpoint=\"other\",outcome=\"other\"} 1"));
        assert!(!text.contains("tenant-42-user-99"));
        assert!(!text.contains("leak=secret"));

        assert!(text.contains("stepby_ai_tokens_total{kind=\"prompt\"} 100"));
        assert!(text.contains("stepby_ai_tokens_total{kind=\"completion\"} 50"));
        assert!(text.contains("stepby_ai_tokens_total{kind=\"total\"} 150"));
        assert!(text.contains("stepby_ai_tokens_total{kind=\"estimated\"} 25"));

        // 3.2s 样本应落在 5.0 桶（AI 专用秒级桶，而非全局 1s 上限的 +Inf）
        assert!(text.contains("# TYPE stepby_ai_request_duration_seconds histogram"));
        assert!(
            text.contains(
                "stepby_ai_request_duration_seconds_bucket{endpoint=\"chat\",le=\"2.5\"} 2"
            )
        );
        assert!(
            text.contains(
                "stepby_ai_request_duration_seconds_bucket{endpoint=\"chat\",le=\"5\"} 3"
            )
        );
        assert!(text.contains(
            "stepby_ai_request_duration_seconds_bucket{endpoint=\"chat\",le=\"+Inf\"} 3"
        ));
        assert!(text.contains("stepby_ai_request_duration_seconds_count{endpoint=\"chat\"} 3"));
    }
}
