// stepby-axum/src/handler/health.rs

use crate::common::{AjaxResult, AppError};
use crate::state::AppState;
use axum::extract::State;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use utoipa::ToSchema;

/// 健康检查缓存 TTL（R6-PERF-23：避免高频探针打爆 DB/Redis）
const HEALTH_CACHE_TTL: Duration = Duration::from_secs(5);

/// 健康检查结果缓存（OnceLock 懒初始化，进程级共享）
///
/// 存储 `(写入时刻, HealthStatus)`，读取时若 `elapsed < TTL` 则直接返回缓存，
/// 否则重新探测并更新。多请求并发时可能出现一次 TTL 到期后并发触发多次探测，
/// 但锁粒度极小，且 5 秒 TTL 下并发触发概率低，权衡后采用此简单实现。
static HEALTH_CACHE: std::sync::OnceLock<RwLock<Option<(Instant, HealthStatus)>>> =
    std::sync::OnceLock::new();

/// 获取健康检查缓存的全局 RwLock 引用
fn health_cache() -> &'static RwLock<Option<(Instant, HealthStatus)>> {
    HEALTH_CACHE.get_or_init(|| RwLock::new(None))
}

/// 健康检查响应体
#[derive(Serialize, Clone, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HealthStatus {
    pub status: String,
    pub version: String,
    /// 数据库连通性："UP" / "DOWN"
    pub db: String,
    /// 共享态存储连通性："UP" / "DOWN"
    /// redis 档 = Redis PING；local 档该字段反映共享态存储（业务库）连通性
    pub redis: String,
    /// 外部依赖聚合状态："UP" / "DEGRADED" / "DOWN"
    ///
    /// **仅 `[health].external_probes != off` 时出现**（默认 off ⇒ 字段缺省，响应体与
    /// 改造前逐字节等价）。刻意**不**并入 [`Self::status`]：AI/邮件/回调是可选依赖，
    /// 它们不可达不该让编排层把一个业务正常的实例摘流；需要据此摘流的部署自行判定
    /// 本字段。聚合口径见 [`crate::handler::health_probes::aggregate_status`]。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_status: Option<String>,
    /// 逐个外部依赖的探测明细（名称 + 状态 + 耗时 + **脱敏**说明）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external: Option<Vec<crate::handler::health_probes::ExternalProbeVo>>,
}

/// GET /health
/// 健康检查接口（免鉴权）
/// 真实探测 DB 与 Redis 连通性，避免"伪健康"（P0-New-5）
///
/// R6-PERF-23：增加 5 秒 TTL 缓存，防止 K8s/Consul 高频探针（每秒 N 次）
/// 直接打爆 DB ping 和 Redis PING。缓存过期前所有请求直接返回上次结果，
/// 牺牲最多 5 秒状态延迟换取后端依赖保护。
///
/// 批七十二 B3（AGENTS #5）：可选聚合**外部依赖**探针（邮件/AI/存储/WebHook/IP 库）。
/// 外部探针与核心探针**分档缓存**（默认 30s vs 5s）、同档位内互斥成轮，
/// 且在 `off` 档位下根本不会被调用 —— 详见 [`crate::handler::health_probes`]。
#[utoipa::path(
    get,
    path = "/health",
    responses(
        (status = 200, description = "健康检查结果（DB/Redis 连通性，可选外部依赖明细）", body = AjaxResult<HealthStatus>),
    ),
    security(()),
    tag = "monitor-health"
)]
pub async fn health(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<HealthStatus>, AppError> {
    let mut status = core_status(&state).await;
    if let Some(probes) = crate::handler::health_probes::external_probes(&state).await {
        status.external_status =
            Some(crate::handler::health_probes::aggregate_status(&probes).to_string());
        status.external = Some(probes);
    }
    Ok(AjaxResult::success(status))
}

/// GET /ready —— 就绪探针（readinessProbe 专用，b278 AI-2）。
///
/// 与 `/health` 的语义分野：
/// - `/health` 是 liveness + 诊断，**恒 200**（DB DOWN 也在 body 里报 DEGRADED），
///   让 K8s/Consul 能看到细节而不误杀实例——DB 抖动时若 liveness 转 503 会重启全部
///   副本并雪崩。
/// - `/ready` 只回答"这个实例现在能不能服务请求"：DB 或共享态存储任一 DOWN ⇒ **503**，
///   K8s readinessProbe 据此把坏实例从 Service Endpoint 摘除；全 UP ⇒ 200。
///
/// 刻意**实时探测、不读 `/health` 的 5 秒缓存**：缓存会让摘流延迟最多一个 TTL，且缓存中
/// 上一轮的陈旧 UP 会让一个已经连不上 DB 的实例继续接流量。开销由探针周期（默认 10s）
/// 自然限制，不存在 `/health` 那类高频打爆依赖的问题。
///
/// 不卷入外部探针（AI/邮件/WebHook）：它们不可达不该让业务正常的实例被摘流——这与
/// `HealthStatus::external_status` 的既有取舍一致。
pub async fn ready(State(state): State<Arc<AppState>>) -> impl axum::response::IntoResponse {
    use axum::Json;

    let status = probe_core_status(&state).await;
    let code = ready_status_code(&status.db, &status.redis);
    // body 保持最小且无 PII（只含状态字符串），探针只看 HTTP code，运维 debug 可读 body
    (
        code,
        Json(serde_json::json!({
            "status": status.status,
            "db": status.db,
            "sharedStore": status.redis,
        })),
    )
}

/// `/ready` 的 HTTP 判据（纯函数，可真值表证伪）。
///
/// DB 或共享态存储任一非 `"UP"` ⇒ 503（K8s 摘流）；两者全 UP ⇒ 200。
/// 抽成纯函数让"DB DOWN 必 503"无需构造 mock AppState 即可测试。
fn ready_status_code(db: &str, shared_store: &str) -> axum::http::StatusCode {
    if db == "UP" && shared_store == "UP" {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    }
}

/// 探测核心依赖（DB + 共享态存储）的**实时**结果，无缓存。
///
/// b278 AI-2：`/health`（liveness/诊断，恒 200）与 `/ready`（readiness，必须反映
/// 真实可用性）在此分叉——后者不能复用 `/health` 的 5 秒缓存：缓存会让摘流延迟最多
/// 5 秒，且缓存里上一轮的陈旧 UP 会把一个 DB 已断的实例继续留在 Endpoint 里。
async fn probe_core_status(state: &Arc<AppState>) -> HealthStatus {
    // 探测数据库连通性（ping 失败不 panic，记录 DOWN）
    let db_status = match state.db.ping().await {
        Ok(_) => "UP".to_string(),
        Err(e) => {
            tracing::error!(error = ?e, "健康检查：数据库 ping 失败");
            "DOWN".to_string()
        }
    };

    // 探测共享态存储连通性（SharedStore::ping）
    // - redis 档 = Redis PING（现状等价）；
    // - local 档 = 探测业务库 DB 可用性——`redis` 字段保留，此时反映的是
    //   共享态存储（业务库）的连通性（展示层档位适配，字段名不变兼容前端契约）
    let redis_status = match state.store.ping().await {
        Ok(_) => "UP".to_string(),
        Err(e) => {
            tracing::error!(error = ?e, "健康检查：共享态存储 ping 失败");
            "DOWN".to_string()
        }
    };

    let overall = if db_status == "UP" && redis_status == "UP" {
        "UP"
    } else {
        "DEGRADED"
    };

    HealthStatus {
        status: overall.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        db: db_status,
        redis: redis_status,
        external_status: None,
        external: None,
    }
}

/// 核心探测（DB + 共享态存储），带 5 秒 TTL 缓存（`/health` 专用）。
///
/// 缓存体**不含**外部探针字段（保持 `None`）：外部探针有自己的 30 秒 TTL，
/// 两者命中/刷新彼此独立，否则外部档位的缓存到期会被核心 5 秒 TTL 反复"重置"。
async fn core_status(state: &Arc<AppState>) -> HealthStatus {
    // 先查缓存：未过期则直接返回
    {
        let cache = health_cache().read().await;
        if let Some((ts, status)) = cache.as_ref()
            && ts.elapsed() < HEALTH_CACHE_TTL
        {
            return status.clone();
        }
    }

    // 缓存过期或不存在，执行真实健康检查
    let status = probe_core_status(state).await;

    // 更新缓存（即使写入失败也不影响本次响应）
    {
        let mut cache = health_cache().write().await;
        *cache = Some((Instant::now(), status.clone()));
    }

    status
}

// ==================== Prometheus 指标端点 ====================

/// 进程启动时刻（由 [`mark_process_start`] 在 `router::build_app` 装配时打点）
///
/// 缺陷史（b72 e2e F135 实测红）：此前只在**首次 `/metrics` 抓取**时才
/// `START_TIME.get_or_init(Instant::now)` ⇒ "uptime" 实际是"距第一次抓取多久"，
/// 冷启动后的第一抓恒为 `0`，早于首抓的存活时间被整个吞掉；探针/看板据此会把
/// 一个已经跑了几分钟的实例读成"刚起 0 秒"。打点搬到路由装配点即恢复字面语义。
static START_TIME: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// 打点进程启动时刻（幂等：重复调用不会重置已记录的起点）
pub fn mark_process_start() {
    START_TIME.get_or_init(Instant::now);
}

/// 当前 uptime 秒数（未打点时按此刻兜底，绝不再返回"从首抓起算"的假 0）
fn uptime_seconds() -> u64 {
    START_TIME.get_or_init(Instant::now).elapsed().as_secs()
}

/// 管理端健康页使用的平台运维指标摘要（b138）。
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MetricsSummary {
    /// 数据库后端（sqlite / mysql / postgres）
    pub db_backend: String,
    /// 数据库连通性（`SELECT 1` 是否成功）
    pub db_connected: bool,
    /// 进程运行时长（秒）
    pub uptime_seconds: u64,
    /// 进程常驻内存（字节）
    pub rss_bytes: u64,
    /// 进程虚拟内存（字节）
    pub vms_bytes: u64,
}

/// GET /monitor/metrics-summary
///
/// 与 [`metrics`] **同源**（同一组采集函数），但走正常的管理端鉴权链。
///
/// 为什么不复用 `/metrics`：那是可选的**运维令牌**通道（`[monitor].metrics_token`，
/// 比对的是运维配置值而不是用户 JWT），浏览器永远拿不到该令牌 ⇒ 运维一旦启用它，
/// 健康页的指标区就永久空白（b138 取证：前端裸 `fetch` 不带 `Authorization`，
/// 后端在配置令牌后对一切未带该令牌的请求直接 401）。
///
/// 本端点与 `/monitor/server`、`/monitor/db-pool` 同属平台运维面：走
/// [`crate::middleware::platform_guard::platform_only_guard`] + `monitor:health:list`
/// （`monitor:health:` 前缀已在 `PLATFORM_ONLY_PERM_PREFIXES` 登记）。指标是进程级事实，
/// 没有租户语义，因此租户操作者一律 403——与主机指标同一口径。
#[utoipa::path(
    get,
    path = "/monitor/metrics-summary",
    responses(
        (status = 200, description = "查询成功", body = AjaxResult<MetricsSummary>),
        (status = 403, description = "租户操作者不可见平台运维指标"),
    ),
    tag = "monitor-health"
)]
pub async fn metrics_summary(
    State(state): State<Arc<AppState>>,
) -> Result<AjaxResult<MetricsSummary>, AppError> {
    let (rss, vms) = process_memory();
    Ok(AjaxResult::success(MetricsSummary {
        db_backend: db_backend_name(&state.db).to_string(),
        db_connected: db_is_connected(&state.db).await,
        uptime_seconds: uptime_seconds(),
        rss_bytes: rss,
        vms_bytes: vms,
    }))
}

/// GET /metrics
///
/// Prometheus 文本格式指标端点（免鉴权），供监控系统采集。
/// 暴露指标：
/// - stepby_uptime_seconds：进程运行时长
/// - stepby_process_resident_memory_bytes / stepby_process_virtual_memory_bytes：进程内存
/// - stepby_db_backend：数据库后端类型（sqlite/mysql/postgres，info 标签）
/// - stepby_db_connected：数据库连通性（1=已连接 0=未连接）
/// - stepby_db_pool_size / idle / busy：连接池容量指标（G-12，取值与
///   /monitor/db-pool 共用 [`crate::handler::monitor_server_handler::db_pool_gauges`]；
///   sea-orm 2.0 已公开方言 getter，无 sqlx 池的变体诚实降级为 0）
/// - stepby_outbound_requests_total / _duration_seconds：**组件级**出站与后台任务指标
///   （component 维度：`mail` / `sms` / `im_robot` / `webhook` / `ai` / `oauth_token` /
///   `oauth_userinfo` / `storage:{kind}:{op}` / `bg:{label}` / `probe:{name}`…，
///   outcome 维度：ok / error / timeout / rejected / panic），AGENTS #4 的落地面；
///   `probe:*` 由 [`crate::handler::health_probes`] 在每次外部依赖探活后写入
/// - stepby_resource_gate_permits / _available_permits / _decisions_total：重资源入口
///   （整库备份、数据包导出、合规报表、归档下载、批量导入）的**背压可观测面**
///   （b89，[`crate::common::resource_gate`]；采集面由 `HeavyEntry::ALL` 派生，
///   没有这一组时"备份有时候点不动"只能靠用户报上来）
///
/// 无 Grafana/Prometheus 时仍可 `curl http://localhost:8080/metrics` 查看文本格式指标。
#[utoipa::path(
    get,
    path = "/metrics",
    responses(
        (status = 200, description = "Prometheus 文本格式指标", content_type = "text/plain"),
        (status = 401, description = "已配置 metrics_token 且 Authorization 校验失败"),
    ),
    security(()),
    tag = "monitor-health"
)]
pub async fn metrics(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Result<String, AppError> {
    // 可选指标鉴权（向后兼容）：
    // 仅当配置 monitor.metrics_token（或环境变量 MONITOR_METRICS_TOKEN）非空时才要求
    // `Authorization: Bearer <token>`；未配置时保持匿名可访问（便于本地 curl / Prometheus 无配置拉取）。
    // 生产环境建议配置该 token，或在反向代理层限制 /metrics 来源 IP。
    let expected_token = &state.config.monitor.metrics_token;
    if !expected_token.is_empty() {
        let ok = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v == format!("Bearer {}", expected_token))
            .unwrap_or(false);
        if !ok {
            return Err(AppError::unauthorized("metrics token required"));
        }
    }

    let uptime = uptime_seconds();
    let (rss, vms) = process_memory();
    let db_backend_name = db_backend_name(&state.db);
    let db_connected = db_is_connected(&state.db).await;

    let mut s = String::new();
    // uptime
    s.push_str("# HELP stepby_uptime_seconds 进程运行时长（秒）\n");
    s.push_str("# TYPE stepby_uptime_seconds gauge\n");
    s.push_str(&format!("stepby_uptime_seconds {}\n", uptime));
    // 进程内存
    s.push_str("# HELP stepby_process_resident_memory_bytes 进程常驻内存（字节）\n");
    s.push_str("# TYPE stepby_process_resident_memory_bytes gauge\n");
    s.push_str(&format!("stepby_process_resident_memory_bytes {}\n", rss));
    s.push_str("# HELP stepby_process_virtual_memory_bytes 进程虚拟内存（字节）\n");
    s.push_str("# TYPE stepby_process_virtual_memory_bytes gauge\n");
    s.push_str(&format!("stepby_process_virtual_memory_bytes {}\n", vms));
    // 进程信息
    s.push_str("# HELP stepby_process_info 进程信息（version=后端版本）\n");
    s.push_str("# TYPE stepby_process_info gauge\n");
    s.push_str(&format!(
        "stepby_process_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    ));
    // DB 后端类型指标
    s.push_str("# HELP stepby_db_backend 数据库后端类型（sqlite/mysql/postgres）\n");
    s.push_str("# TYPE stepby_db_backend gauge\n");
    s.push_str(&format!(
        "stepby_db_backend{{backend=\"{}\"}} 1\n",
        db_backend_name
    ));
    // DB 连通性指标
    s.push_str("# HELP stepby_db_connected 数据库连通性（1=已连接 0=未连接）\n");
    s.push_str("# TYPE stepby_db_connected gauge\n");
    s.push_str(&format!(
        "stepby_db_connected{{backend=\"{}\"}} {}\n",
        db_backend_name,
        if db_connected { 1 } else { 0 }
    ));

    // G-12：连接池容量指标（size/idle/busy，与 /monitor/db-pool 共用取值逻辑）
    let (pool_kind, pool_size, num_idle) =
        crate::handler::monitor_server_handler::db_pool_gauges(&state.db);
    let pool_busy = pool_size.saturating_sub(num_idle);
    s.push_str("# HELP stepby_db_pool_size 连接池当前连接总数\n");
    s.push_str("# TYPE stepby_db_pool_size gauge\n");
    s.push_str(&format!(
        "stepby_db_pool_size{{backend=\"{pool_kind}\"}} {pool_size}\n"
    ));
    s.push_str("# HELP stepby_db_pool_idle 连接池空闲连接数\n");
    s.push_str("# TYPE stepby_db_pool_idle gauge\n");
    s.push_str(&format!(
        "stepby_db_pool_idle{{backend=\"{pool_kind}\"}} {num_idle}\n"
    ));
    s.push_str("# HELP stepby_db_pool_busy 连接池繁忙连接数（size - idle）\n");
    s.push_str("# TYPE stepby_db_pool_busy gauge\n");
    s.push_str(&format!(
        "stepby_db_pool_busy{{backend=\"{pool_kind}\"}} {pool_busy}\n"
    ));

    // 业务 HTTP 指标（request counter + duration histogram，由 monitoring_middleware 写入）
    s.push_str(&state.observability.metrics.render_prometheus());

    // 共享态存储运行指标（按档位适配展示；best-effort：失败则不输出该组指标）
    s.push_str(&collect_shared_store_prometheus(&state).await);

    // b89：重资源入口闸口指标（上限/可用/结局三条量，采集面 = HeavyEntry::ALL）
    s.push_str(&crate::common::resource_gate::render_prometheus());

    // b149：字段加密结局指标（写侧 5 档 / 读侧 4 档，采集面 = SealOutcome::ALL、
    // UnsealOutcome::ALL）。"密钥没配"与"密钥坏了"与"本来就是明文"在界面与日志上
    // 都曾同形，只有计数分档才能让人判断该配密钥、该恢复旧 key_id，还是什么都不用做。
    s.push_str(&crate::common::encrypted_value::render_prometheus());

    // b149：共享态读写的结局三态指标（读 hit/miss/unavailable、窗口
    // acquired/contended/unavailable、写 done/failed，采集面 = Site::ALL）。
    // 「存储坏了」被读成「未命中 / 没抢到」时，界面与日志同时表现为"一切正常但功能没做"，
    // 只有分档计数能让人判断这是缓存效果打折、还是提醒整轮停发。
    s.push_str(&crate::common::store_outcome::render_prometheus());

    // b154：裸 SQL 单元格类型阶梯的结局计数（hit / null / unreadable + 去重列数）。
    // "报表有些列是空的"本来是唯一能被看见的症状，而"这格真的是 NULL"与"驱动解不出这个列型"
    // 在那个症状里逐字节同形；分档计数 + 去重面宽度才能区分"一次坏查询扫了上万格"与"一批列都坏"。
    s.push_str(&crate::common::raw_cell::render_prometheus());

    // b156：WebSocket 定向队列的三条量（承诺 = 每连接容量 / 事实 = 在册连接数与
    // **最紧那条**还剩几格 / 结局 = delivered｜dropped_full｜closed 累计）。
    // 快照必须在渲染时现取：缓存一份"上一次的排队深度"会把观测面变回一个静默的闸
    // （AGENTS A.2「背压只有客户端能看见 = 背压被藏了起来」在 WS 侧的断面）。
    s.push_str(&crate::common::ws_queue::render_prometheus(
        state.ws_queue_snapshot(),
    ));

    // b683（R2）：跨实例 WS 总线可观测性（发布队列容量/深度/丢弃、发布结局与订阅端数、
    // 订阅生命周期/重连原因/活跃订阅、远端帧与远端逐连接投递）。固定标签枚举，无高基数，
    // 不暴露 origin/user_id/payload；local 档无总线时仍输出 0 值族便于发现"未启用"。
    s.push_str(&crate::common::ws_realtime_metrics::render_prometheus(
        state.ws_realtime_queue_snapshot(),
    ));

    // b156：看板/用户统计**读点结局**两态（采集面 = `Item::ALL × Outcome::ALL`）。
    // 这一族立项是因为看板此前把「读不出来」直接折成 0 与空数组：首页写着"用户总数 0"
    // 「最近操作日志无」，而事实是那一次查询失败——界面、日志、指标三层同时全绿。
    // 逐点 `Option` 只解决"坏一路不牵连其余"，不解决"这一格为什么空"；
    // 只有分档计数能让人判断该查数据库还是查数据本身（AGENTS ㊷① 在后端产出侧的断面）。
    s.push_str(&crate::common::dashboard_outcome::render_prometheus());

    // b156：令牌绑定判定的结局计数（采集面 = `Site::ALL × Verdict::LABELS`）。
    // 吊销链把「绑定解不开」折成「这个令牌不属于该客户端」时，症状是「解绑/停用/删除客户端
    // 之后，令牌照旧能用」——不报错、不留痕、界面全绿。五档里只有 `target` 会真删，
    // `unreadable` / `read_failed` 必须有自己的数，运维才能判断该修密钥存储还是该查数据本身
    // （AGENTS 69(a)「读不出来 ≠ 没有这件事」在吊销侧的断面）。
    s.push_str(&crate::common::token_binding::render_prometheus());

    // b157：策略类配置键的读取结局三态 + 兜底来源分流（采集面 = `ReadOutcome::ALL`
    // 与 `FallbackKind::ALL`）。这一族立项是因为闸门类键（强改密 / 口令有效期 / IP 黑名单 /
    // 告警阈值）把「存储抖动」折成「这个开关是关的」——一次 Redis 不可用就把整层准入判定
    // 静默关掉，而管理端、日志、指标三层同时全绿。`stale_snapshot`（沿用最后一次已生效的
    // 策略）与 `never_read`（本进程从未成功读过 ⇒ 落回代码默认档）给运维的动作相反，
    // 所以必须有两个数而不是一个"回退了"的数（AGENTS 69(a) 在配置读侧的断面）。
    s.push_str(&crate::common::config_policy::render_prometheus());

    // b682：可插拔 MQ outbox 结局/积压指标（enqueued/published/failed/retry/dead、
    // pending、oldest_pending_age；固定指标族无高基数标签，不暴露 payload/连接串）。
    s.push_str(&crate::service::mq_service::metrics::render_prometheus());

    Ok(s)
}

/// 共享态存储运行指标 → Prometheus gauge（best-effort，失败返回空串不影响整体输出）
///
/// 展示层档位适配（非语义分叉）：trait 的 `info_summary` 两实现各自自洽——
/// - redis 档 = INFO 原文 → 按行解析为既有 gauge（现状等价）；
/// - local 档 = 计数文本（`mode=local kv_entries=N ...`，非 INFO 格式）→
///   输出 `stepby_shared_store_kind{kind="local"} 1` + 条目计数 gauge。
async fn collect_shared_store_prometheus(state: &Arc<AppState>) -> String {
    let info_text: String = match state.store.info_summary().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "/metrics 采集共享态存储 info_summary 失败，跳过该组指标");
            return String::new();
        }
    };

    // local 档：info_summary 返回可读计数文本（非 INFO 格式），按 kind() 分支展示
    if state.store.kind() != "redis" {
        let mut map = std::collections::HashMap::new();
        for pair in info_text.split_whitespace() {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        let mut s = String::new();
        s.push_str("# HELP stepby_shared_store_kind 共享态存储档位（1=当前档位生效）\n");
        s.push_str("# TYPE stepby_shared_store_kind gauge\n");
        s.push_str(&format!(
            "stepby_shared_store_kind{{kind=\"{}\"}} 1\n",
            state.store.kind()
        ));
        // 条目计数（kv_entries 解析失败则跳过，不影响 kind 指标）
        if let Some(v) = map.get("kv_entries").and_then(|v| v.parse::<f64>().ok()) {
            s.push_str(
                "# HELP stepby_shared_store_kv_entries 共享态存储条目数（sys_shared_kv 行数）\n",
            );
            s.push_str("# TYPE stepby_shared_store_kv_entries gauge\n");
            s.push_str(&format!(
                "stepby_shared_store_kv_entries {}\n",
                format_gauge(v)
            ));
        }
        return s;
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
    let num = |k: &str| map.get(k).and_then(|v| v.parse::<f64>().ok());

    let mut s = String::new();
    // 仅在取值成功时输出对应 gauge，保证单行格式正确。
    if let Some(v) = num("uptime_in_seconds") {
        s.push_str(&format!(
            "stepby_redis_uptime_seconds {}\n",
            format_gauge(v)
        ));
    }
    if let Some(v) = num("connected_clients") {
        s.push_str(&format!("stepby_redis_connected_clients {}\n", v));
    }
    if let Some(v) = num("used_memory") {
        s.push_str(&format!("stepby_redis_used_memory_bytes {}\n", v));
    }
    if let Some(v) = num("used_memory_peak") {
        s.push_str(&format!("stepby_redis_used_memory_peak_bytes {}\n", v));
    }
    if let Some(v) = num("keyspace_hits") {
        s.push_str(&format!("stepby_redis_keyspace_hits {}\n", v));
    }
    if let Some(v) = num("keyspace_misses") {
        s.push_str(&format!("stepby_redis_keyspace_misses {}\n", v));
    }
    if let Some(v) = num("total_commands_processed") {
        s.push_str(&format!("stepby_redis_commands_processed {}\n", v));
    }
    if let Some(v) = num("total_net_input_bytes") {
        s.push_str(&format!("stepby_redis_net_input_bytes {}\n", v));
    }
    if let Some(v) = num("total_net_output_bytes") {
        s.push_str(&format!("stepby_redis_net_output_bytes {}\n", v));
    }
    s
}

/// 格式化 gauge 数值（整数打印不带小数点）
fn format_gauge(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// 获取数据库后端类型名称
fn db_backend_name(db: &sea_orm::DatabaseConnection) -> &'static str {
    use sea_orm::DatabaseBackend;
    match db.get_database_backend() {
        DatabaseBackend::Sqlite => "sqlite",
        DatabaseBackend::MySql => "mysql",
        DatabaseBackend::Postgres => "postgres",
        backend => unreachable!("unknown backend: {backend:?}"),
    }
}

/// 探测数据库连通性（通过 ping）
async fn db_is_connected(db: &sea_orm::DatabaseConnection) -> bool {
    db.ping().await.is_ok()
}

/// 采集当前进程的常驻内存与虚拟内存（字节）
///
/// 仅刷新当前进程而非 System::new_all()，避免遍历系统所有进程的开销
fn process_memory() -> (u64, u64) {
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().unwrap_or(sysinfo::Pid::from(0usize));
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    if let Some(proc) = sys.process(pid) {
        (proc.memory(), proc.virtual_memory())
    } else {
        (0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::ready_status_code;
    use axum::http::StatusCode;

    /// b278 AI-2：就绪判据真值表——DB 或共享态任一 DOWN ⇒ 503（K8s 摘流），
    /// 全 UP ⇒ 200。同时钉住"外部依赖不参与就绪判据"（该函数只接两个核心依赖参数）。
    #[test]
    fn ready_probe_returns_503_when_any_core_dependency_is_down() {
        use StatusCode as S;
        for (db, store, expected) in [
            ("UP", "UP", S::OK),
            ("DOWN", "UP", S::SERVICE_UNAVAILABLE),
            ("UP", "DOWN", S::SERVICE_UNAVAILABLE),
            ("DOWN", "DOWN", S::SERVICE_UNAVAILABLE),
            ("DEGRADED", "UP", S::SERVICE_UNAVAILABLE),
        ] {
            assert_eq!(
                ready_status_code(db, store),
                expected,
                "db={db} store={store} 的就绪码应为 {expected}"
            );
        }
    }
}
