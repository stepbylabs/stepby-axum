// stepby-axum/src/service/mq_service.rs
//! 可插拔消息队列（MQ）运行时（b682，路线图 M1–M3 最小闭环）。
//!
//! 能力边界（如实声明）：
//! - `[mq].provider = "off"`（默认）⇒ 不建连、不启 worker、入队零写入，与改造前等价；
//! - `[mq].provider = "redis_stream"` ⇒ 领域事件在业务事务内写 `sys_event_outbox`，
//!   后台 dispatcher 按租约领取并 `XADD` 到 Redis Stream（真实驱动，非占位）；
//! - b685 起可选外部驱动 `rabbitmq` / `kafka` / `nats`（分别由 Cargo feature
//!   `mq-rabbitmq` / `mq-kafka` / `mq-nats` 条件编译，见 `mq_drivers.rs`）；
//!   未编译的 provider 在启动校验 fail-closed 拒绝，绝不暴露假分支；
//! - 当前只发布已冻结的租户生命周期事件（见 `event_outbox_service::ALL_EVENTS`）；
//!
//! 投递语义：**至少一次**（outbox 标记 `published` 与 `XADD` 之间存在窄重复窗口，
//! 下游必须按线消息顶层 `id` 幂等去重）；失败按指数退避重试，超过 `max_attempts`
//! 进入 `dead` 并保留行，`off → 再启用` 不丢未完成/死信行。
//!
//! 多租户 / 事务边界：租户生命周期事件由平台操作者触发，`tenant_id` 取事件主体租户 ID
//! 便于下游过滤与审计；业务写与 outbox INSERT 共用调用方事务（`enqueue_envelope_conn`），
//! 事务回滚则 outbox 行一并回滚。

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use chrono::NaiveDateTime;
use futures::FutureExt;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::features::FeatureSet;
use crate::config::settings::{MqConfig, MqProvider, RedisConfig};
use crate::entity::sys_event_outbox::{
    ActiveModel as OutboxActiveModel, Column as OutboxColumn, Entity as SysEventOutbox,
};
use crate::service::event_outbox_service::build_envelope;

/// outbox 状态：待投递
pub const OUTBOX_STATUS_PENDING: &str = "pending";
/// outbox 状态：已投递
pub const OUTBOX_STATUS_PUBLISHED: &str = "published";
/// outbox 状态：死信（达到 max_attempts）
pub const OUTBOX_STATUS_DEAD: &str = "dead";

/// Redis 建连/命令超时（与 ws_realtime_service / db::redis 同量级）
const MQ_REDIS_TIMEOUT: Duration = Duration::from_secs(5);
/// 失败重试基础退避（秒）；指数增长，封顶 300s
const MQ_RETRY_BASE_SECS: i64 = 5;
const MQ_RETRY_MAX_SECS: i64 = 300;
/// last_error 列宽 512；留余量截断，避免驱动报错串撑破列
const LAST_ERROR_MAX_CHARS: usize = 480;

/// MQ 指标（固定指标族，无高基数标签；接在 `/metrics` 末尾）
pub mod metrics {
    use super::*;

    static ENQUEUED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static PUBLISHED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static FAILED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static RETRY_TOTAL: AtomicU64 = AtomicU64::new(0);
    static DEAD_TOTAL: AtomicU64 = AtomicU64::new(0);
    static DISPATCH_ERROR_TOTAL: AtomicU64 = AtomicU64::new(0);
    static PENDING_GAUGE: AtomicI64 = AtomicI64::new(0);
    static OLDEST_PENDING_AGE_SECS: AtomicU64 = AtomicU64::new(0);

    pub fn record_enqueued() {
        ENQUEUED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_published() {
        PUBLISHED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_failed() {
        FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_retry() {
        RETRY_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_dead() {
        DEAD_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn record_dispatch_error() {
        DISPATCH_ERROR_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    pub fn set_backlog(pending: i64, oldest_age_secs: u64) {
        PENDING_GAUGE.store(std::cmp::max(pending, 0), Ordering::Relaxed);
        OLDEST_PENDING_AGE_SECS.store(oldest_age_secs, Ordering::Relaxed);
    }
    /// 指标快照（具名结构，避免超长元组触发复杂度告警）
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MqMetricsSnapshot {
        pub enqueued: u64,
        pub published: u64,
        pub failed: u64,
        pub retry: u64,
        pub dead: u64,
        pub dispatch_errors: u64,
        pub pending: i64,
        pub oldest_pending_age_secs: u64,
    }

    pub fn snapshot() -> MqMetricsSnapshot {
        MqMetricsSnapshot {
            enqueued: ENQUEUED_TOTAL.load(Ordering::Relaxed),
            published: PUBLISHED_TOTAL.load(Ordering::Relaxed),
            failed: FAILED_TOTAL.load(Ordering::Relaxed),
            retry: RETRY_TOTAL.load(Ordering::Relaxed),
            dead: DEAD_TOTAL.load(Ordering::Relaxed),
            dispatch_errors: DISPATCH_ERROR_TOTAL.load(Ordering::Relaxed),
            pending: PENDING_GAUGE.load(Ordering::Relaxed),
            oldest_pending_age_secs: OLDEST_PENDING_AGE_SECS.load(Ordering::Relaxed),
        }
    }

    /// Prometheus 文本（固定指标族；`/metrics` 在 `render_prometheus()` 之后拼接）
    pub fn render_prometheus() -> String {
        let m = snapshot();
        let (enqueued, published, failed, retry, dead) =
            (m.enqueued, m.published, m.failed, m.retry, m.dead);
        let (errors, pending, oldest) = (m.dispatch_errors, m.pending, m.oldest_pending_age_secs);
        let mut s = String::new();
        s.push_str("# HELP stepby_mq_events_total 领域事件 outbox 结局计数（enqueued/published/failed/retry/dead）\n");
        s.push_str("# TYPE stepby_mq_events_total counter\n");
        s.push_str(&format!(
            "stepby_mq_events_total{{outcome=\"enqueued\"}} {enqueued}\n"
        ));
        s.push_str(&format!(
            "stepby_mq_events_total{{outcome=\"published\"}} {published}\n"
        ));
        s.push_str(&format!(
            "stepby_mq_events_total{{outcome=\"failed\"}} {failed}\n"
        ));
        s.push_str(&format!(
            "stepby_mq_events_total{{outcome=\"retry\"}} {retry}\n"
        ));
        s.push_str(&format!(
            "stepby_mq_events_total{{outcome=\"dead\"}} {dead}\n"
        ));
        s.push_str("# HELP stepby_mq_dispatch_errors_total dispatcher 轮询/数据库错误次数\n");
        s.push_str("# TYPE stepby_mq_dispatch_errors_total counter\n");
        s.push_str(&format!("stepby_mq_dispatch_errors_total {errors}\n"));
        s.push_str("# HELP stepby_mq_pending 当前待投递 outbox 行数（dispatcher 每轮刷新）\n");
        s.push_str("# TYPE stepby_mq_pending gauge\n");
        s.push_str(&format!("stepby_mq_pending {pending}\n"));
        s.push_str("# HELP stepby_mq_oldest_pending_age_seconds 最老待投递行积压年龄（秒）\n");
        s.push_str("# TYPE stepby_mq_oldest_pending_age_seconds gauge\n");
        s.push_str(&format!("stepby_mq_oldest_pending_age_seconds {oldest}\n"));
        s
    }
}

/// MQ 发布端口：每个已实现 provider 提供真实驱动（不暴露未实现分支）。
#[async_trait::async_trait]
pub trait MessageQueuePublisher: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn publish(
        &self,
        topic: &str,
        event_id: &str,
        tenant_id: i64,
        event_type: &str,
        message: &str,
    ) -> Result<(), String>;
}

/// Redis Stream 真实驱动：`XADD <stream> MAXLEN ~ <max_len> * ...`
///
/// b692/b693：连接构造统一走 `RedisClientProvider`（与 `initialize`/Pub/Sub 同一份
/// `[redis]`/`[redis.tls]`/`[redis.sentinel]`/`[redis.cluster]` 拓扑）；Sentinel 模式下
/// 缓存当前主节点客户端，发布遇到连接错误或 READONLY 时清缓存、重新向 Sentinel 解析
/// 主节点并重试一次；Cluster 模式经 `ClusterConnection` 按槽路由 XADD（拓扑/重定向由
/// 集群连接自动处理），失败清缓存重建并重试一次。
pub struct RedisStreamPublisher {
    client_provider: crate::db::redis::RedisClientProvider,
    cached_client: tokio::sync::RwLock<Option<redis::Client>>,
    cached_cluster: tokio::sync::RwLock<Option<redis::cluster_async::ClusterConnection>>,
    stream: String,
    max_len: u64,
}

impl RedisStreamPublisher {
    pub fn new(redis: &RedisConfig, cfg: &MqConfig) -> Result<Self, String> {
        let client_provider =
            crate::db::redis::RedisClientProvider::from_config(redis).map_err(|e| e.to_string())?;
        Ok(Self {
            client_provider,
            cached_client: tokio::sync::RwLock::new(None),
            cached_cluster: tokio::sync::RwLock::new(None),
            stream: cfg.redis_stream_key(),
            max_len: cfg.redis_stream.max_len,
        })
    }

    fn build_xadd_cmd(
        &self,
        topic: &str,
        event_id: &str,
        tenant_id: i64,
        event_type: &str,
        message: &str,
    ) -> redis::Cmd {
        let mut cmd = redis::cmd("XADD");
        cmd.arg(&self.stream)
            .arg("MAXLEN")
            .arg("~")
            .arg(self.max_len)
            .arg("*")
            .arg("id")
            .arg(event_id)
            .arg("event")
            .arg(event_type)
            .arg("tenant")
            .arg(tenant_id)
            .arg("topic")
            .arg(topic)
            .arg("message")
            .arg(message);
        cmd
    }

    async fn resolve_client(&self) -> Result<redis::Client, String> {
        if let Some(client) = self.cached_client.read().await.clone() {
            return Ok(client);
        }
        let discovered = self
            .client_provider
            .client()
            .await
            .map_err(|e| format!("redis_discovery_failed: {e}"))?;
        *self.cached_client.write().await = Some(discovered.clone());
        Ok(discovered)
    }

    async fn resolve_cluster_connection(
        &self,
    ) -> Result<redis::cluster_async::ClusterConnection, String> {
        if let Some(conn) = self.cached_cluster.read().await.clone() {
            return Ok(conn);
        }
        let discovered =
            tokio::time::timeout(MQ_REDIS_TIMEOUT, self.client_provider.cluster_connection())
                .await
                .map_err(|_| "redis_connect_timeout".to_string())?
                .map_err(|e| format!("redis_connect_failed: {e}"))?;
        *self.cached_cluster.write().await = Some(discovered.clone());
        Ok(discovered)
    }

    async fn publish_once_cluster(
        &self,
        cluster: &redis::cluster_async::ClusterConnection,
        topic: &str,
        event_id: &str,
        tenant_id: i64,
        event_type: &str,
        message: &str,
    ) -> Result<(), String> {
        let mut conn = cluster.clone();
        let cmd = self.build_xadd_cmd(topic, event_id, tenant_id, event_type, message);
        tokio::time::timeout(MQ_REDIS_TIMEOUT, cmd.query_async::<String>(&mut conn))
            .await
            .map_err(|_| "redis_xadd_timeout".to_string())?
            .map_err(|e| format!("redis_xadd_failed: {e}"))?;
        Ok(())
    }

    async fn publish_once(
        &self,
        client: &redis::Client,
        topic: &str,
        event_id: &str,
        tenant_id: i64,
        event_type: &str,
        message: &str,
    ) -> Result<(), String> {
        let mut conn =
            tokio::time::timeout(MQ_REDIS_TIMEOUT, client.get_multiplexed_async_connection())
                .await
                .map_err(|_| "redis_connect_timeout".to_string())?
                .map_err(|e| format!("redis_connect_failed: {e}"))?;
        let cmd = self.build_xadd_cmd(topic, event_id, tenant_id, event_type, message);
        tokio::time::timeout(MQ_REDIS_TIMEOUT, cmd.query_async::<String>(&mut conn))
            .await
            .map_err(|_| "redis_xadd_timeout".to_string())?
            .map_err(|e| format!("redis_xadd_failed: {e}"))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl MessageQueuePublisher for RedisStreamPublisher {
    fn provider_name(&self) -> &'static str {
        MqProvider::RedisStream.as_str()
    }

    async fn publish(
        &self,
        topic: &str,
        event_id: &str,
        tenant_id: i64,
        event_type: &str,
        message: &str,
    ) -> Result<(), String> {
        if self.client_provider.is_cluster() {
            let mut last_err = String::new();
            for attempt in 0..2u8 {
                let cluster = self.resolve_cluster_connection().await?;
                match self
                    .publish_once_cluster(&cluster, topic, event_id, tenant_id, event_type, message)
                    .await
                {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        last_err = err;
                        // 清缓存：拓扑变化/节点切换后重新向种子节点建立集群连接。
                        *self.cached_cluster.write().await = None;
                        if attempt + 1 >= 2 {
                            break;
                        }
                    }
                }
            }
            return Err(last_err);
        }
        let sentinel = self.client_provider.is_sentinel();
        let max_attempts = if sentinel { 2 } else { 1 };
        let mut last_err = String::new();
        for attempt in 0..max_attempts {
            let client = self.resolve_client().await?;
            match self
                .publish_once(&client, topic, event_id, tenant_id, event_type, message)
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = err;
                    // 清掉缓存：Sentinel 模式下旧 Client 指向的主节点可能已降级/下线；
                    // 直连模式同样清缓存不影响既有单次失败语义（下次重建等价）。
                    *self.cached_client.write().await = None;
                    if attempt + 1 >= max_attempts {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }
}

/// 运行时 MQ 服务句柄（常驻 AppState；`off` 时入队是显式 no-op 快速返回）。
pub struct MqService {
    config: MqConfig,
    redis: RedisConfig,
    instance_id: String,
    /// 平台层 `[features]` 天花板（按实例注入，便于集成测试独立配置；
    /// 租户事件入队按 `platform_features.narrowed_by(套餐).is_on("mq.outbound")` 判定）。
    platform_features: FeatureSet,
}

impl MqService {
    pub fn new(config: &MqConfig, redis: &RedisConfig, platform_features: FeatureSet) -> Self {
        // 启动校验已 fail-closed；这里对非法值按 off 处理只影响单测直构，绝不产生假投递。
        let instance_id = format!(
            "{}-{}",
            std::env::var("HOSTNAME").unwrap_or_else(|_| "stepby".to_string()),
            std::process::id()
        );
        Self {
            config: config.clone(),
            redis: redis.clone(),
            instance_id,
            platform_features,
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.is_enabled()
    }

    pub fn provider(&self) -> MqProvider {
        self.config.provider_enum().unwrap_or(MqProvider::Off)
    }

    pub fn config(&self) -> &MqConfig {
        &self.config
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 租户事件出站能力位判定（b684）：平台事件 `tenant_id = 0` 只受 `[mq].provider` 约束；
    /// 租户事件（`tenant_id != 0`）必须在同一事务连接上按「平台层天花板 ∩ 租户套餐」判定。
    ///
    /// 读侧故意**不过滤租户 `del_flag`**：`tenant.deleted` 事件在事务内先软删租户再入队，
    /// 若按存活租户查会落回平台层，导致开启套餐的租户反而丢掉删除事件（读-判-写共用同一
    /// 事实源）。租户行不存在 ⇒ fail-closed 拒绝，不回落平台层放行。
    async fn tenant_outbound_allowed<C: ConnectionTrait>(
        &self,
        conn: &C,
        tenant_id: i64,
    ) -> Result<bool, DbErr> {
        if tenant_id == 0 {
            return Ok(true);
        }
        if !self.platform_features.is_on("mq.outbound") {
            return Ok(false);
        }
        use crate::entity::sys_tenant::{Column as TenantColumn, Entity as SysTenant};
        use crate::entity::sys_tenant_package::{
            Column as TenantPackageColumn, Entity as SysTenantPackage,
        };
        // 只取 package_id，避免依赖实体全列（单测/迁移演化时更稳）。
        let tenant_row: Option<(Option<i64>,)> = SysTenant::find()
            .select_only()
            .column(TenantColumn::PackageId)
            .filter(TenantColumn::TenantId.eq(tenant_id))
            .into_tuple()
            .one(conn)
            .await?;
        let Some((package_id,)) = tenant_row else {
            return Ok(false);
        };
        let package_features = match package_id {
            Some(pid) if pid > 0 => {
                let package_row: Option<(Option<String>,)> = SysTenantPackage::find()
                    .select_only()
                    .column(TenantPackageColumn::Features)
                    .filter(TenantPackageColumn::PackageId.eq(pid))
                    .filter(TenantPackageColumn::DelFlag.eq("0"))
                    .into_tuple()
                    .one(conn)
                    .await?;
                FeatureSet::from_json(package_row.and_then(|(f,)| f).as_deref())
            }
            _ => FeatureSet::default(),
        };
        Ok(self
            .platform_features
            .narrowed_by(&package_features)
            .is_on("mq.outbound"))
    }

    /// 业务事务内入队：`provider = off` 直接 `Ok(false)`（零 SQL 零副作用）；
    /// 启用后先做租户能力位判定（b684），再 INSERT 与调用方业务写共用同一 `conn`，
    /// 事务回滚则 outbox 行回滚。
    pub async fn enqueue_envelope_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        tenant_id: i64,
        event_type: &str,
        data: serde_json::Value,
        occurred_at: NaiveDateTime,
    ) -> Result<bool, DbErr> {
        if !self.enabled() {
            return Ok(false);
        }
        if !self.tenant_outbound_allowed(conn, tenant_id).await? {
            return Ok(false);
        }
        let event_id = uuid::Uuid::new_v4().to_string();
        let envelope = build_envelope(event_type, data, occurred_at);
        let payload = serde_json::to_string(&envelope)
            .map_err(|e| DbErr::Custom(format!("mq_enqueue_serialize_failed: {e}")))?;
        let row = OutboxActiveModel {
            id: NotSet,
            event_id: Set(event_id),
            tenant_id: Set(tenant_id),
            event_type: Set(event_type.to_string()),
            payload: Set(payload),
            status: Set(OUTBOX_STATUS_PENDING.to_string()),
            attempts: Set(0),
            next_retry_at: Set(None),
            lease_owner: Set(None),
            lease_until: Set(None),
            last_error: Set(None),
            created_at: Set(occurred_at),
            published_at: Set(None),
        };
        SysEventOutbox::insert(row).exec(conn).await?;
        metrics::record_enqueued();
        Ok(true)
    }

    /// 启动 dispatcher（幂等由调用方 `initialize` 保证一次）。off 返回 false 零派生。
    pub fn start_dispatcher(
        self: &Arc<Self>,
        db: DatabaseConnection,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        if !self.enabled() {
            return false;
        }
        let publisher: Arc<dyn MessageQueuePublisher> = match self.provider() {
            MqProvider::Off => return false,
            MqProvider::RedisStream => match RedisStreamPublisher::new(&self.redis, &self.config) {
                Ok(p) => Arc::new(p) as Arc<dyn MessageQueuePublisher>,
                Err(e) => {
                    tracing::error!(error = %e, "MQ Redis Stream 驱动初始化失败，dispatcher 不启动");
                    return false;
                }
            },
            MqProvider::Rabbitmq => {
                #[cfg(feature = "mq-rabbitmq")]
                {
                    match crate::service::mq_drivers::RabbitMqPublisher::new(&self.config) {
                        Ok(p) => Arc::new(p) as Arc<dyn MessageQueuePublisher>,
                        Err(e) => {
                            tracing::error!(error = %e, "MQ RabbitMQ 驱动初始化失败，dispatcher 不启动");
                            return false;
                        }
                    }
                }
                #[cfg(not(feature = "mq-rabbitmq"))]
                {
                    tracing::error!(
                        "[mq].provider = rabbitmq 未在当前构建启用 feature mq-rabbitmq，dispatcher 不启动"
                    );
                    return false;
                }
            }
            MqProvider::Kafka => {
                #[cfg(feature = "mq-kafka")]
                {
                    match crate::service::mq_drivers::KafkaPublisher::new(&self.config) {
                        Ok(p) => Arc::new(p) as Arc<dyn MessageQueuePublisher>,
                        Err(e) => {
                            tracing::error!(error = %e, "MQ Kafka 驱动初始化失败，dispatcher 不启动");
                            return false;
                        }
                    }
                }
                #[cfg(not(feature = "mq-kafka"))]
                {
                    tracing::error!(
                        "[mq].provider = kafka 未在当前构建启用 feature mq-kafka，dispatcher 不启动"
                    );
                    return false;
                }
            }
            MqProvider::Nats => {
                #[cfg(feature = "mq-nats")]
                {
                    match crate::service::mq_drivers::NatsPublisher::new(&self.config) {
                        Ok(p) => Arc::new(p) as Arc<dyn MessageQueuePublisher>,
                        Err(e) => {
                            tracing::error!(error = %e, "MQ NATS 驱动初始化失败，dispatcher 不启动");
                            return false;
                        }
                    }
                }
                #[cfg(not(feature = "mq-nats"))]
                {
                    tracing::error!(
                        "[mq].provider = nats 未在当前构建启用 feature mq-nats，dispatcher 不启动"
                    );
                    return false;
                }
            }
        };
        let db_clone = db.clone();
        let service = Arc::clone(self);
        // fail_closed_guard EXEMPT：MQ outbox dispatcher（长驻循环）。
        // 停机：订阅 common::shutdown watch；单轮领取与发布均受租约/Redis 命令级超时限制，
        // 每轮 AssertUnwindSafe + catch_unwind 隔离 panic；失败按退避重试并有指标与 WARN；
        // 不阻塞业务请求，不给整条长驻循环套固定总超时（会到期退出导致投递永久失效）。
        tokio::spawn(async move {
            run_dispatcher_worker(db_clone, service, publisher, shutdown).await;
        });
        true
    }
}

/// 单轮 dispatch 统计（测试可断言）
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DispatchStats {
    pub claimed: usize,
    pub published: usize,
    pub retried: usize,
    pub dead: usize,
}

/// 退避秒数：5s, 10s, 20s ... 封顶 300s
pub fn retry_backoff_secs(failed_attempts: i32) -> i64 {
    let shift = failed_attempts.saturating_sub(1).clamp(0, 10) as u32;
    let raw = MQ_RETRY_BASE_SECS.saturating_mul(1_i64 << std::cmp::min(shift, 6));
    std::cmp::min(raw, MQ_RETRY_MAX_SECS)
}

/// 构造线消息：保留既有信封四字段 + 顶层 `id` / `attempt` / `topic`。
pub fn build_wire_message(
    payload_json: &str,
    event_id: &str,
    attempt: i32,
    topic: &str,
) -> Result<String, String> {
    let mut value: serde_json::Value =
        serde_json::from_str(payload_json).map_err(|e| format!("payload_json_invalid: {e}"))?;
    let obj = value
        .as_object_mut()
        .ok_or_else(|| "payload_envelope_not_object".to_string())?;
    obj.insert(
        "id".to_string(),
        serde_json::Value::String(event_id.to_string()),
    );
    obj.insert("attempt".to_string(), serde_json::json!(attempt));
    obj.insert(
        "topic".to_string(),
        serde_json::Value::String(topic.to_string()),
    );
    serde_json::to_string(&value).map_err(|e| format!("wire_serialize_failed: {e}"))
}

fn sanitize_error(err: &str) -> String {
    let cleaned: String = err.chars().filter(|c| !c.is_control()).collect();
    let truncated: String = cleaned.chars().take(LAST_ERROR_MAX_CHARS).collect();
    truncated
}

/// 执行一轮领取 + 投递（每行一次租约 CAS；单行成功/失败均按 `lease_owner` 条件写回）。
pub async fn dispatch_once<C: ConnectionTrait>(
    conn: &C,
    publisher: &dyn MessageQueuePublisher,
    cfg: &MqConfig,
    lease_owner: &str,
    now: NaiveDateTime,
) -> Result<DispatchStats, DbErr> {
    let mut stats = DispatchStats::default();
    let lease_until = now + chrono::Duration::seconds(cfg.lease_secs as i64);
    let candidates = SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
        .filter(
            Condition::any()
                .add(OutboxColumn::LeaseUntil.is_null())
                .add(OutboxColumn::LeaseUntil.lte(now)),
        )
        .filter(
            Condition::any()
                .add(OutboxColumn::NextRetryAt.is_null())
                .add(OutboxColumn::NextRetryAt.lte(now)),
        )
        .order_by(OutboxColumn::Id, Order::Asc)
        .limit(cfg.batch_size as u64)
        .all(conn)
        .await?;

    for row in candidates {
        let claim = SysEventOutbox::update_many()
            .col_expr(
                OutboxColumn::LeaseOwner,
                Expr::value(lease_owner.to_string()),
            )
            .col_expr(OutboxColumn::LeaseUntil, Expr::value(Some(lease_until)))
            .filter(OutboxColumn::Id.eq(row.id))
            .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
            .filter(
                Condition::any()
                    .add(OutboxColumn::LeaseUntil.is_null())
                    .add(OutboxColumn::LeaseUntil.lte(now)),
            )
            .exec(conn)
            .await?;
        if claim.rows_affected != 1 {
            continue; // 被其它实例抢走：不重复投递
        }
        stats.claimed += 1;
        let attempt = row.attempts.saturating_add(1);
        let topic = format!(
            "{}.{}",
            cfg.topic_prefix.trim().trim_end_matches('.'),
            row.event_type
        );
        let publish_result = match build_wire_message(&row.payload, &row.event_id, attempt, &topic)
        {
            Ok(message) => {
                publisher
                    .publish(
                        &topic,
                        &row.event_id,
                        row.tenant_id,
                        &row.event_type,
                        &message,
                    )
                    .await
            }
            Err(e) => Err(e),
        };

        match publish_result {
            Ok(()) => {
                let updated = SysEventOutbox::update_many()
                    .col_expr(
                        OutboxColumn::Status,
                        Expr::value(OUTBOX_STATUS_PUBLISHED.to_string()),
                    )
                    .col_expr(OutboxColumn::Attempts, Expr::value(attempt))
                    .col_expr(
                        OutboxColumn::LeaseOwner,
                        Expr::value(Option::<String>::None),
                    )
                    .col_expr(
                        OutboxColumn::LeaseUntil,
                        Expr::value(Option::<NaiveDateTime>::None),
                    )
                    .col_expr(OutboxColumn::LastError, Expr::value(Option::<String>::None))
                    .col_expr(OutboxColumn::PublishedAt, Expr::value(Some(now)))
                    .filter(OutboxColumn::Id.eq(row.id))
                    .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
                    .filter(OutboxColumn::LeaseOwner.eq(lease_owner.to_string()))
                    .exec(conn)
                    .await?;
                if updated.rows_affected == 1 {
                    stats.published += 1;
                    metrics::record_published();
                } else {
                    // 租约已过期且被其它实例接管：至少一次语义下由接管方负责结局
                    tracing::warn!(
                        event_id = %row.event_id,
                        event_type = %row.event_type,
                        "MQ 已投递但租约已易主，保留待接管方写回（下游按 id 幂等）"
                    );
                }
            }
            Err(err) => {
                let err_summary = sanitize_error(&err);
                metrics::record_failed();
                let next_status = if attempt >= cfg.max_attempts as i32 {
                    OUTBOX_STATUS_DEAD
                } else {
                    OUTBOX_STATUS_PENDING
                };
                let next_retry_at = if next_status == OUTBOX_STATUS_DEAD {
                    None
                } else {
                    Some(now + chrono::Duration::seconds(retry_backoff_secs(attempt)))
                };
                let updated = SysEventOutbox::update_many()
                    .col_expr(OutboxColumn::Status, Expr::value(next_status.to_string()))
                    .col_expr(OutboxColumn::Attempts, Expr::value(attempt))
                    .col_expr(OutboxColumn::NextRetryAt, Expr::value(next_retry_at))
                    .col_expr(
                        OutboxColumn::LeaseOwner,
                        Expr::value(Option::<String>::None),
                    )
                    .col_expr(
                        OutboxColumn::LeaseUntil,
                        Expr::value(Option::<NaiveDateTime>::None),
                    )
                    .col_expr(
                        OutboxColumn::LastError,
                        Expr::value(Some(err_summary.clone())),
                    )
                    .filter(OutboxColumn::Id.eq(row.id))
                    .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
                    .filter(OutboxColumn::LeaseOwner.eq(lease_owner.to_string()))
                    .exec(conn)
                    .await?;
                if updated.rows_affected == 1 {
                    if next_status == OUTBOX_STATUS_DEAD {
                        stats.dead += 1;
                        metrics::record_dead();
                    } else {
                        stats.retried += 1;
                        metrics::record_retry();
                    }
                }
                tracing::warn!(
                    event_id = %row.event_id,
                    event_type = %row.event_type,
                    attempt,
                    outcome = next_status,
                    provider = publisher.provider_name(),
                    error = %err_summary,
                    "MQ 投递失败（按退避重试/进死信）"
                );
            }
        }
    }

    // 积压观测：每轮扫描后刷新（失败不影响投递结论，沿用上一轮 gauge）。
    // b694：显式 match 分流——旧写法 `if let Ok(..)` 会把 Err 静默折叠（iflet_ok_scan 判红），
    // 刷新失败必须留下可观测出口（warn）而不是无声沿用旧 gauge。
    match SysEventOutbox::find()
        .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PENDING))
        .all(conn)
        .await
    {
        Ok(pending_rows) => {
            let oldest_age = pending_rows
                .iter()
                .map(|r| std::cmp::max((now - r.created_at).num_seconds(), 0) as u64)
                .max()
                .unwrap_or(0);
            metrics::set_backlog(pending_rows.len() as i64, oldest_age);
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "MQ 积压观测刷新失败（沿用上一轮 gauge，不影响本轮投递结论）"
            );
        }
    }
    Ok(stats)
}

async fn run_dispatcher_worker(
    db: DatabaseConnection,
    mq: Arc<MqService>,
    publisher: Arc<dyn MessageQueuePublisher>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let cfg = mq.config().clone();
    let interval = Duration::from_millis(cfg.poll_interval_ms.clamp(100, 60_000));
    tracing::info!(
        provider = publisher.provider_name(),
        poll_interval_ms = interval.as_millis() as u64,
        batch_size = cfg.batch_size,
        "MQ outbox dispatcher 已启动"
    );
    let mut failure_streak: u32 = 0;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let owner = mq.instance_id().to_string();
        let result = std::panic::AssertUnwindSafe(dispatch_once(
            &db,
            publisher.as_ref(),
            &cfg,
            &owner,
            crate::common::datetime::now_naive(),
        ))
        .catch_unwind()
        .await;
        let sleep_for = match result {
            Ok(Ok(stats)) => {
                failure_streak = 0;
                if stats.claimed > 0 {
                    tracing::debug!(
                        claimed = stats.claimed,
                        published = stats.published,
                        retried = stats.retried,
                        dead = stats.dead,
                        "MQ outbox 本轮投递完成"
                    );
                    // 有积压时立即进入下一轮（但仍通过 select 响应 shutdown）
                    Duration::from_millis(0)
                } else {
                    interval
                }
            }
            Ok(Err(e)) => {
                failure_streak = failure_streak.saturating_add(1);
                metrics::record_dispatch_error();
                let backoff_ms = std::cmp::min(
                    (interval.as_millis() as u64)
                        .saturating_mul(1u64 << std::cmp::min(failure_streak, 4)),
                    30_000,
                );
                let backoff = Duration::from_millis(backoff_ms);
                tracing::warn!(
                    error = %e,
                    failure_streak,
                    retry_after_ms = backoff.as_millis() as u64,
                    "MQ outbox dispatcher 本轮失败（退避重试，不影响业务请求）"
                );
                backoff
            }
            Err(_) => {
                failure_streak = failure_streak.saturating_add(1);
                metrics::record_dispatch_error();
                tracing::warn!(
                    failure_streak,
                    "MQ outbox dispatcher 单轮 panic 已隔离，继续后续轮次"
                );
                interval
            }
        };
        if sleep_for.is_zero() {
            tokio::task::yield_now().await;
        } else {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(sleep_for) => {}
            }
        }
    }
    tracing::info!("MQ outbox dispatcher 已停止");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::settings::MqRedisStreamConfig;
    use sea_orm::ConnectionTrait;

    async fn sqlite_with_outbox() -> DatabaseConnection {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        db.execute_unprepared(
            r#"CREATE TABLE sys_event_outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id VARCHAR(64) NOT NULL,
                tenant_id BIGINT NOT NULL DEFAULT 0,
                event_type VARCHAR(128) NOT NULL,
                payload TEXT NOT NULL,
                status VARCHAR(16) NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at DATETIME,
                lease_owner VARCHAR(128),
                lease_until DATETIME,
                last_error VARCHAR(512),
                created_at DATETIME NOT NULL,
                published_at DATETIME
            )"#,
        )
        .await
        .unwrap();
        db.execute_unprepared(
            r#"CREATE TABLE sys_tenant (
                tenant_id BIGINT PRIMARY KEY,
                package_id BIGINT
            )"#,
        )
        .await
        .unwrap();
        db.execute_unprepared(
            r#"CREATE TABLE sys_tenant_package (
                package_id BIGINT PRIMARY KEY,
                features TEXT,
                del_flag VARCHAR(4)
            )"#,
        )
        .await
        .unwrap();
        for tid in [1_i64, 9, 10, 11, 42] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, package_id) VALUES ({tid}, NULL)"
            ))
            .await
            .unwrap();
        }
        db
    }

    fn features_on() -> FeatureSet {
        FeatureSet::sanitized([("mq.outbound".to_string(), "on".to_string())])
    }

    fn features_off() -> FeatureSet {
        FeatureSet::default()
    }

    fn test_redis() -> RedisConfig {
        RedisConfig {
            url: "redis://127.0.0.1:6379/0".to_string(),
            cmd_timeout_secs: 3,
            tls: Default::default(),
            sentinel: Default::default(),
            cluster: Default::default(),
        }
    }

    fn enabled_cfg(max_attempts: u32) -> MqConfig {
        MqConfig {
            provider: "redis_stream".to_string(),
            max_attempts,
            batch_size: 50,
            lease_secs: 30,
            poll_interval_ms: 1000,
            redis_stream: MqRedisStreamConfig {
                stream: String::new(),
                max_len: 10_000,
            },
            ..Default::default()
        }
    }

    struct NeverPublisher;
    #[async_trait::async_trait]
    impl MessageQueuePublisher for NeverPublisher {
        fn provider_name(&self) -> &'static str {
            "redis_stream"
        }
        async fn publish(
            &self,
            _t: &str,
            _i: &str,
            _tid: i64,
            _e: &str,
            _m: &str,
        ) -> Result<(), String> {
            Err("broker_unreachable: test".to_string())
        }
    }

    struct OkPublisher;
    #[async_trait::async_trait]
    impl MessageQueuePublisher for OkPublisher {
        fn provider_name(&self) -> &'static str {
            "redis_stream"
        }
        async fn publish(
            &self,
            _t: &str,
            _i: &str,
            _tid: i64,
            _e: &str,
            _m: &str,
        ) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn config_provider_is_fail_closed_and_default_off() {
        let cfg = MqConfig::default();
        assert_eq!(cfg.provider_enum().unwrap(), MqProvider::Off);
        assert!(!cfg.is_enabled());
        assert!(cfg.validate_self(&test_redis()).is_ok());
        for bad in ["offx", ""] {
            let mut c = cfg.clone();
            c.provider = bad.to_string();
            assert!(c.provider_enum().is_err(), "{bad} 必须被严格拒绝");
            assert!(c.validate_self(&test_redis()).is_err());
        }
        // 外部驱动：feature 未编译必须解析期 fail-closed；已编译但未填 broker 配置
        // 必须在校验期拒绝启动（绝不允许带着空配置进入运行态）。
        for (name, compiled) in [
            ("rabbitmq", cfg!(feature = "mq-rabbitmq")),
            ("kafka", cfg!(feature = "mq-kafka")),
            ("nats", cfg!(feature = "mq-nats")),
        ] {
            let mut c = cfg.clone();
            c.provider = name.to_string();
            if compiled {
                assert!(c.provider_enum().is_ok(), "{name} 已编译应能解析");
                assert!(
                    c.validate_self(&test_redis()).is_err(),
                    "{name} 空连接配置必须被 validate_self 拒绝"
                );
            } else {
                assert!(
                    c.provider_enum().is_err(),
                    "{name} 未编译 feature 必须被严格拒绝"
                );
                assert!(c.validate_self(&test_redis()).is_err());
            }
        }
        // 启用 redis_stream 但 Redis URL 为占位符/非法协议 ⇒ 拒绝启动
        let mut c = cfg.clone();
        c.provider = "redis_stream".to_string();
        let mut r = test_redis();
        r.url = "redis://CHANGE_ME@127.0.0.1:6379/0".to_string();
        assert!(c.validate_self(&r).is_err());
        r.url = "http://127.0.0.1:6379".to_string();
        assert!(c.validate_self(&r).is_err());
        r.url = "redis://127.0.0.1:6379/0".to_string();
        assert!(c.validate_self(&r).is_ok());
        c.max_attempts = 0;
        assert!(c.validate_self(&test_redis()).is_err());
    }

    #[test]
    fn wire_message_contains_id_attempt_topic_and_keeps_envelope() {
        let env = build_envelope(
            "tenant.created",
            serde_json::json!({"tenantId": 7}),
            NaiveDateTime::default(),
        );
        let raw = serde_json::to_string(&env).unwrap();
        let wire: serde_json::Value = serde_json::from_str(
            &build_wire_message(&raw, "evt-1", 2, "stepby.events.tenant.created").unwrap(),
        )
        .unwrap();
        assert_eq!(wire["id"], "evt-1");
        assert_eq!(wire["attempt"], 2);
        assert_eq!(wire["event"], "tenant.created");
        assert_eq!(wire["topic"], "stepby.events.tenant.created");
        assert_eq!(wire["source"], "stepby");
        assert_eq!(wire["data"]["tenantId"], 7);
    }

    #[tokio::test]
    async fn off_provider_enqueues_zero_rows() {
        let db = sqlite_with_outbox().await;
        let mq = MqService::new(&MqConfig::default(), &test_redis(), features_on());
        let inserted = mq
            .enqueue_envelope_conn(
                &db,
                1,
                "tenant.created",
                serde_json::json!({"tenantId": 1}),
                NaiveDateTime::default(),
            )
            .await
            .unwrap();
        assert!(!inserted);
        assert_eq!(SysEventOutbox::find().all(&db).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn transaction_rollback_also_rolls_back_outbox() {
        let db = sqlite_with_outbox().await;
        let mq = Arc::new(MqService::new(
            &enabled_cfg(3),
            &test_redis(),
            features_on(),
        ));
        let mq_tx = mq.clone();
        let outcome: Result<(), DbErr> = db
            .transaction::<_, (), DbErr>(move |txn| {
                Box::pin(async move {
                    mq_tx
                        .enqueue_envelope_conn(
                            txn,
                            42,
                            "tenant.created",
                            serde_json::json!({"tenantId": 42}),
                            NaiveDateTime::default(),
                        )
                        .await?;
                    Err(DbErr::Custom("simulated_business_rollback".to_string()))
                })
            })
            .await
            .map_err(|e| match e {
                TransactionError::Connection(db) => db,
                TransactionError::Transaction(e) => e,
            });
        assert!(outcome.is_err());
        assert_eq!(SysEventOutbox::find().all(&db).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn dispatcher_retries_then_deadletters_and_success_marks_published() {
        let db = sqlite_with_outbox().await;
        let cfg = enabled_cfg(2);
        let mq = MqService::new(&cfg, &test_redis(), features_on());
        let now = NaiveDateTime::default();
        mq.enqueue_envelope_conn(
            &db,
            9,
            "tenant.deleted",
            serde_json::json!({"tenantId": 9}),
            now,
        )
        .await
        .unwrap();
        let s1 = dispatch_once(&db, &NeverPublisher, &cfg, "inst-a", now)
            .await
            .unwrap();
        assert_eq!(s1.claimed, 1);
        assert_eq!(s1.retried, 1);
        let row = SysEventOutbox::find().one(&db).await.unwrap().unwrap();
        assert_eq!(row.status, OUTBOX_STATUS_PENDING);
        assert_eq!(row.attempts, 1);
        assert!(row.next_retry_at.is_some());
        // 未到重试时间不领取
        let s_early = dispatch_once(&db, &NeverPublisher, &cfg, "inst-a", now)
            .await
            .unwrap();
        assert_eq!(s_early.claimed, 0);
        // 到点后第二次失败进死信
        let later = now + chrono::Duration::seconds(3600);
        let s2 = dispatch_once(&db, &NeverPublisher, &cfg, "inst-a", later)
            .await
            .unwrap();
        assert_eq!(s2.claimed, 1);
        assert_eq!(s2.dead, 1);
        let row = SysEventOutbox::find().one(&db).await.unwrap().unwrap();
        assert_eq!(row.status, OUTBOX_STATUS_DEAD);
        assert_eq!(row.attempts, 2);

        // 成功路径
        mq.enqueue_envelope_conn(
            &db,
            10,
            "tenant.restored",
            serde_json::json!({"tenantId": 10}),
            later,
        )
        .await
        .unwrap();
        let s3 = dispatch_once(&db, &OkPublisher, &cfg, "inst-a", later)
            .await
            .unwrap();
        assert_eq!(s3.published, 1);
        let published = SysEventOutbox::find()
            .filter(OutboxColumn::Status.eq(OUTBOX_STATUS_PUBLISHED))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(published.attempts, 1);
        assert!(published.published_at.is_some());
    }

    #[tokio::test]
    async fn lease_prevents_second_instance_from_claiming_active_row() {
        let db = sqlite_with_outbox().await;
        let cfg = enabled_cfg(5);
        let mq = MqService::new(&cfg, &test_redis(), features_on());
        let now = NaiveDateTime::default();
        mq.enqueue_envelope_conn(
            &db,
            11,
            "tenant.created",
            serde_json::json!({"tenantId": 11}),
            now,
        )
        .await
        .unwrap();
        let row = SysEventOutbox::find().one(&db).await.unwrap().unwrap();
        // 模拟实例 A 已持有有效租约
        SysEventOutbox::update_many()
            .col_expr(OutboxColumn::LeaseOwner, Expr::value("inst-a".to_string()))
            .col_expr(
                OutboxColumn::LeaseUntil,
                Expr::value(Some(now + chrono::Duration::seconds(60))),
            )
            .filter(OutboxColumn::Id.eq(row.id))
            .exec(&db)
            .await
            .unwrap();
        let stats = dispatch_once(&db, &OkPublisher, &cfg, "inst-b", now)
            .await
            .unwrap();
        assert_eq!(stats.claimed, 0, "有效租约内其它实例不得领取");
        // 租约过期后可接管
        let after = now + chrono::Duration::seconds(120);
        let stats2 = dispatch_once(&db, &OkPublisher, &cfg, "inst-b", after)
            .await
            .unwrap();
        assert_eq!(stats2.claimed, 1);
        assert_eq!(stats2.published, 1);
    }

    /// b684：租户事件出站必须同时通过平台层天花板 + 租户套餐能力位；
    /// 平台事件（tenant_id=0）只受 provider 配置约束；缺失租户 fail-closed。
    #[tokio::test]
    async fn tenant_outbound_requires_capability_and_platform_ceiling() {
        let db = sqlite_with_outbox().await;
        let cfg = enabled_cfg(3);
        let now = NaiveDateTime::default();

        let off = MqService::new(&cfg, &test_redis(), features_off());
        assert!(
            !off.enqueue_envelope_conn(
                &db,
                9,
                "tenant.created",
                serde_json::json!({"tenantId": 9}),
                now
            )
            .await
            .unwrap(),
            "平台层 mq.outbound=off 时租户事件必须被拦截"
        );
        assert!(
            off.enqueue_envelope_conn(&db, 0, "platform.event", serde_json::json!({"id": 0}), now)
                .await
                .unwrap(),
            "平台事件 tenant_id=0 只受 provider 约束"
        );

        let on = MqService::new(&cfg, &test_redis(), features_on());
        assert!(
            !on.enqueue_envelope_conn(
                &db,
                999,
                "tenant.created",
                serde_json::json!({"tenantId": 999}),
                now
            )
            .await
            .unwrap(),
            "租户行不存在必须 fail-closed，不回落平台层放行"
        );
        assert!(
            on.enqueue_envelope_conn(
                &db,
                9,
                "tenant.created",
                serde_json::json!({"tenantId": 9}),
                now
            )
            .await
            .unwrap(),
            "平台层 on 且套餐缺省跟随 ⇒ 租户 9 允许入队"
        );

        // 租户套餐显式 off 可收窄平台层 on
        db.execute_unprepared(
            "INSERT INTO sys_tenant_package (package_id, features, del_flag) VALUES (88, '{\"mq.outbound\":\"off\"}', '0')",
        )
        .await
        .unwrap();
        db.execute_unprepared("UPDATE sys_tenant SET package_id = 88 WHERE tenant_id = 9")
            .await
            .unwrap();
        assert!(
            !on.enqueue_envelope_conn(
                &db,
                9,
                "tenant.deleted",
                serde_json::json!({"tenantId": 9}),
                now
            )
            .await
            .unwrap(),
            "套餐显式 off 必须收窄平台层 on（租户不能反向抬高）"
        );
        assert_eq!(
            SysEventOutbox::find().all(&db).await.unwrap().len(),
            2,
            "只有平台事件 + 允许的租户 9 创建事件落库"
        );
    }
}
