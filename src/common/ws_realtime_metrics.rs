// stepby-axum/src/common/ws_realtime_metrics.rs
//! 跨实例 WebSocket 实时总线（b680）的 Prometheus 指标族（b683 / R2）
//!
//! ## 为什么必须单独有这一族
//!
//! b680 的跨实例扇出是 **best-effort 提示通道**：队列满时 `try_send` 丢弃、发布
//! 失败只 WARN、订阅断线只重建连接、远端帧非法只 WARN。本机投递与业务请求始终不受
//! 影响正是设计目标；但代价是**故障在默认日志级别下与"跨实例推送一切正常"同形**：
//! 运维看到的现象只有"别的实例上的通知没来"，没有任何累计量能区分
//! "本就没帧"、"队列满丢帧"、"Redis 发布失败"、"订阅频繁重连"还是"远端帧到了但目标
//! 连接已关闭"。
//!
//! 因此本模块把五类可动作信息同屏到 `/metrics`：
//! - **承诺 / 事实**：发布队列容量与当前排队深度（`queue_capacity` / `queue_depth`）；
//!   队列满丢帧（`queue_total{outcome="dropped_full"}`）非零时先看发布 worker 是否
//!   被 Redis 拖慢，再看 broker 连通性；
//! - **发布**：`publish_total{scope,outcome}` 分作用域（`user` / `tenant` / 防御桶
//!   `other`）与结局（成功/失败/序列化失败/超限/panic）；`publish_subscribers` 记录
//!   最近一次成功 `PUBLISH` 的订阅端接收计数——**多实例部署时它长期为 0 说明没有
//!   任何实例在订阅（跨实例推送静默失效），单实例时 0 正常**；
//! - **订阅生命周期**：`subscribe_total{outcome}` 分
//!   `connected` / `connect_failed` / `connect_panic` / `disconnected` / `idle_timeout` /
//!   `frame_panic`；`reconnects_total{reason}` 只数**将要重连**的四种原因；
//!   `active_subscriptions` 是当前活跃订阅数（每次 worker 连接成功 +1、连接退出
//!   -1，由 RAII 守卫保证任何退出路径都不漏）；
//! - **远端帧**：`remote_frames_total{outcome}` 分
//!   `applied`（合法远端帧）/ `loopback_skipped`（同源回环，正常去重）/
//!   `rejected`（坏 JSON / 超长 / 字段或目标非法，防御脏消息）；
//! - **远端投递**：`remote_deliveries_total{scope,outcome}` 按每条目标连接计
//!   `delivered` / `dropped_full` / `closed`；它复用 `user` / `tenant` 与
//!   `ws_queue::QueueOutcome` 的同一套标签，但与 `ws_queue_total` 分开——后者是
//!   **本机全部投递**（含本地广播），前者只回答"从总线收到的远端帧投给了本地哪些连接"，
//!   二者混账会让"远端链路坏了"和"本地连接慢了"互相背锅。
//!
//! ## 口径与边界
//!
//! - 标签全部是常量枚举（`ALL` 由编译期长度断言钳住），**不暴露 origin / user_id /
//!   target_id / msg_type / payload / 错误原文**，避免高基数与敏感信息泄漏；
//! - 计数是进程级累计量（`Relaxed` 即可，展示只求最终一致的快照）；本实例的队列
//!   深度由 `AppState::ws_realtime_queue_snapshot` 渲染时现取，不从缓存读；
//! - `provider=local` / 未启用实时总线时 worker 不启动，这一族仍以 0 值可发现
//!   （`queue_capacity=0` 明确表示"本实例未启用跨实例总线"，不是采集失败）。

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use crate::common::ws_queue::QueueOutcome;

/// 故障面分桶：`user`（单用户定向）与 `tenant`（租户广播）的故障方向不同；
/// `other` 是防御桶，只接收异常/未知 scope（正常路径为 0），避免把未知值写进标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    Tenant,
    Other,
}

impl Scope {
    pub const ALL: &'static [Scope] = &[Scope::User, Scope::Tenant, Scope::Other];

    /// 把帧内 scope 字符串映射到固定桶；未知值折叠进 `Other` 而不是拼进标签。
    pub fn from_label(label: &str) -> Self {
        match label {
            "user" => Scope::User,
            "tenant" => Scope::Tenant,
            _ => Scope::Other,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::Tenant => "tenant",
            Scope::Other => "other",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Scope::User => 0,
            Scope::Tenant => 1,
            Scope::Other => 2,
        }
    }
}

/// 本实例有界发布队列（`broadcast_to_*` → 发布 worker）的入队结局。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanoutQueueOutcome {
    Enqueued,
    DroppedFull,
    Closed,
}

impl FanoutQueueOutcome {
    pub const ALL: &'static [FanoutQueueOutcome] = &[
        FanoutQueueOutcome::Enqueued,
        FanoutQueueOutcome::DroppedFull,
        FanoutQueueOutcome::Closed,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            FanoutQueueOutcome::Enqueued => "enqueued",
            FanoutQueueOutcome::DroppedFull => "dropped_full",
            FanoutQueueOutcome::Closed => "closed",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            FanoutQueueOutcome::Enqueued => 0,
            FanoutQueueOutcome::DroppedFull => 1,
            FanoutQueueOutcome::Closed => 2,
        }
    }
}

/// 发布 worker 消费一帧后的结局。`SerializeFailed` / `TooLarge` 是**本地拦截**
/// （帧根本没进 Redis），与 `Failed`（Redis PUBLISH 返回错误）动作不同；`Panic`
/// 是 `catch_unwind` 捕获的隔离事件，不能折叠进 `Failed`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Published,
    Failed,
    SerializeFailed,
    TooLarge,
    Panic,
}

impl PublishOutcome {
    pub const ALL: &'static [PublishOutcome] = &[
        PublishOutcome::Published,
        PublishOutcome::Failed,
        PublishOutcome::SerializeFailed,
        PublishOutcome::TooLarge,
        PublishOutcome::Panic,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            PublishOutcome::Published => "published",
            PublishOutcome::Failed => "failed",
            PublishOutcome::SerializeFailed => "serialize_failed",
            PublishOutcome::TooLarge => "too_large",
            PublishOutcome::Panic => "panic",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            PublishOutcome::Published => 0,
            PublishOutcome::Failed => 1,
            PublishOutcome::SerializeFailed => 2,
            PublishOutcome::TooLarge => 3,
            PublishOutcome::Panic => 4,
        }
    }
}

/// 订阅 worker 一次连接生命周期的结局。`IdleTimeout` 是主动重建以探测半开连接
/// （正常维护），与 `Disconnected`（对端断开）、`ConnectFailed`（建连失败）分开计，
/// 否则运维会把"每 120s 一次的主动探测"读成"连接不稳定"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeOutcome {
    Connected,
    ConnectFailed,
    ConnectPanic,
    Disconnected,
    IdleTimeout,
    FramePanic,
}

impl SubscribeOutcome {
    pub const ALL: &'static [SubscribeOutcome] = &[
        SubscribeOutcome::Connected,
        SubscribeOutcome::ConnectFailed,
        SubscribeOutcome::ConnectPanic,
        SubscribeOutcome::Disconnected,
        SubscribeOutcome::IdleTimeout,
        SubscribeOutcome::FramePanic,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            SubscribeOutcome::Connected => "connected",
            SubscribeOutcome::ConnectFailed => "connect_failed",
            SubscribeOutcome::ConnectPanic => "connect_panic",
            SubscribeOutcome::Disconnected => "disconnected",
            SubscribeOutcome::IdleTimeout => "idle_timeout",
            SubscribeOutcome::FramePanic => "frame_panic",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            SubscribeOutcome::Connected => 0,
            SubscribeOutcome::ConnectFailed => 1,
            SubscribeOutcome::ConnectPanic => 2,
            SubscribeOutcome::Disconnected => 3,
            SubscribeOutcome::IdleTimeout => 4,
            SubscribeOutcome::FramePanic => 5,
        }
    }
}

/// 即将进入退避重连的原因集合（比 `SubscribeOutcome` 少 `connected` / `frame_panic`：
/// 帧处理 panic 被隔离后连接仍可用，不属于重连）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectReason {
    ConnectFailed,
    ConnectPanic,
    Disconnected,
    IdleTimeout,
}

impl ReconnectReason {
    pub const ALL: &'static [ReconnectReason] = &[
        ReconnectReason::ConnectFailed,
        ReconnectReason::ConnectPanic,
        ReconnectReason::Disconnected,
        ReconnectReason::IdleTimeout,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            ReconnectReason::ConnectFailed => "connect_failed",
            ReconnectReason::ConnectPanic => "connect_panic",
            ReconnectReason::Disconnected => "disconnected",
            ReconnectReason::IdleTimeout => "idle_timeout",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            ReconnectReason::ConnectFailed => 0,
            ReconnectReason::ConnectPanic => 1,
            ReconnectReason::Disconnected => 2,
            ReconnectReason::IdleTimeout => 3,
        }
    }
}

/// 总线收到的每一帧的处置结论（`loopback_skipped` 是正常去重，不是错误）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteFrameOutcome {
    Applied,
    LoopbackSkipped,
    Rejected,
}

impl RemoteFrameOutcome {
    pub const ALL: &'static [RemoteFrameOutcome] = &[
        RemoteFrameOutcome::Applied,
        RemoteFrameOutcome::LoopbackSkipped,
        RemoteFrameOutcome::Rejected,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            RemoteFrameOutcome::Applied => "applied",
            RemoteFrameOutcome::LoopbackSkipped => "loopback_skipped",
            RemoteFrameOutcome::Rejected => "rejected",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            RemoteFrameOutcome::Applied => 0,
            RemoteFrameOutcome::LoopbackSkipped => 1,
            RemoteFrameOutcome::Rejected => 2,
        }
    }
}

const _: () = assert!(Scope::ALL.len() == 3);
const _: () = assert!(FanoutQueueOutcome::ALL.len() == 3);
const _: () = assert!(PublishOutcome::ALL.len() == 5);
const _: () = assert!(SubscribeOutcome::ALL.len() == 6);
const _: () = assert!(ReconnectReason::ALL.len() == 4);
const _: () = assert!(RemoteFrameOutcome::ALL.len() == 3);
const _: () = assert!(QueueOutcome::ALL.len() == 3);

// ⚠ 必须是 `static`（不能用 `const` 数组）：`fetch_add` 若落在临时副本上，指标恒 0。
static QUEUE_COUNTS: [AtomicU64; FanoutQueueOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; FanoutQueueOutcome::ALL.len()];
static PUBLISH_COUNTS: [AtomicU64; Scope::ALL.len() * PublishOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; Scope::ALL.len() * PublishOutcome::ALL.len()];
static SUBSCRIBE_COUNTS: [AtomicU64; SubscribeOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; SubscribeOutcome::ALL.len()];
static RECONNECT_COUNTS: [AtomicU64; ReconnectReason::ALL.len()] =
    [const { AtomicU64::new(0) }; ReconnectReason::ALL.len()];
static REMOTE_FRAME_COUNTS: [AtomicU64; RemoteFrameOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; RemoteFrameOutcome::ALL.len()];
static REMOTE_DELIVERY_COUNTS: [AtomicU64; Scope::ALL.len() * QueueOutcome::ALL.len()] =
    [const { AtomicU64::new(0) }; Scope::ALL.len() * QueueOutcome::ALL.len()];

static ACTIVE_SUBSCRIPTIONS: AtomicI64 = AtomicI64::new(0);
static LAST_PUBLISH_SUBSCRIBERS: AtomicU64 = AtomicU64::new(0);

fn publish_slot(scope: Scope, outcome: PublishOutcome) -> usize {
    scope.index() * PublishOutcome::ALL.len() + outcome.index()
}

fn delivery_slot(scope: Scope, outcome: QueueOutcome) -> usize {
    scope.index() * QueueOutcome::ALL.len() + outcome.index()
}

/// 发布队列入队结局计数（唯一写入口）。
pub fn record_queue(outcome: FanoutQueueOutcome) {
    QUEUE_COUNTS[outcome.index()].fetch_add(1, Ordering::Relaxed);
}

/// 发布 worker 结局计数（`scope_label` 为帧内 scope，映射到固定桶）。
pub fn record_publish(scope_label: &str, outcome: PublishOutcome) {
    let scope = Scope::from_label(scope_label);
    PUBLISH_COUNTS[publish_slot(scope, outcome)].fetch_add(1, Ordering::Relaxed);
}

/// 最近一次成功 `PUBLISH` 的订阅端接收计数（Redis `PUBLISH` 返回值）。
pub fn record_publish_subscribers(count: usize) {
    LAST_PUBLISH_SUBSCRIBERS.store(count as u64, Ordering::Relaxed);
}

pub fn record_subscribe(outcome: SubscribeOutcome) {
    SUBSCRIBE_COUNTS[outcome.index()].fetch_add(1, Ordering::Relaxed);
}

pub fn record_reconnect(reason: ReconnectReason) {
    RECONNECT_COUNTS[reason.index()].fetch_add(1, Ordering::Relaxed);
}

pub fn record_remote_frame(outcome: RemoteFrameOutcome) {
    REMOTE_FRAME_COUNTS[outcome.index()].fetch_add(1, Ordering::Relaxed);
}

/// 远端帧投递给某条本地连接的结局计数（复用 `ws_queue::QueueOutcome` 三档）。
pub fn record_remote_delivery(scope_label: &str, outcome: QueueOutcome) {
    let scope = Scope::from_label(scope_label);
    REMOTE_DELIVERY_COUNTS[delivery_slot(scope, outcome)].fetch_add(1, Ordering::Relaxed);
}

/// 活跃订阅数 RAII 守卫：建连成功后创建、连接退出（断线/空闲/停机/panic 展开）时 drop。
#[must_use = "活跃订阅守卫必须持有到连接结束，立即 drop 会把 active_subscriptions 记少"]
pub struct SubscriptionGuard;

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        ACTIVE_SUBSCRIPTIONS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 标记一条实时总线订阅建立成功，返回持有到连接结束的守卫。
pub fn subscription_guard() -> SubscriptionGuard {
    ACTIVE_SUBSCRIPTIONS.fetch_add(1, Ordering::Relaxed);
    SubscriptionGuard
}

/// 当前实例发布队列的实时快照（`/metrics` 渲染"事实"那一栏；本地档为 0/0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueueGauges {
    pub capacity: u64,
    pub depth: u64,
}

/// `/metrics` 文本（固定指标族；由 `handler::health` 拼接在 `stepby_ws_queue_*` 之后）。
#[must_use]
pub fn render_prometheus(queue: QueueGauges) -> String {
    let mut out = String::new();
    out.push_str(
        "# HELP stepby_ws_realtime_queue_capacity 跨实例 WS 发布队列容量（帧数；0=当前实例未启用跨实例总线）\n\
         # TYPE stepby_ws_realtime_queue_capacity gauge\n",
    );
    out.push_str(&format!(
        "stepby_ws_realtime_queue_capacity {}\n",
        queue.capacity
    ));
    out.push_str(
        "# HELP stepby_ws_realtime_queue_depth 跨实例 WS 发布队列当前排队帧数（事实；持续逼近容量先查发布 worker/Redis）\n\
         # TYPE stepby_ws_realtime_queue_depth gauge\n",
    );
    out.push_str(&format!("stepby_ws_realtime_queue_depth {}\n", queue.depth));
    out.push_str(
        "# HELP stepby_ws_realtime_queue_total 跨实例 WS 发布队列入队结局累计（dropped_full 非零 ⇒ 有提示帧被丢弃；closed ⇒ worker 已停止）\n\
         # TYPE stepby_ws_realtime_queue_total counter\n",
    );
    for outcome in FanoutQueueOutcome::ALL {
        out.push_str(&format!(
            "stepby_ws_realtime_queue_total{{outcome=\"{}\"}} {}\n",
            outcome.label(),
            QUEUE_COUNTS[outcome.index()].load(Ordering::Relaxed)
        ));
    }
    out.push_str(
        "# HELP stepby_ws_realtime_publish_total 跨实例 WS 发布结局累计（按 scope×outcome；failed/serialize_failed/too_large/panic 非零需查对应方向）\n\
         # TYPE stepby_ws_realtime_publish_total counter\n",
    );
    for scope in Scope::ALL {
        for outcome in PublishOutcome::ALL {
            out.push_str(&format!(
                "stepby_ws_realtime_publish_total{{scope=\"{}\",outcome=\"{}\"}} {}\n",
                scope.label(),
                outcome.label(),
                PUBLISH_COUNTS[publish_slot(*scope, *outcome)].load(Ordering::Relaxed)
            ));
        }
    }
    out.push_str(
        "# HELP stepby_ws_realtime_publish_subscribers 最近一次成功 PUBLISH 的订阅端接收计数（多实例长期为 0 ⇒ 无实例在订阅，跨实例推送静默失效；单实例 0 正常）\n\
         # TYPE stepby_ws_realtime_publish_subscribers gauge\n",
    );
    out.push_str(&format!(
        "stepby_ws_realtime_publish_subscribers {}\n",
        LAST_PUBLISH_SUBSCRIBERS.load(Ordering::Relaxed)
    ));
    out.push_str(
        "# HELP stepby_ws_realtime_subscribe_total 跨实例 WS 订阅生命周期结局累计（connected/connect_failed/connect_panic/disconnected/idle_timeout/frame_panic）\n\
         # TYPE stepby_ws_realtime_subscribe_total counter\n",
    );
    for outcome in SubscribeOutcome::ALL {
        out.push_str(&format!(
            "stepby_ws_realtime_subscribe_total{{outcome=\"{}\"}} {}\n",
            outcome.label(),
            SUBSCRIBE_COUNTS[outcome.index()].load(Ordering::Relaxed)
        ));
    }
    out.push_str(
        "# HELP stepby_ws_realtime_reconnects_total 跨实例 WS 订阅即将退避重连的原因累计（connect_failed/connect_panic/disconnected/idle_timeout）\n\
         # TYPE stepby_ws_realtime_reconnects_total counter\n",
    );
    for reason in ReconnectReason::ALL {
        out.push_str(&format!(
            "stepby_ws_realtime_reconnects_total{{reason=\"{}\"}} {}\n",
            reason.label(),
            RECONNECT_COUNTS[reason.index()].load(Ordering::Relaxed)
        ));
    }
    out.push_str(
        "# HELP stepby_ws_realtime_active_subscriptions 当前活跃的跨实例 WS 总线订阅数（本进程；启用总线的实例应为副本数×1，掉 0 说明订阅 worker 未运行）\n\
         # TYPE stepby_ws_realtime_active_subscriptions gauge\n",
    );
    out.push_str(&format!(
        "stepby_ws_realtime_active_subscriptions {}\n",
        ACTIVE_SUBSCRIPTIONS.load(Ordering::Relaxed).max(0)
    ));
    out.push_str(
        "# HELP stepby_ws_realtime_remote_frames_total 跨实例 WS 总线帧处置结局累计（applied/loopback_skipped/rejected；rejected 非零 ⇒ 有脏帧或字段非法被丢弃）\n\
         # TYPE stepby_ws_realtime_remote_frames_total counter\n",
    );
    for outcome in RemoteFrameOutcome::ALL {
        out.push_str(&format!(
            "stepby_ws_realtime_remote_frames_total{{outcome=\"{}\"}} {}\n",
            outcome.label(),
            REMOTE_FRAME_COUNTS[outcome.index()].load(Ordering::Relaxed)
        ));
    }
    out.push_str(
        "# HELP stepby_ws_realtime_remote_deliveries_total 远端总线帧投递给本地连接的结局累计（scope×outcome；dropped_full/closed 需查目标连接与队列）\n\
         # TYPE stepby_ws_realtime_remote_deliveries_total counter\n",
    );
    for scope in Scope::ALL {
        for outcome in QueueOutcome::ALL {
            out.push_str(&format!(
                "stepby_ws_realtime_remote_deliveries_total{{scope=\"{}\",outcome=\"{}\"}} {}\n",
                scope.label(),
                outcome.label(),
                REMOTE_DELIVERY_COUNTS[delivery_slot(*scope, *outcome)].load(Ordering::Relaxed)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_unique_labels(labels: impl Iterator<Item = &'static str>, what: &str) {
        let mut seen = std::collections::HashSet::new();
        for label in labels {
            assert!(seen.insert(label), "{what} 标签重复：{label}");
        }
        assert!(!seen.is_empty(), "{what} 采集面不得为空");
    }

    #[test]
    fn enum_labels_are_unique_and_complete() {
        assert_unique_labels(Scope::ALL.iter().map(|v| v.label()), "Scope");
        assert_unique_labels(
            FanoutQueueOutcome::ALL.iter().map(|v| v.label()),
            "FanoutQueueOutcome",
        );
        assert_unique_labels(
            PublishOutcome::ALL.iter().map(|v| v.label()),
            "PublishOutcome",
        );
        assert_unique_labels(
            SubscribeOutcome::ALL.iter().map(|v| v.label()),
            "SubscribeOutcome",
        );
        assert_unique_labels(
            ReconnectReason::ALL.iter().map(|v| v.label()),
            "ReconnectReason",
        );
        assert_unique_labels(
            RemoteFrameOutcome::ALL.iter().map(|v| v.label()),
            "RemoteFrameOutcome",
        );
        for (idx, scope) in Scope::ALL.iter().enumerate() {
            assert_eq!(scope.index(), idx);
            assert_eq!(Scope::from_label(scope.label()), *scope);
        }
        assert_eq!(Scope::from_label("unexpected"), Scope::Other);
        assert_eq!(Scope::Other.label(), "other");
    }

    #[test]
    fn publish_counters_accumulate_in_their_own_bucket() {
        let outcome = PublishOutcome::TooLarge;
        let scope = Scope::Other;
        let before = PUBLISH_COUNTS[publish_slot(scope, outcome)].load(Ordering::Relaxed);
        record_publish("unexpected", outcome);
        record_publish("unexpected", outcome);
        let after = PUBLISH_COUNTS[publish_slot(scope, outcome)].load(Ordering::Relaxed);
        assert!(
            after >= before + 2,
            "发布结局计数必须整进程累计且落到 Other×too_large 槽位：{before} → {after}"
        );
    }

    #[test]
    fn remote_delivery_reuses_queue_outcome_buckets() {
        let scope = Scope::Other;
        let before: Vec<u64> = QueueOutcome::ALL
            .iter()
            .map(|o| REMOTE_DELIVERY_COUNTS[delivery_slot(scope, *o)].load(Ordering::Relaxed))
            .collect();
        for outcome in QueueOutcome::ALL {
            record_remote_delivery("unexpected", *outcome);
        }
        for (i, outcome) in QueueOutcome::ALL.iter().enumerate() {
            let after =
                REMOTE_DELIVERY_COUNTS[delivery_slot(scope, *outcome)].load(Ordering::Relaxed);
            assert!(
                after > before[i],
                "远端投递 {} 必须进入独立槽位",
                outcome.label()
            );
        }
        let slots: std::collections::HashSet<usize> = QueueOutcome::ALL
            .iter()
            .map(|o| delivery_slot(scope, *o))
            .collect();
        assert_eq!(slots.len(), QueueOutcome::ALL.len());
    }

    #[test]
    fn subscription_guard_increments_active_gauge_while_held() {
        let before = ACTIVE_SUBSCRIPTIONS.load(Ordering::Relaxed);
        let guard = subscription_guard();
        let held = ACTIVE_SUBSCRIPTIONS.load(Ordering::Relaxed);
        assert!(
            held > before,
            "持有订阅守卫时活跃订阅数必须前进：{before} → {held}"
        );
        drop(guard);
    }

    #[test]
    fn render_covers_every_family_enumerated_label_and_queue_gauges() {
        record_publish_subscribers(5);
        let text = render_prometheus(QueueGauges {
            capacity: 1024,
            depth: 7,
        });
        for family in [
            "stepby_ws_realtime_queue_capacity",
            "stepby_ws_realtime_queue_depth",
            "stepby_ws_realtime_queue_total",
            "stepby_ws_realtime_publish_total",
            "stepby_ws_realtime_publish_subscribers",
            "stepby_ws_realtime_subscribe_total",
            "stepby_ws_realtime_reconnects_total",
            "stepby_ws_realtime_active_subscriptions",
            "stepby_ws_realtime_remote_frames_total",
            "stepby_ws_realtime_remote_deliveries_total",
        ] {
            assert!(
                text.contains(&format!("# HELP {family} ")),
                "缺 HELP：{family}"
            );
            assert!(
                text.contains(&format!("# TYPE {family} ")),
                "缺 TYPE：{family}"
            );
        }
        assert!(text.contains("stepby_ws_realtime_queue_capacity 1024\n"));
        assert!(text.contains("stepby_ws_realtime_queue_depth 7\n"));
        for scope in Scope::ALL {
            for outcome in PublishOutcome::ALL {
                let needle = format!(
                    "stepby_ws_realtime_publish_total{{scope=\"{}\",outcome=\"{}\"}}",
                    scope.label(),
                    outcome.label()
                );
                assert!(text.contains(&needle), "渲染缺发布档：{needle}");
            }
        }
        for outcome in FanoutQueueOutcome::ALL {
            assert!(text.contains(&format!(
                "stepby_ws_realtime_queue_total{{outcome=\"{}\"}}",
                outcome.label()
            )));
        }
        for outcome in SubscribeOutcome::ALL {
            assert!(text.contains(&format!(
                "stepby_ws_realtime_subscribe_total{{outcome=\"{}\"}}",
                outcome.label()
            )));
        }
        for reason in ReconnectReason::ALL {
            assert!(text.contains(&format!(
                "stepby_ws_realtime_reconnects_total{{reason=\"{}\"}}",
                reason.label()
            )));
        }
        for outcome in RemoteFrameOutcome::ALL {
            assert!(text.contains(&format!(
                "stepby_ws_realtime_remote_frames_total{{outcome=\"{}\"}}",
                outcome.label()
            )));
        }
        for scope in Scope::ALL {
            for outcome in QueueOutcome::ALL {
                let needle = format!(
                    "stepby_ws_realtime_remote_deliveries_total{{scope=\"{}\",outcome=\"{}\"}}",
                    scope.label(),
                    outcome.label()
                );
                assert!(text.contains(&needle), "渲染缺远端投递档：{needle}");
            }
        }
    }
}
