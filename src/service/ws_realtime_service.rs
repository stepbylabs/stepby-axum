// stepby-axum/src/service/ws_realtime_service.rs
//! 跨实例 WebSocket 实时推送 worker（b680）
//!
//! # 架构
//!
//! - **发布**：每个实例的 [`WsHub`] 在构造时注入一个有界发布队列；`broadcast_to_user`
//!   / `broadcast_to_tenant` 在完成本地投递的同时（非阻塞 `try_send`）把
//!   [`RealtimeFanoutFrame`] 放入队列。本模块的发布 worker 消费队列并 `PUBLISH` 到
//!   Redis Pub/Sub 频道 [`WS_REALTIME_CHANNEL`]。
//! - **订阅**：每个启用了共享态实时总线的实例启动一个长驻订阅 worker；收到帧后只对
//!   本地 [`WsHub`] 连接投递（[`WsHub::apply_remote_frame`]），并按 `origin` 跳过发布
//!   实例自己，避免同机用户收到重复提示帧。
//! - **降级**：总线只是提示通道，权限与最终状态仍由 HTTP 登录态接口校验。发布/订阅
//!   失败仅 WARN + 重连退避，不影响本机投递与业务请求；local 档（单进程）不启动 worker。
//!
//! # 后台任务纪律（AGENTS B.6）
//!
//! 两个 worker 都是长驻循环：外层不套固定总超时（会砍断合法长生命周期）；内部每次
//! Redis 操作都有独立超时（`publish_realtime` 走统一命令级 `cmd_timeout`，
//! `subscribe_realtime` 建连走 `REDIS_CONN_TIMEOUT_SECS`，收帧走空闲看门狗超时），
//! 逐次操作以 `AssertUnwindSafe(..).catch_unwind()` 隔离 panic，并订阅
//! `common::shutdown` 优雅停机。已在 `handler/fail_closed_guard.rs` 的 EXEMPT 表登记。

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use tokio::sync::mpsc;

use crate::common::ws_realtime_metrics::{self, PublishOutcome, ReconnectReason, SubscribeOutcome};
use crate::shared_store::SharedStore;
use crate::state::{
    RealtimeFanoutFrame, WS_REALTIME_CHANNEL, WS_REALTIME_MAX_PAYLOAD_BYTES, WsHub,
    realtime_target_is_valid,
};

/// 订阅端空闲看门狗：多久没有收到任何帧就主动重建 Pub/Sub 连接
///
/// Redis Pub/Sub 连接是长连接，网络半开时流不会立刻产出 `None`；定期重建可探测
/// 半开连接并恢复跨实例送达（空闲重建属正常维护，不记 WARN）。
const SUBSCRIBE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// 订阅建连失败/断线后的重连退避上限（秒）
const RECONNECT_MAX_BACKOFF_SECS: u64 = 30;

/// 实例标识等字段的合法长度上限（防脏消息）
const MAX_ORIGIN_LEN: usize = 128;
const MAX_MSG_TYPE_LEN: usize = 64;

/// 按共享态存储能力构造 `Arc<WsHub>` 与可选的发布队列接收端
///
/// 存储支持实时总线时返回 `(带总线的 hub, Some(rx))`，调用方必须在 `AppState` 组装完成
/// 后调用 [`start_realtime_workers`] 消费该接收端；否则返回 `(默认 hub, None)`。
pub fn new_ws_hub(
    store: &Arc<dyn SharedStore>,
) -> (Arc<WsHub>, Option<mpsc::Receiver<RealtimeFanoutFrame>>) {
    let (hub, rx) = WsHub::with_realtime_bus(store);
    (Arc::new(hub), rx)
}

/// 启动跨实例发布/订阅 worker（幂等由调用方保证：仅 `initialize` 调用一次）
///
/// - `publisher_rx = None`（local 档 / 未接线的 RedisStore）⇒ 零动作返回 `false`；
/// - 返回 `true` 表示两个长驻 worker 已派生。
pub fn start_realtime_workers(
    store: Arc<dyn SharedStore>,
    hub: Arc<WsHub>,
    publisher_rx: Option<mpsc::Receiver<RealtimeFanoutFrame>>,
) -> bool {
    let shutdown = crate::common::shutdown::subscribe();
    start_realtime_workers_with_shutdown(store, hub, publisher_rx, shutdown)
}

/// 以指定停机信号启动 worker（测试可传入独立 watch 通道，在用例结束时优雅停止）
pub fn start_realtime_workers_with_shutdown(
    store: Arc<dyn SharedStore>,
    hub: Arc<WsHub>,
    publisher_rx: Option<mpsc::Receiver<RealtimeFanoutFrame>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> bool {
    let Some(rx) = publisher_rx else {
        return false;
    };
    if !store.supports_realtime_bus() {
        tracing::warn!("跨实例 WS 推送队列已创建但共享态存储未启用实时总线，worker 不启动");
        return false;
    }
    let sub_store = store.clone();
    let publisher_shutdown = shutdown.clone();
    let subscriber_shutdown = shutdown;

    // fail_closed_guard EXEMPT：跨实例 WS 发布 worker（长驻循环）。
    // 停机：订阅 common::shutdown watch；超时：每帧 publish_realtime 内部经
    // utils::redis::cmd_timeout 限时；panic：每帧 AssertUnwindSafe + catch_unwind
    // 隔离后继续消费后续帧；队列有界（try_send），Redis 故障只会丢弃提示帧并 WARN，
    // 不阻塞业务请求。给整条长驻循环套固定总超时会导致 worker 到期退出、跨实例推送
    // 永久失效，故豁免外层超时。
    tokio::spawn(async move {
        run_publisher_worker(store, rx, publisher_shutdown).await;
    });

    // fail_closed_guard EXEMPT：跨实例 WS 订阅 worker（长驻循环）。
    // 停机：订阅 common::shutdown watch；超时：建连受 REDIS_CONN_TIMEOUT_SECS 限制，
    // 收帧受 SUBSCRIBE_IDLE_TIMEOUT 空闲看门狗限制（超时即重建连接）；panic：建连与
    // 帧处理均以 AssertUnwindSafe + catch_unwind 隔离；失败按指数退避重连并有 WARN
    // 留痕；关闭本地 WsHub 连接不会中断订阅（连接注册与订阅独立）。不得套固定总超时。
    tokio::spawn(async move {
        run_subscriber_worker(sub_store, hub, subscriber_shutdown).await;
    });
    true
}

/// 指数退避（1s 起，封顶 [`RECONNECT_MAX_BACKOFF_SECS`]）
fn reconnect_backoff(failure_streak: u32) -> Duration {
    let shift = failure_streak.min(5);
    let secs = (1u64 << shift).min(RECONNECT_MAX_BACKOFF_SECS);
    Duration::from_secs(secs)
}

/// 发布 worker：消费本地有界队列 → `PUBLISH` 到实时总线频道
async fn run_publisher_worker(
    store: Arc<dyn SharedStore>,
    mut rx: mpsc::Receiver<RealtimeFanoutFrame>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            frame = rx.recv() => {
                let Some(frame) = frame else { break; };
                let Ok(payload) = serde_json::to_string(&frame) else {
                    ws_realtime_metrics::record_publish(
                        &frame.scope,
                        PublishOutcome::SerializeFailed,
                    );
                    tracing::warn!(
                        scope = %frame.scope,
                        target_id = frame.target_id,
                        msg_type = %frame.msg_type,
                        "跨实例 WS 帧序列化失败，已丢弃"
                    );
                    continue;
                };
                if payload.len() > WS_REALTIME_MAX_PAYLOAD_BYTES {
                    ws_realtime_metrics::record_publish(&frame.scope, PublishOutcome::TooLarge);
                    tracing::warn!(
                        scope = %frame.scope,
                        target_id = frame.target_id,
                        msg_type = %frame.msg_type,
                        bytes = payload.len(),
                        limit = WS_REALTIME_MAX_PAYLOAD_BYTES,
                        "跨实例 WS 帧超过大小上限，已丢弃"
                    );
                    continue;
                }
                let outcome = std::panic::AssertUnwindSafe(
                    store.publish_realtime(WS_REALTIME_CHANNEL, &payload),
                )
                .catch_unwind()
                .await;
                match outcome {
                    Ok(Ok(subscribers)) => {
                        ws_realtime_metrics::record_publish(&frame.scope, PublishOutcome::Published);
                        ws_realtime_metrics::record_publish_subscribers(subscribers);
                        tracing::trace!(
                            scope = %frame.scope,
                            target_id = frame.target_id,
                            msg_type = %frame.msg_type,
                            subscribers,
                            "跨实例 WS 帧已发布"
                        );
                    }
                    Ok(Err(e)) => {
                        ws_realtime_metrics::record_publish(&frame.scope, PublishOutcome::Failed);
                        tracing::warn!(
                            origin = %frame.origin,
                            scope = %frame.scope,
                            target_id = frame.target_id,
                            msg_type = %frame.msg_type,
                            error = %e,
                            "跨实例 WS 帧发布失败（本机投递不受影响，其它实例下次可回源刷新）"
                        );
                    }
                    Err(_) => {
                        ws_realtime_metrics::record_publish(&frame.scope, PublishOutcome::Panic);
                        tracing::error!(
                            origin = %frame.origin,
                            scope = %frame.scope,
                            target_id = frame.target_id,
                            "跨实例 WS 帧发布 panic 已隔离"
                        );
                    }
                }
            }
        }
    }
    tracing::info!("跨实例 WS 推送发布 worker 收到停机信号，已退出");
}

/// 订阅 worker：建立 Pub/Sub 订阅 → 收帧 → 投本地 WsHub；断线/空闲超时后指数退避重连
async fn run_subscriber_worker(
    store: Arc<dyn SharedStore>,
    hub: Arc<WsHub>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut failure_streak: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        let sub_result =
            std::panic::AssertUnwindSafe(store.subscribe_realtime(WS_REALTIME_CHANNEL))
                .catch_unwind()
                .await;
        let mut subscription = match sub_result {
            Ok(Ok(sub)) => sub,
            Ok(Err(e)) => {
                failure_streak = failure_streak.saturating_add(1);
                let wait = reconnect_backoff(failure_streak);
                ws_realtime_metrics::record_subscribe(SubscribeOutcome::ConnectFailed);
                ws_realtime_metrics::record_reconnect(ReconnectReason::ConnectFailed);
                tracing::warn!(
                    instance_id = %hub.instance_id(),
                    attempt = failure_streak,
                    retry_in_secs = wait.as_secs(),
                    error = %e,
                    "跨实例 WS 订阅建立失败（将重试；期间本机推送不受影响）"
                );
                if wait_or_shutdown(&mut shutdown, wait).await {
                    break;
                }
                continue;
            }
            Err(_) => {
                failure_streak = failure_streak.saturating_add(1);
                let wait = reconnect_backoff(failure_streak);
                ws_realtime_metrics::record_subscribe(SubscribeOutcome::ConnectPanic);
                ws_realtime_metrics::record_reconnect(ReconnectReason::ConnectPanic);
                tracing::error!(
                    instance_id = %hub.instance_id(),
                    attempt = failure_streak,
                    retry_in_secs = wait.as_secs(),
                    "跨实例 WS 订阅建立 panic 已隔离（将重试）"
                );
                if wait_or_shutdown(&mut shutdown, wait).await {
                    break;
                }
                continue;
            }
        };

        ws_realtime_metrics::record_subscribe(SubscribeOutcome::Connected);
        let subscription_guard = ws_realtime_metrics::subscription_guard();
        tracing::info!(
            instance_id = %hub.instance_id(),
            channel = WS_REALTIME_CHANNEL,
            "跨实例 WS 订阅已建立"
        );
        failure_streak = 0;

        let disconnect_reason = loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tracing::info!("跨实例 WS 订阅 worker 收到停机信号，已退出");
                        return;
                    }
                }
                received = tokio::time::timeout(SUBSCRIBE_IDLE_TIMEOUT, subscription.recv()) => {
                    match received {
                        Ok(Some(payload)) => {
                            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                handle_realtime_payload(&hub, &payload)
                            }));
                            if outcome.is_err() {
                                ws_realtime_metrics::record_subscribe(SubscribeOutcome::FramePanic);
                                tracing::error!(
                                    instance_id = %hub.instance_id(),
                                    "跨实例 WS 帧处理 panic 已隔离"
                                );
                            }
                        }
                        Ok(None) => {
                            ws_realtime_metrics::record_subscribe(SubscribeOutcome::Disconnected);
                            tracing::warn!(
                                instance_id = %hub.instance_id(),
                                "跨实例 WS 订阅连接已断开，准备重连"
                            );
                            break ReconnectReason::Disconnected;
                        }
                        Err(_) => {
                            ws_realtime_metrics::record_subscribe(SubscribeOutcome::IdleTimeout);
                            tracing::debug!(
                                instance_id = %hub.instance_id(),
                                idle_secs = SUBSCRIBE_IDLE_TIMEOUT.as_secs(),
                                "跨实例 WS 订阅空闲超时，重建连接以探测半开连接"
                            );
                            break ReconnectReason::IdleTimeout;
                        }
                    }
                }
            }
        };
        drop(subscription_guard);
        ws_realtime_metrics::record_reconnect(disconnect_reason);

        // 已建立的连接断开/空闲重建：从 1 次失败基线开始退避（1s 起），避免断线风暴。
        failure_streak = failure_streak.saturating_add(1);
        let wait = reconnect_backoff(failure_streak);
        if wait_or_shutdown(&mut shutdown, wait).await {
            break;
        }
    }
    tracing::info!("跨实例 WS 订阅 worker 收到停机信号，已退出");
}

/// 可被停机信号打断的等待；返回 `true` 表示已收到停机信号
async fn wait_or_shutdown(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    wait: Duration,
) -> bool {
    tokio::select! {
        biased;
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        _ = tokio::time::sleep(wait) => *shutdown.borrow(),
    }
}

/// 处理一条来自总线的消息载荷（解析校验 + 同源去重 + 本地投递）
///
/// 返回 `true` 表示帧合法并已处理（含同源跳过），`false` 表示脏帧被丢弃。
fn handle_realtime_payload(hub: &Arc<WsHub>, payload: &str) -> bool {
    let Some(frame) = parse_realtime_frame(payload) else {
        ws_realtime_metrics::record_remote_frame(ws_realtime_metrics::RemoteFrameOutcome::Rejected);
        return false;
    };
    // origin 去重、目标校验、远端帧结局与逐连接投递计数统一在 apply_remote_frame 记账，
    // 不在本函数重复一份判据（两处各判一次会出现"跳过回环"与"非法帧"被记成同一档）。
    hub.apply_remote_frame(&frame);
    true
}

/// 解析并校验跨实例帧（fail-closed：任何字段非法即丢弃并 WARN，不猜测修复）
fn parse_realtime_frame(payload: &str) -> Option<RealtimeFanoutFrame> {
    if payload.len() > WS_REALTIME_MAX_PAYLOAD_BYTES {
        tracing::warn!(
            bytes = payload.len(),
            limit = WS_REALTIME_MAX_PAYLOAD_BYTES,
            "跨实例 WS 帧超过大小上限，已丢弃"
        );
        return None;
    }
    let frame: RealtimeFanoutFrame = match serde_json::from_str(payload) {
        Ok(frame) => frame,
        Err(e) => {
            tracing::warn!(error = %e, "跨实例 WS 帧 JSON 解析失败，已丢弃");
            return None;
        }
    };
    // 目标 id 合法性按 scope 区分（与 WsHub::apply_remote_frame 共用唯一判据）。
    let valid = !frame.origin.is_empty()
        && frame.origin.len() <= MAX_ORIGIN_LEN
        && !frame.msg_type.is_empty()
        && frame.msg_type.len() <= MAX_MSG_TYPE_LEN
        && realtime_target_is_valid(&frame.scope, frame.target_id);
    if !valid {
        tracing::warn!(
            scope = %frame.scope,
            target_id = frame.target_id,
            msg_type = %frame.msg_type,
            origin_len = frame.origin.len(),
            "跨实例 WS 帧字段非法，已丢弃"
        );
        return None;
    }
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::ws_handler::WsMessage;

    /// 接收队列里应有一帧（带超时，避免测试挂死）
    async fn recv_msg(rx: &mut mpsc::Receiver<WsMessage>) -> WsMessage {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("等待 WS 帧超时")
            .expect("WS 帧通道已关闭")
    }

    /// 从 `/metrics` 文本读取某个固定标签行的当前值（用于断言计数确实前进）
    fn metric_value(prefix: &str) -> u64 {
        let text = ws_realtime_metrics::render_prometheus(Default::default());
        let line = text
            .lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("指标文本缺少行：{prefix}\n{text}"));
        line.split_whitespace()
            .last()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("指标行无法解析为数值：{line}"))
    }

    #[test]
    fn parse_realtime_frame_rejects_dirty_payloads() {
        let ok = serde_json::json!({
            "origin": "inst-a",
            "scope": "user",
            "target_id": 7,
            "msg_type": "siteMessage",
            "data": { "action": "received", "logId": 1 }
        });
        assert!(parse_realtime_frame(&ok.to_string()).is_some());
        // 平台租户（tid=0）公告合法：平台操作者连接 tenant_id=0，不能被正数校验误杀
        let platform_notice = serde_json::json!({
            "origin": "inst-a",
            "scope": "tenant",
            "target_id": 0,
            "msg_type": "notice",
            "data": { "action": "published", "noticeId": 1 }
        });
        assert!(parse_realtime_frame(&platform_notice.to_string()).is_some());

        // 非法 scope / 非正用户 / 负租户 / 空 origin / 空 msg_type / 坏 JSON / 超长
        for bad in [
            serde_json::json!({"origin":"inst-a","scope":"all","target_id":7,"msg_type":"x","data":{}}),
            serde_json::json!({"origin":"inst-a","scope":"user","target_id":0,"msg_type":"x","data":{}}),
            serde_json::json!({"origin":"inst-a","scope":"tenant","target_id":-1,"msg_type":"x","data":{}}),
            serde_json::json!({"origin":"","scope":"user","target_id":7,"msg_type":"x","data":{}}),
            serde_json::json!({"origin":"inst-a","scope":"user","target_id":7,"msg_type":"","data":{}}),
        ] {
            assert!(
                parse_realtime_frame(&bad.to_string()).is_none(),
                "非法帧不得通过校验: {bad}"
            );
        }
        assert!(parse_realtime_frame("not-json").is_none());
        let oversize = "x".repeat(WS_REALTIME_MAX_PAYLOAD_BYTES + 1);
        assert!(parse_realtime_frame(&oversize).is_none());
    }

    #[tokio::test]
    async fn user_broadcast_fans_out_to_remote_hub_and_skips_origin_loopback() {
        let (hub_a, mut rx_a_queue) = WsHub::for_test_with_fanout();
        let (hub_b, _rx_b_queue) = WsHub::for_test_with_fanout();
        let hub_a = Arc::new(hub_a);
        let hub_b = Arc::new(hub_b);

        // 两个实例上都有用户 7 的连接；发布实例 A 还有用户 8 作隔离对照。
        let (tx_a7, mut rx_a7) = mpsc::channel(8);
        let (tx_a8, mut rx_a8) = mpsc::channel(8);
        let (tx_b7, mut rx_b7) = mpsc::channel(8);
        hub_a.register(7, 1, tx_a7);
        hub_a.register(8, 1, tx_a8);
        hub_b.register(7, 1, tx_b7);

        let enqueued_before = metric_value("stepby_ws_realtime_queue_total{outcome=\"enqueued\"} ");
        hub_a.broadcast_to_user(
            7,
            "siteMessage",
            serde_json::json!({ "action": "received", "logId": 42 }),
        );
        assert!(
            metric_value("stepby_ws_realtime_queue_total{outcome=\"enqueued\"} ") > enqueued_before,
            "跨实例发布队列入队必须计入 stepby_ws_realtime_queue_total{{outcome=\"enqueued\"}}"
        );

        // A 本机立即收到（本地投递不受总线影响），且不误投用户 8。
        let local = recv_msg(&mut rx_a7).await;
        assert_eq!(local.r#type, "siteMessage");
        assert!(rx_a8.try_recv().is_err());

        // 发布队列产出一帧，序列化后模拟总线下发给 B 与 A。
        let frame = tokio::time::timeout(Duration::from_secs(2), rx_a_queue.recv())
            .await
            .expect("等待跨实例发布帧超时")
            .expect("发布队列已关闭");
        assert_eq!(frame.origin, hub_a.instance_id());
        assert_eq!(frame.scope, "user");
        assert_eq!(frame.target_id, 7);
        let payload = serde_json::to_string(&frame).unwrap();

        // 远端 B：应收到一帧且内容一致。
        let applied_before =
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"applied\"} ");
        let delivered_before = metric_value(
            "stepby_ws_realtime_remote_deliveries_total{scope=\"user\",outcome=\"delivered\"} ",
        );
        assert!(handle_realtime_payload(&hub_b, &payload));
        assert!(
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"applied\"} ")
                > applied_before,
            "合法远端帧必须计入 remote_frames_total{{outcome=\"applied\"}}"
        );
        assert!(
            metric_value(
                "stepby_ws_realtime_remote_deliveries_total{scope=\"user\",outcome=\"delivered\"} "
            ) > delivered_before,
            "远端定向投递必须计入 remote_deliveries_total{{scope=\"user\",outcome=\"delivered\"}}"
        );
        let remote = recv_msg(&mut rx_b7).await;
        assert_eq!(remote.r#type, "siteMessage");
        assert_eq!(remote.data["logId"], 42);

        // 同源 A：即便收到总线回环也必须跳过，A 的本地连接不得出现第二帧。
        let loopback_before =
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"loopback_skipped\"} ");
        assert!(handle_realtime_payload(&hub_a, &payload));
        assert!(
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"loopback_skipped\"} ")
                > loopback_before,
            "同源回环必须计入 remote_frames_total{{outcome=\"loopback_skipped\"}}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx_a7.recv())
                .await
                .is_err(),
            "同源帧回环不得重复投递"
        );

        // 脏帧：返回 false 且不投递，同时计入 rejected。
        let rejected_before =
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"rejected\"} ");
        assert!(!handle_realtime_payload(&hub_b, "{\"origin\":\"inst-x\"}"));
        assert!(
            metric_value("stepby_ws_realtime_remote_frames_total{outcome=\"rejected\"} ")
                > rejected_before,
            "坏帧必须计入 remote_frames_total{{outcome=\"rejected\"}}"
        );
    }

    #[tokio::test]
    async fn fanout_queue_metrics_count_full_closed_and_live_depth() {
        let (hub, rx) = WsHub::for_test_with_fanout();
        let snapshot = hub.ws_realtime_queue_snapshot();
        assert_eq!(
            snapshot.capacity,
            crate::state::WS_REALTIME_QUEUE_CAPACITY as u64
        );
        assert_eq!(snapshot.depth, 0);

        let full_before = metric_value("stepby_ws_realtime_queue_total{outcome=\"dropped_full\"} ");
        for _ in 0..=crate::state::WS_REALTIME_QUEUE_CAPACITY {
            hub.broadcast_to_user(1, "siteMessage", serde_json::json!({}));
        }
        assert!(
            metric_value("stepby_ws_realtime_queue_total{outcome=\"dropped_full\"} ") > full_before,
            "发布队列写满后必须计入 dropped_full"
        );
        let full_snapshot = hub.ws_realtime_queue_snapshot();
        assert_eq!(
            full_snapshot.depth, full_snapshot.capacity,
            "队列写满时实时深度必须等于容量（事实栏不得恒 0）"
        );

        drop(rx);
        let closed_before = metric_value("stepby_ws_realtime_queue_total{outcome=\"closed\"} ");
        hub.broadcast_to_user(1, "siteMessage", serde_json::json!({}));
        assert!(
            metric_value("stepby_ws_realtime_queue_total{outcome=\"closed\"} ") > closed_before,
            "发布 worker 停止后入队必须计入 closed"
        );
    }

    #[tokio::test]
    async fn tenant_broadcast_fans_out_only_to_remote_same_tenant_connections() {
        let (hub_a, mut rx_a_queue) = WsHub::for_test_with_fanout();
        let (hub_b, _rx_b_queue) = WsHub::for_test_with_fanout();
        let hub_a = Arc::new(hub_a);
        let hub_b = Arc::new(hub_b);

        // 远端 B：租户 7 两个用户 + 租户 8 一个用户。
        let (tx_b71, mut rx_b71) = mpsc::channel(8);
        let (tx_b72, mut rx_b72) = mpsc::channel(8);
        let (tx_b8, mut rx_b8) = mpsc::channel(8);
        hub_b.register(71, 7, tx_b71);
        hub_b.register(72, 7, tx_b72);
        hub_b.register(81, 8, tx_b8);
        // A 本机无连接也必须发布（跨实例场景下发布实例往往没有接收者在线）。
        let delivered = hub_a.broadcast_to_tenant(
            7,
            "notice",
            serde_json::json!({ "action": "published", "noticeId": 9 }),
        );
        assert_eq!(delivered, 0);

        let frame = tokio::time::timeout(Duration::from_secs(2), rx_a_queue.recv())
            .await
            .expect("等待跨实例发布帧超时")
            .expect("发布队列已关闭");
        assert_eq!(frame.scope, "tenant");
        assert_eq!(frame.target_id, 7);

        assert!(handle_realtime_payload(
            &hub_b,
            &serde_json::to_string(&frame).unwrap()
        ));
        assert_eq!(recv_msg(&mut rx_b71).await.r#type, "notice");
        assert_eq!(recv_msg(&mut rx_b72).await.r#type, "notice");
        assert!(rx_b8.try_recv().is_err(), "其它租户的连接不得收到公告");

        // 平台租户 tid=0 公告同样是合法跨实例帧（平台操作者连接 tenant_id=0）。
        let (tx_platform, mut rx_platform) = mpsc::channel(8);
        hub_b.register(1, 0, tx_platform);
        assert_eq!(
            hub_a.broadcast_to_tenant(0, "notice", serde_json::json!({ "noticeId": 10 })),
            0
        );
        let platform_frame = tokio::time::timeout(Duration::from_secs(2), rx_a_queue.recv())
            .await
            .expect("等待平台租户跨实例帧超时")
            .expect("发布队列已关闭");
        assert_eq!(platform_frame.target_id, 0);
        assert!(handle_realtime_payload(
            &hub_b,
            &serde_json::to_string(&platform_frame).unwrap()
        ));
        assert_eq!(recv_msg(&mut rx_platform).await.r#type, "notice");
    }
}
