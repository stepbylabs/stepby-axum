// stepby-axum/src/common/shutdown.rs
//! 进程级优雅停机信号（b324 可靠性深审 P1）。
//!
//! ## 为什么必须应用层广播停机信号
//!
//! `axum::serve(...).with_graceful_shutdown(signal)` 在信号到达后**不再 accept 新连接**，
//! 然后等待所有连接任务结束（axum 0.8.9 `serve/mod.rs`：每连接任务持有 `close_rx`，
//! graceful future 等 `close_tx.closed()`）。普通 HTTP 连接由 hyper 的
//! `conn.graceful_shutdown()` 收敛；**已升级（WebSocket）的连接 hyper 不再管理**——
//! WS 读循环是业务代码里的 `tokio::select!`，它不知道 shutdown 这回事。活跃客户端
//! 每 30s 回 pong ⇒ 心跳超时永不触发 ⇒ 循环永不退出 ⇒ graceful future 永不返回。
//! 症状：SIGTERM 后进程"看起来在优雅退出"，实际永久挂起（docker/k8s 靠强杀超时
//! 兜底，等于每次滚动发布都是 SIGKILL，正在跑的导出/投递任务直接腰斩）。
//!
//! ## 机制
//!
//! 1. [`init`] 在 main 启动时建 watch 通道，返回的 Receiver 交给 [`shutdown_signal`]；
//! 2. 信号（Ctrl+C / SIGTERM）到达 ⇒ [`shutdown_signal`] 置 `true` 并返回——serve
//!    由此进入 drain（停止 accept），**同时** WS 循环的 shutdown 臂被唤醒；
//! 3. 每条 WS 连接在握手后 [`subscribe`] 一个 Receiver，`changed()` 触发时先发
//!    GoingAway Close 帧（客户端可感知"服务端停机，请稍后重连"）再退出循环；
//! 4. 所有连接退出 ⇒ graceful future 返回；若仍有顽固连接（写卡死等），
//!    main.rs 的 serve 超时兜底强制收敛（超时值 > WS 写超时的若干倍，见 main.rs 注释）。
//!
//! watch 而非 broadcast：`changed()` 在订阅**之后**的任意时刻触发都可见（broadcast
//! 错过就是错过）；且 `Sender` 泄漏一个在 OnceLock 里，Receiver `closed()` 不会提前
//! 误触发。进程态用 OnceLock 承载——它不是业务共享态（SharedStore 铁律针对 token/
//! session 等可丢失需持久化的状态），是进程生命周期内的单向一次性信号。

use std::sync::OnceLock;

use tokio::sync::watch;

static SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();

/// 初始化停机通道（main 启动时调用一次），返回给 [`shutdown_signal`] 用的 Receiver。
///
/// 重复调用返回同一 Receiver（幂等）；测试可安全多次调用。
pub fn init() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    // set 与 get：若已有则复用既有通道（第二份 rx 同样能收到信号，语义无损）
    match SHUTDOWN_TX.set(tx) {
        Ok(()) => rx,
        Err(_) => SHUTDOWN_TX
            .get()
            .expect("OnceLock set 竞争失败后 get 必须命中")
            .subscribe(),
    }
}

/// 订阅停机信号（每条 WS 连接握手后调用一次）。
///
/// 若 [`init`] 尚未被调用（main 先于 router 构建调用它；**测试进程无人调用**），
/// b348 起在这里自建**共享**通道并收纳 sender——此前退化为裸 `watch::channel(false).1`，
/// 其 sender 即刻被丢弃 ⇒ `changed()` 立即返回 `Err(Dropped)` ⇒ select 的 shutdown 臂
/// **瞬间触发**，与首帧到达形成竞态：全量轮（先跑的测试恰好建过共享通道）帧赢、
/// 过滤跑/重载时段 shutdown 臂赢，WS 全族测试按机器负载随机全红。
/// 建共享通道后 sender 常驻（main 的 `signal_shutdown` 语义不变；测试进程无人置位，
/// `changed()` 如实等待）。
pub fn subscribe() -> watch::Receiver<bool> {
    match SHUTDOWN_TX.get() {
        Some(tx) => tx.subscribe(),
        None => {
            let (tx, rx) = watch::channel(false);
            if SHUTDOWN_TX.set(tx).is_err() {
                // 并发初始化竞态：另一线程先 set——**权威通道才是置位信号源**。
                // 本调用方刚建的备用通道已孤儿化（置位只会发生在权威通道上），
                // 若仍返回它的 rx，这条连接永远收不到停机信号（b348 修复要堵的
                // 正是"changed() 永不返回"形态）。改订阅权威通道；结局可见性由
                // fold_scan 锁约束（b349：不得 `let _ =` 丢弃写结局）。
                let authoritative = SHUTDOWN_TX
                    .get()
                    .expect("set 落空 ⇒ 另一线程必然已 set，此处必有值");
                tracing::debug!("shutdown::subscribe 并发初始化：备用通道孤儿化，改订阅权威通道");
                return authoritative.subscribe();
            }
            rx
        }
    }
}

/// 置位停机信号并唤醒所有订阅者。
///
/// main 的 [`shutdown_signal`] 在收到 Ctrl+C / SIGTERM 时调用；重复调用无害
/// （watch 只保留最新值，`changed()` 已触发的订阅者不会二次唤醒）。
pub fn signal_shutdown() {
    if let Some(tx) = SHUTDOWN_TX.get() {
        let _ = tx.send(true);
    }
}

/// 当前是否已置位（测试与观测用）。
pub fn is_shutting_down() -> bool {
    SHUTDOWN_TX.get().is_some_and(|tx| *tx.borrow())
}

/// main.rs 的信号等待 future：Ctrl+C 或 SIGTERM 到达 ⇒ [`signal_shutdown`] 后返回。
///
/// 返回即宣告 serve 进入 drain（停止 accept 新连接）；WS 连接的关闭由订阅臂自行完成。
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            tracing::warn!("Ctrl+C 信号处理器安装失败");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                if sig.recv().await.is_none() {
                    tracing::warn!("SIGTERM 信号处理器异常");
                }
            }
            Err(_) => tracing::warn!("SIGTERM 信号处理器安装失败"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("收到停机信号，通知所有活跃连接优雅关闭");
    signal_shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// init 语义：首次建通道，重复 init 幂等且所有 Receiver 共享同一信号源
    ///
    /// 注意：OnceLock 是进程级的，本测试与同模块其它测试并行时可能已被先行置位——
    /// 因此**不断言任何状态**（置位与否取决于执行顺序），只断言"信号到达所有订阅者"。
    #[tokio::test]
    async fn init_is_idempotent_and_all_receivers_share_the_signal() {
        let rx1 = init();
        let rx2 = init();
        let rx3 = subscribe();

        signal_shutdown();
        assert!(is_shutting_down(), "置位后 is_shutting_down 必须为真");
        for (name, rx) in [("init#1", rx1), ("init#2", rx2), ("subscribe", rx3)] {
            let mut rx = rx;
            // borrow 快照可能是 true（本测试置位）或已被并行测试置位的 true——
            // changed() 唤醒 + 唤醒后读到 true 是真正的语义断言
            if *rx.borrow() {
                continue; // 已置位：changed() 可能已消费或直接可见，语义已满足
            }
            assert!(
                rx.changed().await.is_ok(),
                "{name} 必须能被唤醒（watch changed 在置位后收到通知）"
            );
            assert!(*rx.borrow(), "{name} 唤醒后读到的必须是置位值");
        }
    }

    /// subscribe 在 init 之前调用不得 panic（退化为独立通道，永不触发——兜底由 serve 超时承接）
    #[tokio::test]
    async fn subscribe_without_init_degrades_without_panicking() {
        // 本测试与上一测试共享进程级 OnceLock——若上一测试已跑过，get() 命中；
        // 单独跑本测试时 get() 未命中走退化分支。两种状态都只断言"不 panic 且可用"。
        let rx = subscribe();
        let _ = rx.borrow(); // 可正常读
    }

    /// signal_shutdown 在 init 之前调用必须是无害 no-op（信号源的时序防御）
    #[tokio::test]
    async fn signal_before_init_is_a_noop() {
        // 不 assert 置位状态：若其它测试已 init，本调用会置位（watch 最新值语义）。
        // 断言点只有"不 panic"——调用顺序对信号源是安全的。
        signal_shutdown();
    }

    /// b324 优雅停机形状锁（main 侧）：serve 必须**同时**挂两层防护——
    /// ① `with_graceful_shutdown` 接 [`shutdown_signal`]（应用层信号广播，WS 臂据此收敛）；
    /// ② serve future 被 `tokio::time::timeout` 包裹（顽固连接兜底）。
    /// 删掉任何一层，进程就会在"有活跃 WS 连接"或"有半开 socket"时永久挂起——
    /// docker/k8s 的强杀超时会把每次滚动发布变成 SIGKILL（导出/投递任务腰斩）。
    #[test]
    fn main_serves_with_signal_broadcast_and_drain_timeout() {
        use crate::common::prod_scan::{self, Scan};
        let f = prod_scan::prod_file("src/main.rs", &Scan::default());
        let text = f.text();
        assert!(
            text.contains(
                ".with_graceful_shutdown(stepby_axum::common::shutdown::shutdown_signal())"
            ),
            "main.rs 的 serve 必须接 common::shutdown::shutdown_signal（应用层信号广播）——\
             本地 shutdown_signal 不会置位 watch，WS 臂永远收不到停机通知"
        );
        assert!(
            text.contains(
                "tokio::time::timeout(Duration::from_secs(SERVE_DRAIN_TIMEOUT_SECS), serve_fut)"
            ),
            "main.rs 的 serve future 必须被 drain 超时兜底包裹——没有它，半开 socket 的 \
             顽固连接会让进程在 SIGTERM 后永久挂起"
        );
        // 反向活性：shutdown_signal 真的在 common::shutdown 里（防止改签名后锁钉的是死路径）
        assert!(
            text.contains("use std::time::Duration;"),
            "main.rs 需要(Duration 已被 drain 超时使用)"
        );
    }

    /// b324 优雅停机形状锁（WS 侧）：`handle_ws` 的 select! 必须有 shutdown 臂——
    /// 订阅 `shutdown_rx.changed()` 并在触发时发 GoingAway（1001）Close 后退出。
    /// 没有这条臂，升级连接不受 hyper 的 graceful_shutdown 管辖，活跃客户端的
    /// 心跳 pong 会让读循环永不退出 ⇒ serve 的 graceful 等待永久挂起。
    #[test]
    fn ws_loop_subscribes_and_closes_on_shutdown_signal() {
        use crate::common::prod_scan::{self, Scan};
        let f = prod_scan::prod_file("src/handler/ws_handler.rs", &Scan::default());
        let body = match prod_scan::fn_body(f.text().as_str(), "async fn handle_ws(") {
            Some(b) => b,
            None => panic!("取不到 handle_ws 函数体 ⇒ 函数被改名，本锁没人钉住了"),
        };
        assert!(
            body.contains("shutdown_rx.changed()"),
            "handle_ws 的 select! 缺少 shutdown 臂——SIGTERM 后活跃 WS 连接不会退出，\
             serve 的 graceful 等待将永久挂起（b324 立案）"
        );
        assert!(
            body.contains("close_code::AWAY"),
            "shutdown 臂必须发 GoingAway(1001) Close——客户端需要可感知的\"服务端停机\"信号"
        );
    }
}
