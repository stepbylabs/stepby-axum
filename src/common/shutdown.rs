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

use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::watch;

static SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();

/// 初始化停机通道，返回给 [`shutdown_signal`] 用的 Receiver。
///
/// 重复调用返回同一 Receiver（幂等）；测试可安全多次调用。
///
/// **调用方现状（b411 核实）**：`main.rs` 目前**没有**调用本函数——生产路径靠
/// [`subscribe`] 在首次调用时自建**共享**通道并让 sender 常驻 `SHUTDOWN_TX`，
/// 二者语义等价（b348 把"裸 `watch::channel(false).1`、sender 立刻丢弃 ⇒ shutdown 臂
/// 瞬间触发"的退化路径改掉了）。保留本函数是给显式引导与测试用；
/// 若有调用方希望"进程启动即建通道"，调它即可，不影响已有订阅者。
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

/// serve 收敛结局（b411 立）。
///
/// 调用方必须区分这两档：把 `ForcedAfterTimeout` 播成"优雅停机"会让运维误判
/// （上一版实现恰恰是**每次启动满 30 秒**都走到这一档）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// serve future 自行返回（正常停机：连接全部收敛）
    Converged,
    /// 停机信号到达后 drain 预算用尽，仍有未收敛的连接（顽固/半开 socket）
    ForcedAfterTimeout,
}

/// 等到停机信号被置位（等价于 `watch` 首帧复读为 `true`）。
async fn wait_until_signalled(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            // sender 常驻在 `SHUTDOWN_TX`（OnceLock）里，正常路径不可达。
            // 退化时按"信号已到"处理：保守方向是让 drain 预算兜底，绝不无限挂起。
            return;
        }
    }
}

/// 带 **drain 预算**的 serve 收敛器：预算从**停机信号到达**起算，不是从 serve 启动起算。
///
/// ## 为什么必须拆成两个阶段（b411 立案）
///
/// b324 把 `tokio::time::timeout(30s, serve_fut)` 套在了**整段 serve 生命周期**上。
/// `tokio::time::timeout` 的预算是从**创建那一刻**开始计的，与"信号之后才开始等待连接
/// 收敛"的意图相反 ⇒ 进程启动满 30 秒必然走到"drain 超时"分支被强制退出：
///
/// - 症状：服务每 30 秒自杀一次（进程退出码 0、日志写"服务已优雅关闭"，看起来完全正常）；
/// - 只有**长于 30 秒**的链路能看见它（迁移、导出、长轮询、e2e），而本轮之前的真机冒烟
///   每个脚本都在 30 秒内跑完，于是 85 轮全绿；
/// - 更糟的是形状锁 `main_serves_with_signal_broadcast_and_drain_timeout` 断言的正是
///   那个错误字面形态 —— 判据钉错形状等于给缺陷发合格证。
///
/// 两阶段语义：① 正常服务期**不受任何超时约束**；② 信号到达后才开预算，预算耗尽返回
/// [`DrainOutcome::ForcedAfterTimeout`] 由调用方决定强杀（进程必须能退出，不能因半开
/// socket 永久挂起）。
pub async fn serve_with_drain_timeout<S, E>(
    serve: S,
    shutdown_rx: watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<DrainOutcome, E>
where
    S: Future<Output = Result<(), E>>,
{
    tokio::pin!(serve);

    // 阶段一：正常服务期。**这一段不得有任何超时**——serve 挂起是常态（进程就该一直服务）。
    if !*shutdown_rx.borrow() {
        tokio::select! {
            r = &mut serve => return r.map(|()| DrainOutcome::Converged),
            _ = wait_until_signalled(shutdown_rx.clone()) => {}
        }
    }

    // 阶段二：信号已到，drain 预算从这里开始计时
    match tokio::time::timeout(drain_timeout, &mut serve).await {
        Ok(r) => r.map(|()| DrainOutcome::Converged),
        Err(_) => Ok(DrainOutcome::ForcedAfterTimeout),
    }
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

    /// b324/b411 优雅停机形状锁（main 侧）：serve 必须**同时**挂两层防护——
    /// ① `with_graceful_shutdown` 接 [`shutdown_signal`]（应用层信号广播，WS 臂据此收敛）；
    /// ② drain 预算经 [`serve_with_drain_timeout`] **在信号之后**起算（顽固连接兜底）。
    ///
    /// 删掉任何一层，进程就会在"有活跃 WS 连接"或"有半开 socket"时永久挂起——
    /// docker/k8s 的强杀超时会把每次滚动发布变成 SIGKILL（导出/投递任务腰斩）。
    ///
    /// **b411 修正**：本锁原来断言的正是 `timeout(30s, serve_fut)` 这个字面形态，
    /// 等于把"预算从 serve 启动起算"钉成合格形态 —— 缺陷在锁的保护下活了 85 轮。
    /// 现在正向钉"委派给收敛器"，**反向禁止**旧形态再长回来（只改正向会让旧写法
    /// 与新写法同时通过，而两者语义相反）。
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
            text.contains("serve_with_drain_timeout("),
            "main.rs 的 serve 必须经 common::shutdown::serve_with_drain_timeout 收敛——\
             没有它，半开 socket 的顽固连接会让进程在 SIGTERM 后永久挂起"
        );
        assert!(
            text.contains("stepby_axum::common::shutdown::subscribe()"),
            "main.rs 必须自己订阅停机信号并交给收敛器——收敛器要靠它判断\
             \"信号何时到达\"来开始计预算"
        );
        assert!(
            !text.contains(
                "tokio::time::timeout(Duration::from_secs(SERVE_DRAIN_TIMEOUT_SECS), serve_fut)"
            ),
            "禁止把 drain 预算套在整段 serve 生命周期上：`tokio::time::timeout` 从**创建**起计时，\
             进程启动满 30 秒就会被判\"drain 超时\"强制退出（b411 立案，服务每 30s 自杀一次）"
        );
        // 反向活性：Duration 仍被 drain 预算使用（防止改签名后锁钉的是死路径）
        assert!(
            text.contains("use std::time::Duration;"),
            "main.rs 需要(Duration 已被 drain 超时使用)"
        );
    }

    /// **b411 回归判据**：drain 预算必须从**信号到达**起算，不得从 serve 启动起算。
    ///
    /// 用暂停时钟把 30s 压成虚拟时间：信号前推进 600s 必须仍在跑（旧实现此处已强杀），
    /// 信号后 29s 未到预算、31s 才判 `ForcedAfterTimeout`。
    /// 变异实证：把 `timeout(30s, ...)` 套回整段 serve ⇒ 第 ① 步 `try_recv` 立即拿到结局，当场红。
    #[tokio::test(start_paused = true)]
    async fn drain_budget_starts_at_signal_not_at_serve_start() {
        let (tx, rx) = watch::channel(false);
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let out = serve_with_drain_timeout(
                std::future::pending::<Result<(), std::io::Error>>(),
                rx,
                Duration::from_secs(30),
            )
            .await;
            let _ = done_tx.send(matches!(out, Ok(DrainOutcome::ForcedAfterTimeout)));
        });
        // 让被 spawn 的任务先跑到 select! 并注册唤醒
        tokio::task::yield_now().await;

        // ① 正常服务期：推进 600s（≫30s 预算）不得收敛
        tokio::time::advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        assert!(
            done_rx.try_recv().is_err(),
            "serve 启动满 600s（远大于 30s 预算）就被收敛 ⇒ 预算从启动起算，\
             服务会每 30 秒自杀一次（b411 立案的原缺陷形态）"
        );

        // ② 信号到达后 29s：仍在预算内
        tx.send(true)
            .expect("watch 发送端由本作用域持有，send 必然成功");
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        assert!(
            done_rx.try_recv().is_err(),
            "drain 预算 30s：信号后第 29s 不得判超时"
        );

        // ③ 越过预算 ⇒ 必须收敛，且结局如实标注为 ForcedAfterTimeout
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let forced = done_rx.try_recv().expect("越过 drain 预算必须收敛");
        assert!(
            forced,
            "预算耗尽后的结局必须是 ForcedAfterTimeout——把强杀播成\"优雅停机\"会让运维误判"
        );
    }

    /// 连接在预算内收敛 ⇒ `Converged`（不得误报强杀）
    #[tokio::test]
    async fn drain_converging_within_budget_is_reported_as_converged() {
        let (tx, rx) = watch::channel(false);
        let (conv_tx, conv_rx) = tokio::sync::oneshot::channel::<()>();
        let serve = async move {
            let _ = conv_rx.await;
            Ok::<(), std::io::Error>(())
        };
        let task = tokio::spawn(serve_with_drain_timeout(serve, rx, Duration::from_secs(30)));
        tokio::task::yield_now().await;
        tx.send(true).expect("置位停机信号");
        tokio::task::yield_now().await;
        conv_tx.send(()).expect("通知 serve 收敛");
        let out = task
            .await
            .expect("收敛任务不得 panic")
            .expect("serve 本身无错");
        assert_eq!(
            out,
            DrainOutcome::Converged,
            "预算内正常收敛必须判 Converged"
        );
    }

    /// serve 自身出错（如 accept 失败）必须在信号之前如实上抛，不得被吞成 drain 结局
    #[tokio::test]
    async fn serve_error_before_signal_propagates() {
        let (_tx, rx) = watch::channel(false);
        let serve = async { Err::<(), std::io::Error>(std::io::Error::other("accept 失败")) };
        let r = serve_with_drain_timeout(serve, rx, Duration::from_secs(30)).await;
        assert!(
            r.is_err(),
            "serve 自身错误必须在信号前上抛——被当成 Converged 会让 bind/accept 故障静默"
        );
    }

    /// **真实 socket 判据**（b411）：预算压到 300ms，启动后每 300ms 探测一次共三次，
    /// 全部必须成功。纯 future 单测只能证明包装器的语义，抓不到"真实 accept 循环被提前
    /// 收敛"这类跨层事实（这是本轮唯一能在毫秒级复现该缺陷的采集面）。
    #[tokio::test]
    async fn real_socket_stays_alive_past_the_drain_budget() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定临时端口");
        let addr = listener.local_addr().expect("取本地地址");
        let (tx, rx) = watch::channel(false);

        let mut serve_rx = rx.clone();
        // `WithGracefulShutdown` 只实现 `IntoFuture`（不是 `Future`），必须先 await 成 future
        let serve = async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    loop {
                        if *serve_rx.borrow_and_update() {
                            return;
                        }
                        if serve_rx.changed().await.is_err() {
                            return;
                        }
                    }
                })
                .await
        };
        let task = tokio::spawn(serve_with_drain_timeout(
            serve,
            rx,
            Duration::from_millis(300),
        ));

        for i in 1..=3u64 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut s = tokio::net::TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "第 {i} 次探测（启动后 {}ms，预算 300ms）连接失败：{e} \
                     ⇒ 服务已被 drain 预算提前收敛（b411 缺陷形态）",
                        i * 300
                    )
                });
            s.write_all(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
                .await
                .expect("写请求");
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.expect("读响应");
            let head = String::from_utf8_lossy(&buf);
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "第 {i} 次探测状态行异常：{}",
                head.lines().next().unwrap_or("")
            );
        }

        tx.send(true).expect("置位停机信号");
        let out = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("信号后必须在预算内收敛")
            .expect("收敛任务不得 panic")
            .expect("serve 本身无错");
        assert_eq!(
            out,
            DrainOutcome::Converged,
            "无活跃连接时 drain 应判 Converged（Connection: close 已让连接全部结束）"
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
