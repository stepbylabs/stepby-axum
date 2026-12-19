// stepby-axum/src/main.rs
//! stepby-axum 应用入口
//! 1. 加载 .env 环境变量
//! 2. 安装 panic hook（将 panic 转入 tracing 结构化日志）
//! 3. 构建 8MB 栈大小的 Tokio runtime（项目硬约束）
//! 4. 调用 AppInitializer 完成初始化（配置/日志/DB/Redis/AppState）
//! 5. 构建 Router 并启动 axum HTTP 服务
//! 6. 监听 SIGTERM 优雅关闭（含调度器关闭，超时 10 秒保护）

use std::time::Duration;

use stepby_axum::{initialize::AppInitializer, router};
use tokio::net::TcpListener;

/// 优雅关闭调度器的超时时间（秒）。
///
/// 超时后强制退出，避免 shutdown 流程卡死导致进程无法退出。
const GRACEFUL_SHUTDOWN_TIMEOUT_SECS: u64 = 10;

fn main() -> anyhow::Result<()> {
    // 1. 加载 .env 环境变量（失败不阻断，生产环境可能无 .env）
    let _ = dotenvy::dotenv();

    // 2. 安装 panic hook：将 panic 转入 tracing 结构化日志（P0-New-4）
    init_panic_hook();

    // 3. 构建 Tokio runtime，手动指定 8MB 线程栈大小（项目硬约束，P0-New-10）
    //    默认 2MB 在递归序列化（如 OpenAPI 递归类型）或深层调用栈下可能栈溢出
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024) // 8MB
        .build()?;

    runtime.block_on(async_main())
}

/// 异步主逻辑
async fn async_main() -> anyhow::Result<()> {
    // 初始化编排：加载配置 -> 日志 -> DB -> Redis -> AppState
    let state = AppInitializer::run("config/config.toml").await?;

    // 重置 WebSocket 连接计数（P4 修复）：
    // 服务启动时所有历史 WS 连接必然已失效，但 Redis 中 ws_conn:{user_id} 计数可能残留陈旧值
    // （DECR 的 spawn 任务在 runtime 关闭时未执行 / 进程异常退出 / 网络闪断未及时 DECR），
    // 陈旧计数会让该用户后续所有 WS 握手返回 429，实时通知静默失效。
    // 必须在路由构建前清理，使新连接从零计数开始。
    stepby_axum::handler::ws_handler::reset_ws_conn_counts(&state).await;

    // 提取监听地址（在 state 被路由消费前取出）
    let host = state.config.server.host.clone();
    let port = state.config.server.port;
    let addr = stepby_axum::common::net_addr::format_host_port(&host, port);

    // 提取调度器引用（在 state 被 router 消费前 clone 出来，用于优雅关闭时调用 shutdown）
    // 修复 P0-R81-020：原 main.rs 无调度器关闭流程，导致关闭时定时任务仍在执行
    let job_scheduler = state.job_scheduler.clone();

    // 构建应用路由（叠加全局中间件）
    // 外部依赖探活的启动检查（AGENTS #5 前半件）：state 即将被 router 消费，
    // 先克隆 Arc；`off` 档位下 [`startup_probe`] 内部直接返回，不发起任何出站请求。
    let probe_state = state.clone();

    // local 档共享态过期行 GC（批八十五 项 C）：`[cache].gc_interval_secs` 此前**没有读点**，
    // 于是 `sys_shared_kv`/`sys_shared_lock` 的过期行只增不删（读路径有 is_expired 过滤，
    // 正确性无碍，但单机部署无人清库会无限累积）。redis 档不启动——键由 TTL 自过期，
    // 这两张表在 redis 档根本不被写。周期取启动只读（AGENTS C.7）。
    if stepby_axum::config::settings::CacheMode::Local
        == state.config.cache.resolve_mode(&state.config.redis.url)
    {
        let gc_metrics = state.observability.metrics.clone();
        stepby_axum::shared_store::gc::spawn_shared_store_gc(
            state.db.clone(),
            state.config.cache.gc_interval_secs,
            Some(gc_metrics),
        );
    }
    // 回放孤儿 `running` 的周期回收（b177 / N-174-B）：首轮立即执行，此后每 5 分钟一轮。
    // 本表不在任何启动兜底里（b174 实测），而惰性回收只在"有人再次启动同一录制"时触发
    // ⇒ 无人重试时界面会长期显示一次永不结束的"运行中"。回收只按陈旧线（预算上限 + 180s
    // 余量）落 `failed`，不触碰仍在预算内执行的运行。
    stepby_axum::service::op_recording_replay::OpRecordingReplayService::spawn_stale_run_reclaimer(
        state.clone(),
    );
    // b418：任务中心孤儿 `pending/running` 行的周期回收（首轮立即执行，此后每 5 分钟一轮）。
    // 启动期兜底（initialize 4.2c-b）只覆盖"进程被杀后重启"这一种死法；进程连续运行数周时，
    // 中途 panic 打断的任务（例如导出构建）同样会留下一条永不结束的假进度——任务页还会为它
    // 每 5 秒轮询一次。回收只按陈旧线（30 分钟，与 db_state_audit 同源）落 `failed`，
    // 由域内回收器负责的类型（replay）不在本回收器的收敛面内。
    stepby_axum::service::sys_task_service::SysTaskService::spawn_stale_task_reclaimer(
        state.clone(),
    );
    // b274（Y'-1）：`/metrics` 匿名开放警示。metrics_token 为空时鉴权分支整段跳过
    // （health.rs"向后兼容"缺省），未认证者可拉取版本号/DB 连通性/连接池/全量 HTTP
    // 指标/资源闸余量——与 DOCS_ENABLED、PERMISSION_DENY_BY_DEFAULT 两个同族开关
    // 的 fail-closed 缺省不一致，且此前唯一的信号是文档。debug 构建下匿名访问是
    // 本地 curl/Prometheus 的文档化意图（不刷屏）；release 构建下启动即 WARN。
    if !cfg!(debug_assertions) && state.config.monitor.metrics_token.is_empty() {
        tracing::warn!(
            "[monitor].metrics_token 未配置：/metrics 将匿名开放（版本号/DB 连通性/连接池/HTTP 指标/资源闸余量可被未认证拉取）。\
             请配置该 token，或在反向代理层限制 /metrics 来源"
        );
    }
    let app = router::build_app(state);
    if probe_state.config.health.external_probe_mode()
        != stepby_axum::config::settings::ExternalProbeMode::Off
    {
        stepby_axum::common::background::spawn_tracked(
            "health_startup_probe",
            std::time::Duration::from_secs(30),
            Some(probe_state.observability.metrics.clone()),
            async move {
                stepby_axum::handler::health_probes::startup_probe(&probe_state).await;
            },
        );
    }

    // 启动 HTTP 服务
    // BUILD_TIMESTAMP / GIT_HASH / GIT_DIRTY 由 build.rs 注入，便于日志溯源构建版本
    let listener = TcpListener::bind(&addr).await?;

    // 启动日志在 bind 成功之后输出（反映"端口已真正开始监听"，而非仅准备就绪）
    tracing::info!(
        "服务启动于 http://{} (build_ts={}, git={}{})",
        addr,
        env!("BUILD_TIMESTAMP"),
        env!("GIT_HASH"),
        env!("GIT_DIRTY"),
    );

    // Slowloris 防护说明：
    // axum 0.8 重构后 Serve 不再暴露 http1_header_read_timeout / tcp_nodelay 方法，
    // 改为在 router 层通过 tower_http::timeout::TimeoutLayer 设置请求级超时（见 build_app），
    // 防止慢速请求耗尽连接池。生产环境建议同时在反向代理（Nginx）层配置
    // client_header_timeout / client_body_timeout 实现纵深防御。
    //
    // b324 优雅停机（P1）：升级（WebSocket）连接不被 hyper 的 graceful_shutdown 收敛
    // （活跃客户端持续回 pong ⇒ 业务读循环永不退出 ⇒ serve 永不返回）。修复双层：
    // ① 应用层信号广播——`shutdown_signal()`（common::shutdown）收到信号时置位全局
    //    watch，每条 WS 连接的 shutdown 臂发 GoingAway Close 后退出，serve 的 graceful
    //    等待随之收敛（优雅优先：客户端可感知"服务端停机"）；
    // ② 本层超时兜底——若有顽固连接（写卡死在半开 socket 等）仍未退出，超时后强制
    //    收敛保证进程必然退出。兜底值 = WS 写超时 10s + Close 应答余量 20s（正常路径
    //    WS 臂在信号后秒级退出，超时只在异常路径生效）。
    //
    // b411 修正：这个预算**只能从"信号到达"起算**。此前写成
    // `tokio::time::timeout(30s, serve_fut)`，而 `tokio::time::timeout` 从**创建**起计时
    // ⇒ 进程启动满 30 秒必然走进"drain 超时"分支被强制退出（服务每 30s 自杀一次，
    // 且日志写"服务已优雅关闭"，看起来完全正常；只有长于 30 秒的链路能看见）。
    // 现在两阶段由 `common::shutdown::serve_with_drain_timeout` 承担，并配真实 socket 判据。
    // `WithGracefulShutdown` 只实现 `IntoFuture`（不是 `Future`），先 await 成 future
    // 再交给收敛器——收敛器需要**同一个** future 在两个阶段里各 poll 一次。
    let serve_fut = async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(stepby_axum::common::shutdown::shutdown_signal())
        .await
    };

    const SERVE_DRAIN_TIMEOUT_SECS: u64 = 30;
    match stepby_axum::common::shutdown::serve_with_drain_timeout(
        serve_fut,
        stepby_axum::common::shutdown::subscribe(),
        Duration::from_secs(SERVE_DRAIN_TIMEOUT_SECS),
    )
    .await
    {
        Ok(stepby_axum::common::shutdown::DrainOutcome::Converged) => {
            tracing::info!("HTTP 服务已停止（连接全部优雅收敛）")
        }
        Ok(stepby_axum::common::shutdown::DrainOutcome::ForcedAfterTimeout) => tracing::warn!(
            "HTTP 服务 drain 超时（信号后 >{SERVE_DRAIN_TIMEOUT_SECS}s，存在未收敛的连接），强制退出"
        ),
        Err(e) => return Err(e.into()),
    }

    // 优雅关闭调度器（P0-R81-020）
    // 使用 GRACEFUL_SHUTDOWN_TIMEOUT_SECS 超时保护，避免 shutdown 流程卡死导致进程无法退出
    match tokio::time::timeout(
        Duration::from_secs(GRACEFUL_SHUTDOWN_TIMEOUT_SECS),
        job_scheduler.shutdown(),
    )
    .await
    {
        Ok(Ok(_)) => tracing::info!("调度器已正常关闭"),
        Ok(Err(e)) => tracing::warn!("调度器关闭失败（不阻断退出）: {}", e),
        Err(_) => tracing::warn!(
            "调度器关闭超时（>{}s），强制退出",
            GRACEFUL_SHUTDOWN_TIMEOUT_SECS
        ),
    }

    // b646：优雅停机时把 OTLP 队列尾部批次与指标快照刷出（内部 6s 超时保护，不阻断退出）
    match tokio::time::timeout(
        Duration::from_secs(8),
        stepby_axum::observability::otlp::shutdown(),
    )
    .await
    {
        Ok(_) => tracing::info!("OTLP 导出器已刷出并停止"),
        Err(_) => tracing::warn!("OTLP 导出器关闭等待超时（>8s），继续退出"),
    }

    tracing::info!("服务已优雅关闭");
    Ok(())
}

/// 安装 panic hook，将 panic 信息写入 tracing 结构化日志（P0-New-4）
///
/// 保留默认 hook 的行为（打印到 stderr），额外通过 tracing::error 记录，
/// 便于日志采集系统（如 ELK / Loki）统一收集 panic 事件。
fn init_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        tracing::error!(
            target: "panic",
            location = %location,
            payload = %payload,
            "panic occurred"
        );
        default_hook(info);
    }));
}
