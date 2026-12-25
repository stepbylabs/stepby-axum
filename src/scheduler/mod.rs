// stepby-axum/src/scheduler/mod.rs
//! 定时任务调度内核
//!
//! 设计要点：
//! - 基于 `tokio-cron-scheduler` 独立实现，不依赖外部框架的调度器
//! - 调度内核与 Web 层完全解耦，仅依赖 `sea-orm` + `tokio` + `tokio-cron-scheduler` + `tracing`
//! - 通过 `Arc<JobScheduler>` 注入 AppState，不使用全局 Lazy
//! - 任务执行异常捕获写日志，不影响调度器和其他任务
//! - 并发控制：`concurrent='1'` 时检查 executing_jobs 跳过重叠执行
//! - 超时控制：60 秒超时被 tokio::time::timeout 杀死

pub mod cluster;
pub mod registry;

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use sea_orm::{DatabaseConnection, Set};
use tokio::sync::RwLock;
use tokio_cron_scheduler::{Job, JobScheduler as TokioScheduler};

/// 任务执行超时时间（秒）
/// REGRESS-008：锁 TTL 必须大于此值，否则锁过期后其他实例可重复执行
const TASK_TIMEOUT_SECS: u64 = 60;
/// 分布式锁 TTL（秒），等于 TASK_TIMEOUT_SECS × 1.5，留 50% 余量
///
/// R8-CONC-007：锁 TTL 与任务超时联动，确保任务在超时窗口内锁不会自然过期。
/// 即便任务接近超时，renew_lock 续期任务也会在执行过半时延长 TTL，
/// 避免长任务执行中锁过期被其他实例重复获取。
const LOCK_TTL_SECS: u64 = TASK_TIMEOUT_SECS * 3 / 2;
/// 锁续期间隔（秒），取 TASK_TIMEOUT_SECS / 2，确保任务执行过半时触发续期
const LOCK_RENEW_INTERVAL_SECS: u64 = TASK_TIMEOUT_SECS / 2;
/// 消息发送失败单批次重试上限（防止单次重试耗时过长）
const MESSAGE_RETRY_BATCH: u64 = 100;
/// b658：WebHook 自动重试单批上限（每行最长 30s 出站超时 + 16 permits 并发闸；
/// 每轮最多 20 行，避免单轮在单实例上堆积过久）。
const WEBHOOK_AUTO_RETRY_BATCH: usize = 20;
/// 内置"整轮"任务锁 TTL（秒）——`ClusterLock` **没有续期任务**（只有用户任务
/// `JobLockGuard` 有 `lock_renew`），所以 TTL 的语义是"崩溃兜底"，不是"周期 + 余量"。
///
/// b342：原取值 `55`（周期 60s - 5s）对 `msg_send_retry` / `report_sub_due` 是**短于
/// 真实执行时间**的：一批最多 100 条消息重试，单条外部投递超时就是秒级，整批轻易
/// 越过 55s；锁一过期另一实例立刻拿到并并发执行 ⇒ **同一批通知/报表被重复投递**
/// （用户收到两封邮件、两条站内信）。同族的 `chunk_cleanup` 早就用 1500s 就是这个道理。
/// 取 10 分钟：崩溃后最多延迟 10 分钟恢复轮询（可接受，非错误），远大于正常执行时间。
const BUILTIN_ROUND_LOCK_TTL_SECS: u64 = 600;
/// `.tmp` 孤儿文件的超龄线（秒，b324）：24h。
///
/// `atomic_write` 的临时文件生命周期 = 一次写盘（毫秒~秒级，重文件几十秒），24h 是
/// **三个数量级**的余量——正常路径的 `.tmp` 在写完即被 rename 掉或失败路径被清掉，
/// 只有"create 之后进程死掉"的孤儿才会活到超龄线。与分片区的 `TTL + 600` 同哲学：
/// 宁可晚几轮清，绝不误删正在写的文件。
const TMP_SWEEP_STALE_AFTER_SECS: u64 = 24 * 3600;
/// 任务日志写入的有界重试策略（R5-IDEMP-35）：3 次尝试 / 100ms 间隔。
///
/// 原实现单次 `insert` 失败即放弃（仅 `tracing::error!`），DB 短暂抖动会直接丢失审计。
/// 与操作日志写入（`service/sys_oper_log_service`）复用同一 `utils::retry` 助手。
const JOB_LOG_WRITE_RETRY: RetryPolicy = RetryPolicy::new(3, Duration::from_millis(100));

use crate::config::Settings;
use crate::entity::sys_job::Model as SysJobModel;
use crate::entity::sys_job_log;
use crate::repository::sys_job::SysJobRepository;
use crate::repository::sys_job_log::SysJobLogRepository;
use crate::utils::retry::{RetryPolicy, retry_async};

// ==================== 错误类型 ====================

/// 调度内核错误类型（不依赖 Web 框架）
#[derive(Debug)]
pub enum SchedulerError {
    /// cron 表达式解析失败
    InvalidCron(String),
    /// 调度器内部错误（add/remove/start 失败）
    SchedulerInternal(String),
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchedulerError::InvalidCron(msg) => write!(f, "invalid cron expression: {}", msg),
            SchedulerError::SchedulerInternal(msg) => {
                write!(f, "scheduler internal error: {}", msg)
            }
        }
    }
}

impl std::error::Error for SchedulerError {}

/// 手动执行一次（`run_once`）的**受理结果**。
///
/// 为什么需要区分：手动执行是"受理后异步跑"，处理器不能等任务跑完再回响应；但
/// 旧实现无论派发与否都返回 `Ok(())`，于是 `concurrent='1'`（禁止并发，默认）的任务
/// 正在跑时再点一次「执行一次」，后台 `ExecutingFlagGuard::try_acquire` 直接跳过，
/// 接口却仍回 200 —— 前端弹「执行成功」。用户据此认为"又跑了一遍"，
/// 实际一次都没有：这是 AGENTS ㊺"不可观测的成功"在任务管理页的形态。
///
/// 判据落在这里而不是前端：`executing_jobs` 只有调度器知道，前端无从判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOnceOutcome {
    /// 已取到执行权，任务已派发到后台
    Started,
    /// 本实例已有同一任务在执行（`concurrent='1'`），本次**未派发**
    Busy,
}

/// 一次任务执行的**真实结局**（b415）。
///
/// 立案：`run_once` 只回「已派发」，而手动执行接口据此回 `200 执行成功`。任务目标未注册、
/// 任务函数报错、任务超时——三种结局都只在 `sys_job_log` 里，用户在界面上看到的是绿色
/// 「执行成功」。实测：`invoke_target=noSuchTask.run` 的任务点「执行一次」→
/// `200 {"msg":"执行成功"}`，而同一次执行的 job_log 是 `status=1 未找到调用目标: noSuchTask.run`。
/// 这与 `run_once` 里已经自省过的「㊺ 不可观测的成功」是同一个类，只修了「闸被占用」那一半。
///
/// 因为任务体本身有 `TASK_TIMEOUT_SECS` 上限，把结局回传给请求方是**有界**的等待
/// （远小于路由层 120s 止损），不需要轮询也不需要长连接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRunReport {
    /// 任务是否失败（`sys_job_log.status == '1'`）
    pub failed: bool,
    /// 耗时（毫秒，与 job_log 的 `duration_ms` 同源同一个计时点）
    pub elapsed_ms: u64,
    /// 与 job_log `job_message` 逐字同源的说明（成功为任务返回消息 + 耗时；
    /// 失败为 `Job execution failed: …`）
    pub message: String,
}

impl TaskRunReport {
    /// 任务体跑完了但失败（job_log status='1' 的同源结局）
    fn failed(elapsed_ms: u64, message: String) -> Self {
        Self {
            failed: true,
            elapsed_ms,
            message,
        }
    }

    /// 任务体跑完了且成功
    fn succeeded(elapsed_ms: u64, message: String) -> Self {
        Self {
            failed: false,
            elapsed_ms,
            message,
        }
    }

    /// **没跑**（共享态存储不可用 / 分布式锁被其他实例持有 / 本实例禁止并发跳过）。
    ///
    /// 这一档与「跑失败」在 job_log 里都没有行（跳过路径不写日志），但对**手动执行**的
    /// 用户必须如实回报——否则"点了执行一次，什么都没发生"又会退回不可观测的成功。
    fn not_run(reason: &str) -> Self {
        Self {
            failed: true,
            elapsed_ms: 0,
            message: format!("任务未执行：{reason}"),
        }
    }
}

/// SchedulerError → ServiceError 转换（Service 层 ? 自动使用）
impl From<SchedulerError> for crate::common::error::ServiceError {
    fn from(err: SchedulerError) -> Self {
        match err {
            SchedulerError::InvalidCron(_msg) => crate::common::error::ServiceError::bad_request(
                &crate::tr!("error.job.cron_invalid"),
            ),
            SchedulerError::SchedulerInternal(msg) => {
                tracing::error!("调度器内部错误: {}", msg);
                crate::common::error::ServiceError::internal(&crate::tr!(
                    "error.scheduler.operation_failed"
                ))
            }
        }
    }
}

// ==================== 调度内核封装 ====================

/// 调度器重同步的结局（只用于日志与管理端提示，不做指标标签——标签基数会随任务数增长）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobReloadSummary {
    /// 成功从调度器摘掉的旧任务数
    pub dropped: usize,
    /// 重同步之后在册的任务数（= 恢复后的库里 `status='0' AND del_flag='0'` 且 cron 合法的那些）
    pub scheduled: usize,
}

/// 调度内核封装（不依赖 Web 框架）
///
/// 持有：
/// - `TokioScheduler`：tokio-cron-scheduler 实例
/// - `DatabaseConnection`：用于任务执行时写日志（Clone 廉价，内部 Arc 共享连接池）
/// - `running_jobs`：job_id → scheduler 内部 job guid 映射（用于精确移除）
/// - `executing_jobs`：正在执行中的任务标记（用于并发控制）
pub struct JobScheduler {
    scheduler: Arc<TokioScheduler>,
    db: DatabaseConnection,
    /// 共享态存储句柄，用于分布式锁（多实例部署时防止任务重复执行）
    store: Arc<dyn crate::shared_store::SharedStore>,
    /// 运行中任务的 UUID 映射（job_id -> scheduler 内部 job guid）
    running_jobs: RwLock<HashMap<i64, uuid::Uuid>>,
    /// 正在执行中的任务标记（job_id -> true）
    /// 用于 concurrent='1' 时禁止并发执行
    /// 使用 std::sync::Mutex 以支持 ExecutingFlagGuard 的同步 Drop
    /// （锁持有时间极短，不跨 await，符合异步上下文使用约束）
    executing_jobs: Arc<std::sync::Mutex<HashMap<i64, bool>>>,
    /// 是否注册了内置 cron（生产 true；测试 harness 走 `new_without_builtin_crons` 为 false）
    builtin_crons_registered: bool,
    /// cron 字段求值时区（b321：`[scheduler].timezone`；默认 UTC = 历史行为）。
    /// `Job::new_async` 内部恒按 UTC 解释 cron 字段——注释里的"凌晨 3:00"在中国部署
    /// 实际是 11:00 触发；本字段让注册/校验/展示三口径钉到同一时区。
    tz: chrono_tz::Tz,
    /// b348：自引用弱句柄（构造点 `Arc::new` 后立即 `set(Arc::downgrade(..))`）。
    ///
    /// 用途：cron 失配自愈。多实例部署下 `edit_job` 只热更**编辑实例**的调度器
    /// （`update_job` = 本实例 remove+add），其他实例的注册仍是旧 cron——b342 的
    /// 执行前重读只校验 status/del_flag 并刷新执行参数，**触发时刻仍由旧注册决定**：
    /// 管理员把 03:00 改成 04:00 后，其他实例在 03:00 照常触发（任务在用户已废弃的
    /// 时刻真实执行）。闭包在失配时跳过执行并经本句柄 update_job_erased 重注册新 cron
    /// （弱句柄避免 JobScheduler ↔ 闭包的强引用环；upgrade 失败 = 正在关停，跳过即可）。
    /// 测试 harness 未 set 时 upgrade 恒 None ⇒ 行为与改造前一致（仅跳过不重注册）。
    /// `pub(crate)`：构造点（initialize）在 `Arc::new` 后立即 set 弱句柄。
    pub(crate) self_weak: std::sync::OnceLock<std::sync::Weak<JobScheduler>>,
}

/// 内置任务构造 + 注册样板收敛（B-4）
///
/// 原 `register_builtin_scheduled_jobs` 里每个任务重复写：
/// `Job::new_async(cron, cb).map_err(create)?` → `scheduler.add(job).await.map_err(add)?`。
/// 本助手把两处错误映射收敛为单点，`name` 仅用于错误消息（中文任务名）。
///
/// 仅收敛「构造 + 注册」错误样板；任务闭包体原样保留（闭包内含大量业务理由注释，
/// 表驱动化会丢失这些知识、收益为负——见 B-4 评审结论）。
///
/// b321：`tz` 显式传递——`Job::new_async` 内部恒按 UTC 解释 cron 字段（它就是
/// `new_async_tz(schedule, Utc, ..)`），"凌晨 3:00"类注释的字段语义必须由
/// `[scheduler].timezone` 决定而不是被库的缺省吞掉。
async fn add_builtin_job<F>(
    scheduler: &TokioScheduler,
    tz: chrono_tz::Tz,
    name: &str,
    cron: &str,
    callback: F,
) -> Result<(), SchedulerError>
where
    F: FnMut(
            uuid::Uuid,
            TokioScheduler,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync
        + 'static,
{
    let job = Job::new_async_tz(
        crate::common::cron_compat::normalize_quartz_cron(cron).as_str(),
        tz,
        callback,
    )
    .map_err(|e| SchedulerError::SchedulerInternal(format!("Failed to create {name}: {e}")))?;
    scheduler
        .add(job)
        .await
        .map_err(|e| SchedulerError::SchedulerInternal(format!("Failed to add {name}: {e}")))?;
    Ok(())
}

impl JobScheduler {
    /// 构造归档/导出用的存储后端；失败时**留痕**而不是静默 `None`。
    ///
    /// `None` 的语义是"归档不可用"：保留期清理的 archive 档会 fail-closed 报错、
    /// 依赖归档的导出任务直接失败。此前三处调用点都写 `.ok()`，把构造原因
    /// （未知 backend / S3 凭据或 endpoint 缺失）整个丢掉——运维只看到"配置矛盾"
    /// 或"任务失败"，看不到**为什么**（b97）。错误串只含 i18n 文案与 backend 名，
    /// 不含凭据或绝对路径（C.9），可直接带出。
    ///
    /// 前台上传链不受这里影响：它走 `resolve_storage` 现场构造并把错误回给请求方。
    fn storage_for_archive(config: &Settings) -> Option<Arc<dyn crate::storage::StorageBackend>> {
        match crate::storage::new_backend(&config.upload) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "存储后端构造失败：归档/导出类后台任务将不可用（前台上传链不受影响）"
                );
                None
            }
        }
    }

    /// 创建并启动调度器（生产路径：注册内置 cron）
    ///
    /// 内部流程：
    /// 1. 创建 TokioScheduler 并 start()
    /// 2. 注册内置任务函数到 registry
    pub async fn new(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        ip_location_service: crate::service::IpLocationService,
        config: Arc<Settings>,
    ) -> Result<Self, SchedulerError> {
        Self::build(
            db,
            store,
            ip_location_service,
            config,
            Arc::new(crate::state::WsHub::default()),
            true,
        )
        .await
    }

    /// b679：生产引导用——与 `AppState` 共享同一份 `WsHub`，让内置任务的站内信实时推送
    /// 能到达当前进程的在线连接（其余行为与 [`Self::new`] 等价，注册内置 cron）。
    pub async fn new_with_ws_hub(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        ip_location_service: crate::service::IpLocationService,
        config: Arc<Settings>,
        ws_hub: Arc<crate::state::WsHub>,
    ) -> Result<Self, SchedulerError> {
        Self::build(db, store, ip_location_service, config, ws_hub, true).await
    }

    /// 测试 harness 专用：**不注册内置 cron**（invoke_target 注册照旧）。
    ///
    /// 内置 cron 按**墙钟**周期直接改写数据面（`msg_send_retry` 每分钟认领待重试行、
    /// `login_anomaly_detector` 每 5 分钟写告警通知、`cleanup_expired_logs` 每日清理）。
    /// 测试进程里这些任务与用例并行跑在同一份隔离库上，于是"本轮只被认领一次"这类
    /// 断言是否成立**由用例运行时长决定**（b137 实测：4 线程并发 + 外部负载下
    /// `test_msg_retry_pending_fails_orphan_row_without_blocking_batch` 的兄弟行
    /// retry_count 从 1 变成 2 —— 分钟边界正好落在用例窗口内，cron 合法地又认领一轮；
    /// 同一份码单独跑恒为 1）。这不是"放宽断言"能修的：判据的前提（无并发认领者）
    /// 必须由环境**构造**出来，所以缺陷落在 harness 侧而不是用例侧。
    /// 生产路径仍走 `new`（注册），由 `builtin_cron_registration_has_two_explicit_entry_points`
    /// 钉住两条路径的委派值。
    pub async fn new_without_builtin_crons(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        ip_location_service: crate::service::IpLocationService,
        config: Arc<Settings>,
    ) -> Result<Self, SchedulerError> {
        Self::build(
            db,
            store,
            ip_location_service,
            config,
            Arc::new(crate::state::WsHub::default()),
            false,
        )
        .await
    }

    async fn build(
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        ip_location_service: crate::service::IpLocationService,
        config: Arc<Settings>,
        ws_hub: Arc<crate::state::WsHub>,
        register_builtin_crons: bool,
    ) -> Result<Self, SchedulerError> {
        let scheduler = TokioScheduler::new().await.map_err(|e| {
            SchedulerError::SchedulerInternal(format!("Failed to create scheduler: {}", e))
        })?;

        scheduler.start().await.map_err(|e| {
            SchedulerError::SchedulerInternal(format!("Failed to start scheduler: {}", e))
        })?;

        // 注册内置任务函数（含日志保留期清理任务）
        // 批五十九：注册 cleanup_expired_logs 的 invoke_target——管理员可经 sys_job
        // 执行一次手动触发（b54-b57 接线的运行栈真实验证路径 + 运营能力补齐）
        let archive_storage_for_registry = Self::storage_for_archive(&config);
        register_builtin_tasks(
            db.clone(),
            config.clone(),
            archive_storage_for_registry,
            store.clone(),
        );

        // 注册并调度内置 cron 任务（日志保留期清理，每日凌晨 3:00 执行；登录异常检测，每 5 分钟执行；IP 库自动更新，按 cron 配置）
        if register_builtin_crons {
            if let Err(e) = Self::register_builtin_scheduled_jobs(
                &scheduler,
                db.clone(),
                store.clone(),
                ip_location_service,
                config.clone(),
                ws_hub.clone(),
            )
            .await
            {
                tracing::warn!("内置定时任务调度注册失败（不阻断启动）: {}", e);
            }
        } else {
            tracing::info!("内置 cron 未注册（宿主显式关闭：测试 harness 不得有墙钟后台写入）");
        }

        // b73：错过 03:00 窗口的补跑（发布/重启几乎总在凌晨之外，漏跑即整日无补偿）
        catch_up_retention_if_stale(db.clone(), config.clone(), store.clone()).await;

        // b321：cron 字段求值时区（`[scheduler].timezone`，默认 utc = 历史行为零变更）。
        // 解析一次贯穿全部注册点与校验/展示口径；非法值在 parse_timezone 内回落 UTC 并告警。
        let tz = crate::common::cron_compat::parse_timezone(&config.scheduler.timezone);
        tracing::info!(
            timezone = %config.scheduler.timezone,
            "调度器 cron 字段求值时区已解析（字段语义 = 该时区墙钟；默认 utc = 历史行为）"
        );

        Ok(Self {
            scheduler: Arc::new(scheduler),
            db,
            store,
            tz,
            running_jobs: RwLock::new(HashMap::new()),
            executing_jobs: Arc::new(std::sync::Mutex::new(HashMap::new())),
            builtin_crons_registered: register_builtin_crons,
            self_weak: std::sync::OnceLock::new(),
        })
    }

    /// 本实例是否注册了内置 cron（测试 harness 必须为 `false`，见
    /// `new_without_builtin_crons` 的文档；由 `build_isolated_state_with` 直接断言）
    pub fn builtin_crons_registered(&self) -> bool {
        self.builtin_crons_registered
    }

    /// b642：注册「导出定时订阅」内置任务（每分钟扫描到期订阅并提交异步导出）。
    ///
    /// 必须在 `AppState` 构造完成后调用（闭包只捕获 `Weak<AppState>`，不形成
    /// `AppState ↔ JobScheduler` 强引用环）；测试 harness 走
    /// `new_without_builtin_crons`，`builtin_crons_registered=false` 时直接跳过，
    /// 不会在集成测试里产生墙钟后台写入。
    ///
    /// 整轮锁沿用 `cluster_mode.requires_round_lock(true)`（与 `report_sub_due`
    /// 同款：改造前默认加锁 ⇒ `auto` 保持现状，`single`/`all` 不加锁，`leader` 加锁）。
    pub async fn register_export_subscription_job(
        self: &Arc<Self>,
        state: &Arc<crate::state::AppState>,
    ) {
        if !self.builtin_crons_registered {
            return;
        }
        let weak_state = Arc::downgrade(state);
        let cluster_mode = crate::scheduler::cluster::ClusterMode::parse_or_auto(
            &state.config.scheduler.cluster_mode,
        );
        let round_lock_needed = cluster_mode.requires_round_lock(true);
        let scheduler = self.scheduler.clone();
        if let Err(e) = add_builtin_job(
            scheduler.as_ref(),
            self.tz,
            "export subscription task",
            "0 */1 * * * *",
            move |_uuid, _l| {
                let weak_state = weak_state.clone();
                Box::pin(async move {
                    let Some(state) = weak_state.upgrade() else {
                        return;
                    };
                    const EXPORT_SUB_LOCK_KEY: &str = "lock:scheduler:export_sub_due";
                    let Some(_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        state.store.clone(),
                        EXPORT_SUB_LOCK_KEY,
                        round_lock_needed,
                        BUILTIN_ROUND_LOCK_TTL_SECS,
                        "export_sub_due",
                    )
                    .await
                    else {
                        return;
                    };
                    match crate::service::export_preset_service::run_due_subscriptions(&state).await
                    {
                        Ok(n) => {
                            if n > 0 {
                                tracing::info!("export_sub_due: 本次触发 {} 个到期的导出订阅", n);
                            }
                        }
                        Err(e) => {
                            tracing::error!("export_sub_due: 扫描导出订阅失败: {}", e);
                        }
                    }
                })
            },
        )
        .await
        {
            tracing::warn!("导出订阅内置任务注册失败（不阻断启动）: {}", e);
        } else {
            tracing::info!(
                "内置定时任务注册成功: export_sub_due (cron: '0 */1 * * * *', 按订阅自身 cron 到期提交异步导出)"
            );
        }
    }

    /// cron 字段求值时区（b321：`[scheduler].timezone`）。
    /// 下次执行时间展示（`calc_next_valid_time`）与注册/校验同源：三口径同一时区，
    /// 否则"页面显示 03:00、实际 11:00 触发"的分裂复现。
    pub fn timezone(&self) -> chrono_tz::Tz {
        self.tz
    }

    /// 注册并调度内置 cron 任务（直接添加到 TokioScheduler，不依赖 sys_job 表）
    ///
    /// 目前注册的内置调度任务：
    /// - `cleanup_expired_logs`：每日凌晨 3:00 清理 retention_days（默认 90）天前的日志（M2，cron: "0 0 3 * * *"）
    /// - `login_anomaly_detector`：每 5 分钟扫描最近 5 分钟失败登录，按 IP 分组阈值告警
    /// - `mmdb_auto_update`：按 `config.ip_location.auto_update_cron` 定时更新 mmdb 文件（默认每周二 04:00）
    async fn register_builtin_scheduled_jobs(
        scheduler: &TokioScheduler,
        db: DatabaseConnection,
        store: Arc<dyn crate::shared_store::SharedStore>,
        ip_location_service: crate::service::IpLocationService,
        config: Arc<Settings>,
        ws_hub: Arc<crate::state::WsHub>,
    ) -> Result<(), SchedulerError> {
        // 先 clone 出登录异常检测任务所需的 db/store，避免被 cleanup_job 闭包 move 后无法使用
        let anomaly_db = db.clone();
        let anomaly_store = store.clone();
        // b679：各内置任务闭包各自持有一份 WsHub（与 AppState 同一注册表）
        let msg_retry_ws_hub = ws_hub.clone();
        let report_sub_ws_hub = ws_hub.clone();
        let alert_ws_hub = ws_hub.clone();
        let flow_scan_ws_hub = ws_hub;
        // 审批超时扫描（flow_timeout_scan）所需：同样必须在 cleanup_job move db 之前克隆
        let flow_scan_db = db.clone();
        let flow_scan_store = store.clone();
        // 消息重试任务也需在 cleanup_job move 前 clone（db 非 Copy）
        let msg_retry_db = db.clone();
        let msg_retry_config = config.clone();
        let msg_retry_store = store.clone();
        // b658：WebHook 到期自动重试任务所需（在 cleanup_job move 前 clone）
        let webhook_retry_db = db.clone();
        let webhook_retry_store = store.clone();
        // G-10：孤儿分片清理任务同样需要 config 快照（TTL 阈值读取）
        let chunk_cleanup_config = config.clone();
        // 报表订阅推送任务同样需在 cleanup_job / msg_retry_job move 前 clone
        // （db / config 均非 Copy，闭包 move 后原变量不可再使用）
        let report_db = db.clone();
        let report_config = config.clone();
        let report_sub_store = store.clone();
        // 告警规则评估任务（alertEvalTask）所需：必须在 cleanup_job move 前 clone
        let alert_db = db.clone();
        let alert_store = store.clone();
        let alert_config = config.clone();
        // token 吊销表过期清理（tokenRevocationCleanup）所需：必须在 cleanup_job move 前 clone
        let revocation_db = db.clone();

        // 集群模式（`[scheduler].cluster_mode`，项目准则③：开关取「模式」而非裸 bool）。
        // `auto`（缺省）= 沿用各任务自身历史开关 ⇒ **对存量部署零行为变更**；
        // 非法取值回落 `auto` 并告警（fail-safe，不会意外开/关锁）。
        // b321：cron 字段求值时区（注册点/校验/展示三口径同源）
        let tz = crate::common::cron_compat::parse_timezone(&config.scheduler.timezone);
        let cluster_mode =
            crate::scheduler::cluster::ClusterMode::parse_or_auto(&config.scheduler.cluster_mode);
        if crate::scheduler::cluster::ClusterMode::parse(&config.scheduler.cluster_mode).is_none() {
            tracing::warn!(
                value = %config.scheduler.cluster_mode,
                "scheduler.cluster_mode 取值非法（允许 auto|single|leader|all），已回落 auto（= 沿用各任务历史开关）"
            );
        }
        // flow 的锁 TTL 优先用它自己的配置（须大于单轮扫描最坏耗时），否则用 [scheduler] 兜底
        let flow_round_lock_ttl = if config.flow.scan_lock_ttl_secs > 0 {
            config.flow.scan_lock_ttl_secs
        } else {
            config.scheduler.lock_ttl_secs
        };
        let flow_round_lock_needed =
            cluster_mode.requires_round_lock(config.flow.scan_lock_enabled);
        // mmdb 改造前**始终**加锁 ⇒ legacy_enabled 传 true，保证 auto 下保持现状
        let mmdb_round_lock_needed = cluster_mode.requires_round_lock(true);
        // §5.55 收散点（批次三十补完）：`msg_send_retry` / `report_sub_due` / `chunk_cleanup`
        // 这三个内置任务的整轮互斥锁此前**硬编码 true**，游离于 `cluster_mode` 治理之外——
        // 单实例部署方即使显式置 `cluster_mode = "single"`，共享态存储（Redis）一旦抖动
        // 仍会 fail-closed 跳过这三个任务（实测 49 条 ERROR：timed out / broken pipe /
        // redis command timeout / Connection pool timed out）。现与 flow/mmdb 完全对齐：
        // 三个任务改造前均**始终加锁**，故 legacy_enabled 传 true ⇒ `auto` 保持现状（零行为变更），
        // `single`/`all` 不加锁，`leader` 加锁。
        let msg_retry_round_lock_needed = cluster_mode.requires_round_lock(true);
        // b658：WebHook 自动重试改造前不存在（无历史开关）⇒ 默认需要整轮锁（auto 下等价
        // 多副本只让持锁实例整轮扫描；single/all 不加锁，leader 加锁），同时每行仍有
        // `webhook_retry_key(log_id)` 跨实例写闸 + DB CAS 双层互斥。
        let webhook_retry_round_lock_needed = cluster_mode.requires_round_lock(true);
        let report_sub_round_lock_needed = cluster_mode.requires_round_lock(true);
        let chunk_cleanup_round_lock_needed = cluster_mode.requires_round_lock(true);
        tracing::info!(
            cluster_mode = cluster_mode.as_str(),
            replicas = config.scheduler.replicas,
            flow_round_lock = flow_round_lock_needed,
            mmdb_round_lock = mmdb_round_lock_needed,
            msg_retry_round_lock = msg_retry_round_lock_needed,
            webhook_retry_round_lock = webhook_retry_round_lock_needed,
            report_sub_round_lock = report_sub_round_lock_needed,
            chunk_cleanup_round_lock = chunk_cleanup_round_lock_needed,
            "调度器集群模式已解析（内置任务整轮互斥锁；sys_job 逐任务防重入锁不受本开关影响）"
        );
        // WF-2 加固（批次 4）：**显式声明多副本**却仍用 `auto` ⇒ 告警。
        // 为什么用"显式声明"而不是探针：副本数无法在进程内可靠探测（探针不可靠已被历史结论否掉），
        // 所以要求部署方在 `[scheduler].replicas` 里如实声明；声明了却忘了选模式才告警。
        if config.scheduler.replicas > 1
            && cluster_mode == crate::scheduler::cluster::ClusterMode::Auto
        {
            tracing::warn!(
                replicas = config.scheduler.replicas,
                "[scheduler].replicas > 1 但 cluster_mode = auto：内置任务（flow 超时扫描 / mmdb 更新）\
                 是否加锁取决于各任务的历史开关。多副本部署请显式置 cluster_mode = \"leader\"\
                 （仅持锁实例执行整轮），否则会出现多实例并发扫描同一批任务"
            );
        }

        // 日志保留期清理任务：每日凌晨 3:00 执行（cron: "0 0 3 * * *"）
        // 删除 (当前时间 - sys_log.retention_days) 天前的操作日志和登录日志，
        // 避免日志表无限增长导致生产崩溃（M2，保留天数可配置，默认 90）
        // 批次十九（链感知保留）：retention_mode 三档——delete（默认，锚点+删除）/
        // archive（导出 JSONL + 锚点 + 删除）/ keep（清理空转）。归档导出用**出厂档**
        // 存储后端（toml [upload] 构造；s3 凭据运行时热改场景晚一天生效，可接受——
        // cleanup 每日一次，非用户交互路径，不引入 resolve_storage 的 state 依赖）。
        // FIX-Cron: tokio-cron-scheduler 0.15.1 强制要求 6 字段（含秒）cron 表达式，
        // 5 字段的 "0 3 * * *" 会触发 ParseSchedule 错误，改为 "0 0 3 * * *"（秒=0 分=0 时=3）
        let _cleanup_config = config.clone();
        let archive_storage: Option<std::sync::Arc<dyn crate::storage::StorageBackend>> =
            Self::storage_for_archive(&config);
        let cleanup_db = db.clone();
        let cleanup_config = config.clone();
        let cleanup_archive = archive_storage.clone();
        let cleanup_store = store.clone();
        add_builtin_job(
            scheduler,
            tz,
            "log cleanup task",
            "0 0 3 * * *",
            move |_uuid, _l| {
                let db = cleanup_db.clone();
                let config = cleanup_config.clone();
                let archive_storage = cleanup_archive.clone();
                let store = cleanup_store.clone();
                Box::pin(async move {
                    match run_cleanup_expired_logs(db, &config, archive_storage, store).await {
                        Ok(summary) => {
                            tracing::info!("cleanup_expired_logs 执行完成: {summary}");
                        }
                        Err(e) => {
                            tracing::error!("cleanup_expired_logs 执行失败: {e}");
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: cleanup_expired_logs (cron: '0 0 3 * * *', 保留 {} 天)",
            config.sys_log.retention_days()
        );

        // ==================== 告警规则评估任务（每分钟第 30 秒，错峰其它整分任务）====================
        // 循环审查轮修复（P0）：be-alert 交付的评估引擎此前只有 registry 函数定义、
        // 从未注册进调度器——告警规则的定时评估链路断裂（仅手动 evaluate 端点可用）。
        // 两步注册：① registry 函数（invoke_target = alertEvalTask.run，管理页可手动执行）
        // ② cron 直接调度（对齐 login_anomaly_detector 范式；错误仅记日志不阻断）
        crate::service::sys_alert_service::register_alert_eval_task(
            alert_db.clone(),
            alert_store.clone(),
            alert_config.clone(),
            Some(alert_ws_hub.clone()),
        );
        add_builtin_job(
            scheduler,
            tz,
            "alert eval task",
            "30 * * * * *",
            move |_uuid, _l| {
                let db = alert_db.clone();
                let store = alert_store.clone();
                let config = alert_config.clone();
                let ws_hub = alert_ws_hub.clone();
                Box::pin(async move {
                    match crate::service::sys_alert_service::alert_eval_once(
                        db,
                        store,
                        config,
                        Some(ws_hub),
                    )
                    .await
                    {
                        // b412：只有**真评估过**才 info。默认部署（无启用告警规则）每分钟一轮，
                        // 无条件 info 等于 1440 行/天纯噪音，把真正的信号埋掉；同文件的
                        // `tokenRevocationCleanup` / `webhookStaleConverge` 都已是"有工作才 info"。
                        // 结局是类型（`AlertEvalOutcome`）不是字符串——级别按 `did_work()` 判定，
                        // 而不是 `message().contains("跳过")` 这种"文案即判据"的写法。
                        Ok(outcome) if outcome.did_work() => {
                            tracing::info!("内置任务 alertEvalTask: {}", outcome.message())
                        }
                        Ok(outcome) => {
                            tracing::debug!("内置任务 alertEvalTask: {}", outcome.message())
                        }
                        Err(e) => tracing::error!("内置任务 alertEvalTask: 评估失败: {}", e),
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: alertEvalTask (cron: '30 * * * * *', 每分钟评估启用告警规则)"
        );

        // ==================== token 吊销表过期清理（每日 04:30，错峰日志清理 03:00）====================
        // 全链路核查补录（2026-10-04）：sys_token_revocation 是登出/强退/SSO 旧版吊销的
        // S1 安全态 DB 权威层，读路径有 expire_at 过滤 + 索引兜底保证正确性，但过期行
        // 此前无任何删除路径（随登出/强退无限累积）。比照 cleanup_expired_logs /
        // alertEvalTask 范式挂内置任务；redis 档键由 TTL 自过期，无需干预。
        add_builtin_job(
            scheduler,
            tz,
            "token revocation cleanup task",
            "0 30 4 * * *",
            move |_uuid, _l| {
                let db = revocation_db.clone();
                Box::pin(async move {
                    match crate::shared_store::cleanup_expired_token_revocations(&db).await {
                        Ok(n) if n > 0 => {
                            tracing::info!("内置任务 tokenRevocationCleanup: 清理过期吊销行 {n} 行")
                        }
                        Ok(_) => tracing::debug!("内置任务 tokenRevocationCleanup: 无过期吊销行"),
                        Err(e) => {
                            tracing::error!("内置任务 tokenRevocationCleanup: 清理失败: {}", e)
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: tokenRevocationCleanup (cron: '0 30 4 * * *', 每日清理过期吊销行)"
        );

        // ==================== WebHook 卡死投递行收敛（每日 04:40，错峰吊销清理 04:30）====================
        // b272：deliver_body 的出站请求发出后若 finish_log 回填失败（DB 抖动/进程中断），
        // 该行永久卡 status='0'（进行中）——重试队列只认 status='1'，管理端永远显示
        // "投递中"且无法重试（b191 只堵了 build() 失败路径）。比照 tokenRevocationCleanup
        // 范式挂每日内置任务：把"进行中且超 1 小时"（出站上限 30s ⇒ 必然是回填丢失）
        // 的行收敛为失败终态 + 明确 error_msg（出站事实可能已发生且结果未知），
        // 让人工核对后可经重试队列重发。
        let webhook_converge_db = db.clone();
        let webhook_converge_store = store.clone();
        add_builtin_job(
            scheduler,
            tz,
            "webhook stale converge task",
            "0 40 4 * * *",
            move |_uuid, _l| {
                let db = webhook_converge_db.clone();
                let store = webhook_converge_store.clone();
                Box::pin(async move {
                    let svc = crate::service::sys_web_hook_service::SysWebHookService::new(db, store);
                    match svc.converge_stale_in_flight().await {
                        Ok(n) if n > 0 => {
                            tracing::warn!(
                                "内置任务 webhookStaleConverge: 收敛卡死投递行 {n} 行（回填丢失 → 失败终态，需人工核对）"
                            )
                        }
                        Ok(_) => tracing::debug!("内置任务 webhookStaleConverge: 无卡死在途行"),
                        Err(e) => {
                            tracing::error!("内置任务 webhookStaleConverge: 收敛失败: {}", e)
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: webhookStaleConverge (cron: '0 40 4 * * *', 每日收敛卡死投递行)"
        );

        // 登录异常检测任务：每 5 分钟执行（cron: "0 */5 * * * *"）
        // 扫描最近 5 分钟 sys_logininfor 失败记录，按 IP 分组，count>=5 视为撞库攻击
        // 为每个异常 IP 创建 sys_notice 通知，同一 IP 30 分钟内不重复告警（Redis SETNX 去重）
        add_builtin_job(
            scheduler,
            tz,
            "login anomaly detection task",
            "0 */5 * * * *",
            move |_uuid, _l| {
                let db = anomaly_db.clone();
                let store = anomaly_store.clone();
                Box::pin(async move {
                    tracing::debug!(
                        "内置任务 login_anomaly_detector 开始执行：扫描最近 5 分钟登录失败记录"
                    );

                    let logininfor_service =
                        crate::service::sys_logininfor_service::SysLogininforService::new(
                            db.clone(),
                        );
                    let notice_service = crate::service::sys_notice_service::SysNoticeService::new(
                        db.clone(),
                        store.clone(),
                    );

                    // 查询最近 5 分钟的失败登录，按 IP 分组，count >= 5 视为异常
                    const WINDOW_MINUTES: i64 = crate::common::constants::LOGIN_ANOMALY_WINDOW_MINS;
                    const FAIL_THRESHOLD: i64 =
                        crate::common::constants::CREDENTIAL_STUFFING_THRESHOLD;
                    const DEDUP_TTL_SECS: u64 =
                        (crate::common::constants::CREDENTIAL_STUFFING_DEDUP_MINS as u64) * 60; // 30 分钟

                    let since = crate::common::datetime::now_naive()
                        - chrono::Duration::minutes(WINDOW_MINUTES);

                    let anomaly_ips = match logininfor_service
                        .find_failed_group_by_ip(since, FAIL_THRESHOLD)
                        .await
                    {
                        Ok(rows) => rows,
                        Err(e) => {
                            tracing::error!("login_anomaly_detector: 查询失败登录分组失败: {}", e);
                            return;
                        }
                    };

                    if anomaly_ips.is_empty() {
                        tracing::debug!(
                            "login_anomaly_detector: 最近 {} 分钟无异常 IP",
                            WINDOW_MINUTES
                        );
                        return;
                    }

                    for (ip, count) in anomaly_ips {
                        // b273：逐 IP 告警逻辑提取到 alert_login_anomaly_for_ip 可测内核
                        //（含 P-1 的失败回收去重键；此处保持扫描语义不变）。
                        alert_login_anomaly_for_ip(
                            store.as_ref(),
                            &notice_service,
                            &ip,
                            count,
                            DEDUP_TTL_SECS,
                        )
                        .await;
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: login_anomaly_detector (cron: '0 */5 * * * *', 阈值 5 次/5 分钟)"
        );

        // 消息发送失败重试任务：每分钟重试一批待重试消息（status='2' 且 retry_count<max_retry_count）
        // cron: "0 */1 * * * *"（秒=0，分钟=每 1 分钟）
        // 通过 SysMsgService::retry_pending 兜底投递失败的消息；重试耗尽置为失败由 service 内部处理。
        // 失败不阻断调度器和其他任务。
        add_builtin_job(
            scheduler,
            tz,
            "message send retry task",
            "0 */1 * * * *",
            move |_uuid, _l| {
                let db = msg_retry_db.clone();
                let config = msg_retry_config.clone();
                let store = msg_retry_store.clone();
                let ws_hub = msg_retry_ws_hub.clone();
                Box::pin(async move {
                    tracing::debug!("内置任务 msg_send_retry 开始执行：重试待重试消息批次");

                    // §5.55 收散点（批次三十补完）：内置任务纳入 cluster_mode 治理——多实例部署下
                    // 无锁会导致重复投递消息（对齐 mmdb_auto_update 锁范式）。改造前始终加锁，
                    // 故 `auto` 传 true 保持现状；`single`/`all` 不加锁，`leader` 加锁。
                    const MSG_RETRY_LOCK_KEY: &str = "lock:scheduler:msg_send_retry";
                    let Some(_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        MSG_RETRY_LOCK_KEY,
                        msg_retry_round_lock_needed,
                        BUILTIN_ROUND_LOCK_TTL_SECS,
                        "msg_send_retry",
                    )
                    .await
                    else {
                        return;
                    };

                    let msg_service = crate::service::sys_msg_service::SysMsgService::new(
                        db,
                        config,
                        store.clone(),
                    )
                    .with_ws_hub(ws_hub);

                    match msg_service.retry_pending(MESSAGE_RETRY_BATCH, 0).await {
                        Ok(n) => {
                            if n > 0 {
                                tracing::info!("msg_send_retry: 本次重试完成 {} 条待重试消息", n);
                            }
                        }
                        Err(e) => {
                            tracing::error!("msg_send_retry: 重试待重试消息失败: {}", e);
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: msg_send_retry (cron: '0 */1 * * * *', 单批次上限 {} 条)",
            MESSAGE_RETRY_BATCH
        );

        // b658：WebHook 失败投递自动退避重试 / 死信治理（每分钟扫描到期行）。
        // 退避计划（30s → 120s → 600s）与死信判定在 service 内是单一状态机；
        // 租户门禁观测走 TenantGateChannel::WebhookRetry（b657），非 Active 租户在
        // SQL 候选集已排除并在行内复核，读租户事实失败 fail-closed 整轮 Err 留待下轮。
        add_builtin_job(
            scheduler,
            tz,
            "webhook auto retry task",
            "0 */1 * * * *",
            move |_uuid, _l| {
                let db = webhook_retry_db.clone();
                let store = webhook_retry_store.clone();
                Box::pin(async move {
                    tracing::debug!("内置任务 webhook_retry_due 开始执行：扫描到期自动重试行");

                    const WEBHOOK_RETRY_LOCK_KEY: &str = "lock:scheduler:webhook_retry_due";
                    let Some(_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        WEBHOOK_RETRY_LOCK_KEY,
                        webhook_retry_round_lock_needed,
                        BUILTIN_ROUND_LOCK_TTL_SECS,
                        "webhook_retry_due",
                    )
                    .await
                    else {
                        return;
                    };

                    let svc = crate::service::sys_web_hook_service::SysWebHookService::new(
                        db,
                        store.clone(),
                    );
                    match svc.process_due_retries(WEBHOOK_AUTO_RETRY_BATCH).await {
                        Ok(report) => {
                            if report.attempted > 0 || report.dead_lettered > 0 {
                                tracing::info!(
                                    attempted = report.attempted,
                                    succeeded = report.succeeded,
                                    failed = report.failed,
                                    dead_lettered = report.dead_lettered,
                                    skipped = report.skipped,
                                    "webhook_retry_due: 本轮自动重试 {} 条（成功 {} / 失败 {} / 死信 {} / 跳过 {}）",
                                    report.attempted,
                                    report.succeeded,
                                    report.failed,
                                    report.dead_lettered,
                                    report.skipped
                                );
                            }
                        }
                        Err(e) => {
                            tracing::error!("webhook_retry_due: 扫描自动重试失败: {}", e);
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: webhook_retry_due (cron: '0 */1 * * * *', 单批上限 {} 条，30s/120s/600s 退避)",
            WEBHOOK_AUTO_RETRY_BATCH
        );

        // 报表订阅推送任务：每分钟扫描一次到期的启用订阅（cron: "0 */1 * * * *"）并推送。
        // 通过 SysReportService::run_due_subscriptions 按各订阅自身的 cron 到期待执行，
        // 邮件经 MailerService、站内信写入 sys_msg_send_log，均复用既有投递语义。
        // 失败仅日志告警，不阻断调度器和其他任务。
        add_builtin_job(
            scheduler,
            tz,
            "report subscription push task",
            "0 */1 * * * *",
            move |_uuid, _l| {
                let db = report_db.clone();
                let config = report_config.clone();
                let store = report_sub_store.clone();
                let ws_hub = report_sub_ws_hub.clone();
                Box::pin(async move {
                    tracing::debug!("内置任务 report_sub_due 开始执行：扫描到期的报表订阅");

                    // §5.55 收散点（批次三十补完）：内置任务纳入 cluster_mode 治理——多实例部署下
                    // 无锁会导致报表订阅重复推送（对齐 mmdb_auto_update 锁范式）。改造前始终加锁，
                    // 故 `auto` 传 true 保持现状；`single`/`all` 不加锁，`leader` 加锁。
                    const REPORT_SUB_LOCK_KEY: &str = "lock:scheduler:report_sub_due";
                    let Some(_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        REPORT_SUB_LOCK_KEY,
                        report_sub_round_lock_needed,
                        BUILTIN_ROUND_LOCK_TTL_SECS,
                        "report_sub_due",
                    )
                    .await
                    else {
                        return;
                    };

                    let report_service = crate::service::sys_report_service::SysReportService::new(
                        db, config, store,
                    )
                    .with_ws_hub(ws_hub);

                    match report_service.run_due_subscriptions().await {
                        Ok(n) => {
                            if n > 0 {
                                tracing::info!("report_sub_due: 本次共推送 {} 个到期的报表订阅", n);
                            }
                        }
                        Err(e) => {
                            tracing::error!("report_sub_due: 扫描推送报表订阅失败: {}", e);
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: report_sub_due (cron: '0 */1 * * * *', 按订阅自身 cron 到期推送)"
        );

        // G-10 孤儿分片清理任务：每 30 分钟扫一次分片暂存区，删除 mtime 超过
        // 会话 TTL + 10 分钟余量的分片目录（会话键 TTL 过期后的文件侧兜底——
        // 进程重启/清理失败等场景的孤儿文件不会无限堆积）。
        // b324：同任务追加 `.tmp` 孤儿文件清扫（TMP_SWEEP_STALE_AFTER_SECS 立案见常量）。
        let chunk_cleanup_store = store.clone();
        add_builtin_job(
            scheduler,
            tz,
            "chunk cleanup task",
            "0 */30 * * * *",
            move |_uuid, _l| {
                let config = chunk_cleanup_config.clone();
                let store = chunk_cleanup_store.clone();
                Box::pin(async move {
                    // §5.55 收散点（批次三十补完）：孤儿分片清理纳入 cluster_mode 治理。
                    // 改造前始终加锁，故 `auto` 传 true 保持现状；`single`/`all` 不加锁，`leader` 加锁。
                    const CHUNK_CLEANUP_LOCK_KEY: &str = "lock:scheduler:chunk_cleanup";
                    let Some(_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        CHUNK_CLEANUP_LOCK_KEY,
                        chunk_cleanup_round_lock_needed,
                        1500,
                        "chunk_cleanup",
                    )
                    .await
                    else {
                        return;
                    };
                    let ttl = config.upload.chunk_session_ttl_secs;
                    let stale_after = std::time::Duration::from_secs(ttl + 600);
                    // b551：common_dir / avatar_dir 可能分属不同父目录或盘符。分片暂存区
                    // 只建在主根（common_dir 派生的根）下；`.tmp` 清扫必须遍历全部配置根，
                    // 否则另一个上传树里的孤儿永远没人清。
                    let roots =
                        crate::common::upload::resolve_upload_roots_async(&config.upload).await;
                    let primary_root = roots
                        .first()
                        .cloned()
                        .unwrap_or_else(|| std::path::PathBuf::from("uploads"));
                    let sweep_roots = roots.clone();
                    // b71：目录扫描/删除为阻塞 fs（read_dir/remove_dir_all），慢盘或大目录时
                    // 会阻塞 Tokio worker——包 spawn_blocking（与 monitor_log_handler 同模式）
                    //
                    // b156：改造前这里是三处折叠叠在同一段——
                    //   · `let Ok(tenant_dirs) = read_dir(&chunks_root) else { return 0 }`：
                    //     权限被拒 / 盘满 / 句柄耗尽 ⇒ 读成"暂存区干净"；
                    //   · 逐租户 `let Ok(session_dirs) = … else { continue }`：该租户下的残留
                    //     **一个都没检查**，却与"该租户没有残留"产出同一个结局；
                    //   · mtime 的 `.ok().and_then(…).is_some_and(…)` 四段折叠把"时刻读不出来"
                    //     折成"还新鲜、不删"，以及 `if stale && remove_dir_all(..).is_ok()`
                    //     让删除失败一次痕迹都不留（AGENTS 69(a)/70(a) 同族：失败之后谁能看见什么）。
                    // 现在全部走 `common::upload_chunk::sweep_stale_chunk_dirs` 单一实现，
                    // 根目录路径也由同一模块的 `chunks_root` 给（不在这里重复一份字面量）。
                    let sweep = tokio::task::spawn_blocking(move || {
                        let now = std::time::SystemTime::now();
                        let chunk = crate::common::upload_chunk::sweep_stale_chunk_dirs(
                            &primary_root,
                            stale_after,
                            now,
                        );
                        // b324（可靠性深审 P2）：同轮追加 `.tmp` 孤儿文件清扫——
                        // atomic_write 在进程硬杀（SIGKILL/OOM/断电）时残留在**最终对象
                        // 目录**的临时文件，分片区的目录级扫描碰不到它们（立案见 TmpSweep）。
                        let tmp_stale = std::time::Duration::from_secs(TMP_SWEEP_STALE_AFTER_SECS);
                        let tmp_sweeps: Vec<_> = sweep_roots
                            .iter()
                            .map(|root| {
                                crate::common::upload_chunk::sweep_stale_tmp_files(
                                    root, tmp_stale, now,
                                )
                            })
                            .collect();
                        let tmp = crate::common::upload_chunk::TmpSweep::combine(&tmp_sweeps);
                        (chunk, tmp)
                    })
                    .await;
                    match sweep {
                        Ok((sweep, tmp)) => {
                            if sweep.removed > 0 {
                                tracing::info!(
                                    removed = sweep.removed,
                                    ttl,
                                    detail = %sweep.detail(),
                                    "chunk_cleanup: 已清理过期分片目录"
                                );
                            }
                            // "本轮没删东西"有两种相反成因：真的没有残留 / 根本没检查成功。
                            // 后者必须可见——否则兜底承诺（孤儿文件不会无限堆积）就是假的。
                            if sweep.needs_attention() {
                                tracing::warn!(
                                    ttl,
                                    detail = %sweep.detail(),
                                    "chunk_cleanup: 暂存区未被完整检查或有目录未清成 ⇒ \
                                    本轮残留数不可知，下一轮重试"
                                );
                            }
                            if tmp.removed > 0 {
                                tracing::info!(
                                    removed = tmp.removed,
                                    detail = %tmp.detail(),
                                    "chunk_cleanup: 已清理 .tmp 孤儿文件"
                                );
                            }
                            if tmp.needs_attention() {
                                tracing::warn!(
                                    detail = %tmp.detail(),
                                    "chunk_cleanup: .tmp 清扫未被完整检查或有文件未清成 ⇒ \
                                    本轮残留数不可知，下一轮重试"
                                );
                            }
                        }
                        Err(e) => {
                            tracing::warn!("chunk_cleanup: spawn_blocking join 失败: {e}");
                        }
                    }
                })
            },
        )
        .await?;

        tracing::info!(
            "内置定时任务注册成功: chunk_cleanup (cron: '0 */30 * * * *', 孤儿分片兜底清理)"
        );

        // ==================== 审批超时扫描（m20260923_000002 flow_module；V5 §1.2 路径②）====================
        // - cron 来自 config.flow.timeout_scan_cron（6 字段含秒；**为空 = 禁用**，与 mmdb_auto_update 同款约定）
        // - config.flow.enabled 为第二开关（运行配置级）
        // - 提醒去重：Redis SETNX + TTL（login_anomaly_detector 范式，Redis 故障宁可重复不漏报）
        // - 用户可见性：待办列表 + 站内审计（service 内完成；WS 为加速器，见 V7-E2 取舍说明）
        // - db/config 非 Copy：clone 进闭包（与上方 cleanup/anomaly/msg_retry/report 闭包一致）
        if !flow_scan_should_register(config.flow.enabled, &config.flow.timeout_scan_cron) {
            tracing::info!(
                "内置任务 flow_timeout_scan 未注册：config.flow.enabled={} 或 timeout_scan_cron 为空",
                config.flow.enabled
            );
        } else {
            let flow_scan_config = config.clone();
            let flow_cron = config.flow.timeout_scan_cron.clone();
            // 提前 fail-fast 校验 cron（mmdb_auto_update 范式）
            add_builtin_job(scheduler, tz, "flow timeout scan task", flow_cron.as_str(), move |_uuid, _l| {
                let db = flow_scan_db.clone();
                let config = flow_scan_config.clone();
                let store = flow_scan_store.clone();
                let ws_hub = flow_scan_ws_hub.clone();
                Box::pin(async move {
                    // S-1 / 批次 1a：整轮互斥锁统一由 `[scheduler].cluster_mode` 驱动
                    // （`single`/`all` 不加锁；`leader` 一律加锁；`auto` 沿用
                    // `[flow].scan_lock_enabled`）。释放走 CAS（`ClusterLock::release` →
                    // `store.lock_release`），避免误删其他实例持有的锁。
                    let Some(round_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        "lock:scheduler:flow_timeout_scan",
                        flow_round_lock_needed,
                        flow_round_lock_ttl,
                        "flow_timeout_scan",
                    )
                    .await
                    else {
                        return;
                    };
                    let msg_service = crate::service::sys_msg_service::SysMsgService::new(
                        db.clone(),
                        config.clone(),
                        store.clone(),
                    )
                    .with_ws_hub(ws_hub);
                    let flow_service = crate::service::sys_flow_service::SysFlowService::new(
                        db.clone(),
                        config.clone(),
                        msg_service,
                        store.clone(),
                    );
                    match flow_service
                        .scan_timeouts_with_redis(store.clone(), config.flow.scan_batch_limit)
                        .await
                    {
                        Ok(outcome) => {
                            if outcome.reminded > 0 || outcome.escalated > 0 {
                                tracing::info!(
                                    "flow_timeout_scan: 本轮超时提醒 {} 条 / 升级提醒 {} 条（去重跳过 {} 条）",
                                    outcome.reminded,
                                    outcome.escalated,
                                    outcome.skipped
                                );
                            }
                            // b149 项 18：互斥窗读不出结局时提醒**照常发**（宁可多发一次，
                            // 不可整轮静默停发），但那必须是能看见的事实——否则
                            // "多实例各发一次"的设计代价被记成"系统正常"。
                            if outcome.window_unavailable > 0 {
                                tracing::warn!(
                                    "flow_timeout_scan: {} 条提醒在共享态故障下发出（本轮无跨实例互斥，\
                                     多实例可能各发一次；去重仍由 DB 的 last_reminded_at 保证）",
                                    outcome.window_unavailable
                                );
                            }
                            // W-9：一致性巡检并入本 Job 尾部（漂移仅告警，明细见 service 日志）
                            if outcome.drift > 0 {
                                tracing::warn!(
                                    "flow_timeout_scan: 一致性巡检发现 {} 条漂移（单据 status 与 task 聚合不一致）",
                                    outcome.drift
                                );
                            }
                        }
                        Err(e) => {
                            tracing::error!("flow_timeout_scan 执行失败: {}", e.message);
                        }
                    }
                    // S-1 / 批次 1a：释放整轮互斥锁（CAS，仅本实例持有才删除）
                    round_lock.release().await;
                })
            })
            .await?;
            tracing::info!(
                "内置定时任务注册成功: flow_timeout_scan (cron: '{}', 单批上限 {} 条, SLA {}h, 升级周期 {} 天, 整轮互斥锁: {})",
                config.flow.timeout_scan_cron,
                config.flow.scan_batch_limit,
                config.flow.timeout_hours,
                config.flow.remind_escalate_days,
                if flow_round_lock_needed {
                    format!("启用（TTL {}s）", flow_round_lock_ttl)
                } else {
                    format!("未启用（cluster_mode={}）", cluster_mode.as_str())
                }
            );
        }

        // IP 库自动更新任务：按 config.ip_location.auto_update_cron 定时更新 mmdb 文件
        // 默认 cron: "0 0 4 * * 2"（每周二凌晨 4:00）
        // 设计要点：
        // - 读取 sys_config 表的 auto_update_enabled 开关（双开关：cron 非空 + sys_config 开关）
        // - 使用 Redis 分布式锁防止多实例并发下载（锁 key: lock:scheduler:mmdb_auto_update）
        // - 锁 TTL 30 分钟（mmdb 下载约 60-100MB，耗时 1-5 分钟，留充足余量）
        // - 调用 IpLocationService::update_now(None) 执行下载+校验+热加载
        // - 失败不阻断调度器和其他任务
        let mmdb_cron = crate::common::cron_compat::normalize_quartz_cron(
            ip_location_service.auto_update_cron(),
        );
        let mmdb_store = store.clone();
        let mmdb_service = ip_location_service.clone();

        if mmdb_cron.trim().is_empty() {
            tracing::info!(
                "内置定时任务 mmdb_auto_update 未注册：config.ip_location.auto_update_cron 为空（禁用自动更新）"
            );
        } else {
            // 验证 cron 表达式有效性（提前 fail-fast，避免运行时才发现错误）
            match Job::new_async_tz(mmdb_cron.as_str(), tz, move |_uuid, _l| {
                let store = mmdb_store.clone();
                let service = mmdb_service.clone();
                Box::pin(async move {
                    tracing::info!("内置任务 mmdb_auto_update 触发：检查并更新 IP 库");

                    // 双开关检查：sys_config 表的 auto_update_enabled
                    let cfg = match service.read_config().await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::error!("mmdb_auto_update: 读取配置失败: {}", e);
                            return;
                        }
                    };
                    if !cfg.auto_update_enabled {
                        tracing::debug!(
                            "mmdb_auto_update: auto_update_enabled=false，跳过本次执行"
                        );
                        return;
                    }

                    // 整轮互斥锁（批次 1a：统一由 `[scheduler].cluster_mode` 驱动；
                    // `auto` 下 legacy_enabled=true ⇒ 与改造前"始终加锁"一致）。
                    // fail-closed：存储故障时跳过执行，避免多实例并发下载。
                    const MMDB_LOCK_KEY: &str = "lock:scheduler:mmdb_auto_update";
                    const MMDB_LOCK_TTL_SECS: u64 = crate::common::constants::MMDB_LOCK_TTL_SECS; // 30 分钟
                    let Some(mmdb_lock) = crate::scheduler::cluster::ClusterLock::acquire(
                        store.clone(),
                        MMDB_LOCK_KEY,
                        mmdb_round_lock_needed,
                        MMDB_LOCK_TTL_SECS,
                        "mmdb_auto_update",
                    )
                    .await
                    else {
                        return;
                    };

                    // b297：跨入口互斥锁——与 handler 的手动 `update_now` 共用同一把锁键。
                    // 这把锁与上面的 cluster 整轮锁语义不同、两者缺一不可：
                    // - cluster 锁防"多实例重复调度同一任务"（single/all 模式下按设计不抢）；
                    // - update 锁防"任何来源（手动点击 + 定时任务）并发写同一个
                    //   {mmdb_path}.tmp / .bak"——即使单实例，手动与定时撞车同样损坏文件。
                    // 因此这里**无条件**抢（不受 cluster_mode 开关影响），抢不到则跳过本轮，
                    // 下一轮 cron 会重试（定时更新非不可重放动作）。
                    let Some(update_handle) = store
                        .lock_acquire(
                            crate::common::constants::IP_LOCATION_UPDATE_LOCK_KEY,
                            crate::common::constants::IP_LOCATION_UPDATE_LOCK_TTL_SECS,
                        )
                        .await
                        .ok()
                        .flatten()
                    else {
                        tracing::info!(
                            "mmdb_auto_update: 手动更新正在进行（update 锁被持有），跳过本轮"
                        );
                        return;
                    };
                    let mut update_lock =
                        crate::common::held_lock::HeldLock::new(store.clone(), update_handle);

                    // 执行更新（下载 + 校验 + 热加载）
                    match service.update_now(None).await {
                        Ok(result) => {
                            tracing::info!(
                                "mmdb_auto_update: IP 库更新成功 - source={}, size={}B, elapsed={:.2}s, sha256={}",
                                result.source,
                                result.new_size,
                                result.elapsed_seconds,
                                &result.new_sha256[..16]
                            );
                        }
                        Err(e) => {
                            tracing::error!("mmdb_auto_update: IP 库更新失败: {}", e);
                        }
                    }

                    // 先释放 update 锁（保护文件写入窗口），再释放 cluster 整轮锁；
                    // 两者都是 CAS 释放（仅 fencing token 匹配时删，避免误删他人的锁）。
                    update_lock.release().await;
                    mmdb_lock.release().await;
                })
            }) {
                Ok(mmdb_job) => {
                    scheduler.add(mmdb_job).await.map_err(|e| {
                        SchedulerError::SchedulerInternal(format!(
                            "添加 IP 库自动更新任务失败: {}",
                            e
                        ))
                    })?;
                    tracing::info!(
                        "内置定时任务注册成功: mmdb_auto_update (cron: '{}', 默认源由 sys_config 决定, 整轮互斥锁: {})",
                        mmdb_cron,
                        if mmdb_round_lock_needed {
                            "已启用".to_string()
                        } else {
                            format!("未启用（cluster_mode={}）", cluster_mode.as_str())
                        }
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "内置定时任务 mmdb_auto_update 注册失败（cron 表达式无效: '{}'）: {}",
                        mmdb_cron,
                        e
                    );
                }
            }
        }

        Ok(())
    }

    /// 从数据库加载所有 status='0' AND del_flag='0' 的任务并注册
    ///
    /// - 单个任务加载失败不阻断其他任务
    /// - misfire_policy='1'/'2' 的任务补执行一次
    ///
    /// 多租户：调度器为平台级组件，需覆盖**所有租户**的启用任务，故 tenant_scope 传 None；
    /// 每个 job 自身的 tenant_id 在写 job_log / 任务进度时用于归属。
    pub async fn load_from_db(&self, job_repo: &SysJobRepository) -> Result<(), SchedulerError> {
        self.load_from_db_with(job_repo, true).await
    }

    /// 装载的两种语义：`catch_up_misfires` 是否给 `misfire_policy='1'/'2'` 的任务补跑一次。
    ///
    /// 拆开是因为**只有启动**才需要补跑：进程停着一段调度窗口 ⇒ 错过的那一次要么补、
    /// 要么按策略丢弃，那是 misfire 策略的本义。而"备份恢复之后重同步"不是错过窗口，
    /// 是**换了一个库**——在那儿顺手执行任务，等于把一个回档动作变成写动作
    /// （且任务本身可能跨租、可能有外部投递副作用）。恢复链因此走 `false` 那一支。
    async fn load_from_db_with(
        &self,
        job_repo: &SysJobRepository,
        catch_up_misfires: bool,
    ) -> Result<(), SchedulerError> {
        let jobs = job_repo.find_by_status("0", None).await.map_err(|e| {
            SchedulerError::SchedulerInternal(format!("Failed to load jobs: {}", e))
        })?;

        for job in jobs {
            // b587：经 update_job 装载（空映射时等价 add_job）：重同步前某条旧注册
            // 摘除失败会保留 running_jobs 记账，若这里直接 add_job 会覆盖记账并留下
            // 无人可见的旧注册（双注册）。update_job 先加新再摘旧、失败回滚，结构性
            // 保证任何残留旧 guid 都不会被覆盖成孤儿。
            match self.update_job(&job).await {
                Ok(_) => {
                    tracing::info!(
                        "任务加载成功: job_id={}, job_name={}",
                        job.job_id,
                        job.job_name
                    );

                    // misfire_policy='1' 或 '2' 的任务补执行一次
                    let misfire = job.misfire_policy.as_deref().unwrap_or("3");
                    if catch_up_misfires && (misfire == "1" || misfire == "2") {
                        tracing::info!(
                            "任务 job_id={} misfire_policy={}，启动时补执行一次",
                            job.job_id,
                            misfire
                        );
                        self.run_once(&job).await?;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "任务加载失败: job_id={}, job_name={}, error={}",
                        job.job_id,
                        job.job_name,
                        e
                    );
                }
            }
        }

        Ok(())
    }

    /// 「库里的任务集合整体变了」之后（备份恢复是唯一入口）的调度器重同步。
    ///
    /// 为什么必须在这个动作链里做，而不是留给重启：`add_job` 把整行 `SysJobModel` clone 进
    /// cron 闭包，所以调度器持有的是**注册那一刻的任务快照**。恢复之后三种东西同时错：
    /// - 备份里已删除/已停用的任务仍按时触发（管理页看不见它，但它照跑）；
    /// - 备份里被改过 cron 的任务仍按**旧 cron** 触发；
    /// - 备份里新增的启用任务**永远不**触发。
    ///
    /// 三者都是"管理端显示的东西与实际跑的东西分家"（AGENTS C.7 同一族：热改后闸门还是
    /// 首次建闸值那种行为分裂，只是这一处的面更大——整张任务表）。
    ///
    /// 只摘 `running_jobs`（按 DB `job_id` 记账的那一批）：**内置 cron**（保留期清理等）由
    /// `register_builtin_tasks` 直接注册、不在这张表里，重同步不得动它们；这也是这里逐
    /// guid `remove` 而不是调任何"清空调度器"API 的原因（那会把内置任务一并带走）。
    ///
    /// 尽力而为：单条摘除失败只 WARN 并继续。一次恢复因为某条脏数据整体报"恢复失败"，
    /// 会诱导运维再点一次恢复——而那才是真正不可逆的动作。
    pub async fn reload_jobs(
        &self,
        job_repo: &SysJobRepository,
    ) -> Result<JobReloadSummary, SchedulerError> {
        let stale: Vec<(i64, uuid::Uuid)> = {
            let running = self.running_jobs.read().await;
            running.iter().map(|(id, guid)| (*id, *guid)).collect()
        };
        let mut dropped = 0usize;
        for (job_id, guid) in stale {
            // b587：先成功摘除调度器注册、再清 running_jobs 记账。原实现先删记账再
            // scheduler.remove：remove 失败时旧注册仍在、记账已丢，随后 load_from_db_with
            // 再注册同 job_id 会让旧注册成为无人可见的孤儿（每轮双触发），且此后任何
            // remove/update 都找不到旧 guid。现在失败时保留记账，装载改经 update_job
            // 安全替换（remove 再次失败会回滚新注册，保持旧注册唯一）。
            if let Err(e) = self.scheduler.remove(&guid).await {
                tracing::warn!(
                    job_id,
                    error = %e,
                    "重同步时摘除旧任务失败（保留 running_jobs 记账，待装载阶段安全替换），其余任务照常处理"
                );
                continue;
            }
            {
                // 只清自己这一条：期间可能有并发的人工增删（管理页正在改任务）
                let mut running = self.running_jobs.write().await;
                if running.get(&job_id) == Some(&guid) {
                    running.remove(&job_id);
                }
            }
            dropped += 1;
        }
        // 恢复不是"错过调度窗口"，因此不补跑 misfire（见 `load_from_db_with`）
        self.load_from_db_with(job_repo, false).await?;
        let scheduled = self.running_jobs.read().await.len();
        tracing::info!(dropped, scheduled, "定时任务已按恢复后的数据库重同步");
        Ok(JobReloadSummary { dropped, scheduled })
    }

    /// 添加任务到调度器
    ///
    /// - 解析 cron 表达式（非法返回 InvalidCron）
    /// - 创建 Job（闭包内调用 execute 逻辑）
    /// - 注册到调度器
    /// - 记录 uuid 到 running_jobs
    pub async fn add_job(&self, job: &SysJobModel) -> Result<uuid::Uuid, SchedulerError> {
        let raw_cron = job.cron_expression.as_deref().unwrap_or("");
        if raw_cron.trim().is_empty() {
            return Err(SchedulerError::InvalidCron("cron 表达式为空".to_string()));
        }
        // 种子任务沿用 Quartz 风格（`0/10 * * * * ?`）；croner 拒绝单值步长。
        // 归一必须发生在**装载**这一侧，否则 validate 通过、new_async 仍失败（b81 §10 N-23）。
        let cron_str = crate::common::cron_compat::normalize_quartz_cron(raw_cron);

        // 校验 cron 合法性（与本实例注册同一时区口径：字段语义 = [scheduler].timezone）
        validate_cron(&cron_str, self.tz)?;

        let job_id = job.job_id;
        let job_clone = job.clone();
        let db = self.db.clone();
        let store = self.store.clone();
        let executing_jobs = self.executing_jobs.clone();

        // 创建调度任务（b321：显式时区——new_async 恒按 UTC 解释字段，"凌晨 3:00"类
        // 用户配置的墙钟语义由 [scheduler].timezone 决定）
        // b348：注册时快照（归一化后的 cron + 自引用弱句柄），供触发时失配检测。
        // 克隆必须在闭包外：move 闭包体内再引用 cron_str 会与 `cron_str.as_str()`
        // 的借用冲突（借用与 move 同时发生）。
        let reg_cron = cron_str.clone();
        let self_weak: Option<std::sync::Weak<JobScheduler>> = self.self_weak.get().cloned();

        let sched_job = Job::new_async_tz(cron_str.as_str(), self.tz, move |_uuid, _l| {
            let job = job_clone.clone();
            let db = db.clone();
            let store = store.clone();
            let executing_jobs = executing_jobs.clone();
            // FnMut 闭包可被多次调用：快照值逐次克隆进本次执行的 async 块
            //（async move 直接 move 会把 FnMut 捕获状态搬空，E0507）
            let reg_cron = reg_cron.clone();
            let self_weak = self_weak.clone();

            Box::pin(async move {
                // b342：cron 闭包捕获的是**注册时快照**——多实例部署下，另一实例暂停
                // （status='1'）或删除（del_flag='2'）该任务后，本实例到点仍会按旧快照
                // 执行一次：用户看到"已暂停却还在跑"，已删任务又写一条 job_log（状态与
                // 事实不符）。执行前用主键重读一行，只有"仍启用且未删"才继续——
                // 顺带把**最新配置**（invoke_target/concurrent/tenant_id）用作本次执行的口径，
                // 否则暂停期间改过的参数要到下个注册周期才生效。
                let fresh = match crate::repository::sys_job::SysJobRepository::new(db.clone())
                    .base()
                    .find_by_id(job.job_id)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        // 读不到就不执行：宁可漏跑一轮（下轮会恢复），不按过期快照跑。
                        tracing::error!(
                            job_id = job.job_id,
                            error = %e,
                            "定时任务执行前重读状态失败，跳过本次执行"
                        );
                        return;
                    }
                };
                let Some(job) = fresh.filter(|m| {
                    m.del_flag.as_deref() != Some("2") && m.status.as_deref() == Some("0")
                }) else {
                    tracing::debug!(job_id = job_id, "任务已停用/删除（快照过期），跳过本次执行");
                    return;
                };

                // b348：cron 失配检测——DB 当前 cron 与本注册快照不同 ⇒ 本注册已过期
                //（edit 只热更编辑实例的调度器；本实例若仍按旧时刻执行，任务在用户
                // 已废弃的时刻真实运行）。跳过本次执行，并经弱句柄 update_job_erased
                // 重注册新 cron（下次触发即按新时刻；upgrade 失败 = 关停中，只跳过）。
                // b587：旧实现忽略 remove_job 失败后继续 add：remove 失败时旧注册仍在
                // 却被新 guid 覆盖记账 ⇒ 双注册（每轮触发两次副作用）；remove 成功但
                // add 失败时旧注册已摘掉 ⇒ 任务静默丢失到重启。改走 update_job 的
                // 「先 add 新、成功后再 remove 旧，remove 失败回滚新注册」语义。
                let fresh_raw_cron = job.cron_expression.as_deref().unwrap_or("");
                if crate::common::cron_compat::normalize_quartz_cron(fresh_raw_cron) != reg_cron {
                    tracing::info!(
                        job_id,
                        registered = %reg_cron,
                        current = %fresh_raw_cron,
                        "cron 已被编辑（本实例注册过期），跳过本次执行并重注册"
                    );
                    if let Some(sched) = self_weak.and_then(|w| w.upgrade()) {
                        crate::common::background::spawn_tracked(
                            "job_cron_resync",
                            crate::common::background::LIGHT_DB_BUDGET,
                            Some(crate::observability::metrics::MetricsRegistry::global()),
                            async move {
                                if let Err(e) = sched.update_job_erased(&job).await {
                                    tracing::warn!(
                                        job_id,
                                        error = %e,
                                        "cron 失配自愈重注册失败（旧注册保持或已回滚，重启后调度器从 DB 恢复）"
                                    );
                                }
                            },
                        );
                    }
                    return;
                }

                // b656：任务执行前的租户运行时门禁（统一入口：定时触发与手动 run_once/run_once_observed）。
                // 非 Active（停用/到期宽限只读/已删/脏状态）跳过本次执行，不推进任何副作用也不写 job_log；
                // 恢复 Active 后下一次触发自然继续。读取租户事实失败同样跳过（fail-closed）并留 WARN。
                match ensure_job_tenant_active(
                    &db,
                    &store,
                    job.tenant_id,
                    crate::common::tenant::TenantGateDecision::Skipped,
                )
                .await
                {
                    Ok(()) => {}
                    Err(e) if e.code == 403 => {
                        tracing::debug!(
                            job_id = job.job_id,
                            tenant_id = job.tenant_id,
                            reason = %e.message,
                            "定时任务跳过：所属租户非 Active"
                        );
                        return;
                    }
                    Err(e) => {
                        tracing::warn!(
                            job_id = job.job_id,
                            tenant_id = job.tenant_id,
                            error = %e.message,
                            "定时任务跳过：租户运行时状态读取失败（fail-closed）"
                        );
                        return;
                    }
                }

                // catch_unwind 捕获 async fn 内部的 panic，防止 panic 影响调度器运行时
                // 注意：std::panic::catch_unwind 无法捕获 async fn poll 时的 panic，
                // 必须使用 futures::FutureExt::catch_unwind 对 Future 本身进行捕获
                let result = AssertUnwindSafe(execute_with_logging(
                    &db,
                    store,
                    &executing_jobs,
                    &job,
                    None,
                ))
                .catch_unwind()
                .await;

                if let Err(panic_err) = result {
                    tracing::error!(
                        "定时任务执行 panic: job_id={}, job_name={}, panic={:?}",
                        job.job_id,
                        job.job_name,
                        panic_err
                    );
                }
            })
        })
        .map_err(|e| SchedulerError::InvalidCron(format!("Cron expression parse error: {}", e)))?;

        let guid = sched_job.guid();

        self.scheduler
            .add(sched_job)
            .await
            .map_err(|e| SchedulerError::SchedulerInternal(format!("Failed to add job: {}", e)))?;

        // 记录 uuid 到 running_jobs
        {
            let mut running = self.running_jobs.write().await;
            running.insert(job_id, guid);
        }

        tracing::info!("任务注册成功: job_id={}, guid={}", job_id, guid);
        Ok(guid)
    }

    /// 从调度器移除任务（幂等：不存在时静默成功）
    ///
    /// b477：记账必须**在调度器摘除成功之后**才删。原实现先从 `running_jobs` 取走 guid
    /// 再 `scheduler.remove`，remove 失败（调度器内部错误）时记账已丢 ⇒ 该 job 从此
    /// 在任何入口（`remove_job` / `update_job` / `reload_jobs`）看来都"未注册"，
    /// 旧注册继续按原 cron 触发到进程重启：用户点了暂停/删除，任务却还在跑。
    /// 现在 remove 成功才删；失败则把 guid 放回，让调用方看到 Err 且状态保持一致。
    pub async fn remove_job(&self, job_id: i64) -> Result<(), SchedulerError> {
        let guid = {
            let running = self.running_jobs.read().await;
            running.get(&job_id).copied()
        };

        if let Some(guid) = guid {
            if let Err(e) = self.scheduler.remove(&guid).await {
                // 记账原样保留：调用方拿到 Err 可以重试，重试仍能找到同一个 guid
                tracing::error!(
                    job_id,
                    guid = %guid,
                    error = %e,
                    "调度器移除任务失败，记账保留（该任务仍按原 cron 触发，可重试）"
                );
                return Err(SchedulerError::SchedulerInternal(format!(
                    "Failed to remove job: {}",
                    e
                )));
            }
            let mut running = self.running_jobs.write().await;
            // 期间可能有并发 add 写入新 guid：只删「仍是我刚摘掉那一个」的记账
            if running.get(&job_id) == Some(&guid) {
                running.remove(&job_id);
            }
            tracing::info!("任务移除成功: job_id={}, guid={}", job_id, guid);
        } else {
            tracing::warn!("任务移除跳过：调度器中不存在 job_id={}", job_id);
        }

        Ok(())
    }

    /// b587：类型擦除版 `update_job`（cron 失配自愈的唯一递归边）。
    ///
    /// 与 [`Self::update_job`] 同语义：先 add 新注册、成功后才 remove 旧注册；remove
    /// 失败回滚新注册并恢复旧 guid。因此自愈既不会双注册（旧 remove 失败仍 add 新），
    /// 也不会丢注册（旧已 remove 而 add 失败）。类型擦除原因同 b348：add_job 的 future
    /// ∋ Job 闭包 ∋ 触发闭包 ∋ spawn 块 ∋ update_job 的 future，直接 await 会自嵌套，
    /// 编译器无法证明 Send。
    pub fn update_job_erased<'a>(
        &'a self,
        job: &'a SysJobModel,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SchedulerError>> + Send + 'a>>
    {
        Box::pin(self.update_job(job))
    }

    /// 更新任务（先添加新任务成功后再移除旧任务，避免 add 失败时任务静默丢失）
    ///
    /// 原实现先 remove_job 再 add_job：若新 cron 表达式非法导致 add 失败，
    /// 任务已从调度器移除且 running_jobs 已删，任务**静默丢失**（用户感知为"任务莫名不再执行"）。
    /// 现改为先 add（成功后才动旧任务），失败时旧任务保持原样。
    ///
    /// b477：旧任务摘除失败时必须**回滚新注册**。原实现只 WARN 就返回 Ok——旧 guid 已不在
    /// `running_jobs`（被新 guid 覆盖）⇒ 无法再被任何入口摘除，于是同一任务在调度器里
    /// **双注册、双倍副作用**（推送/清理类任务最坏会跑两遍），而界面显示"更新成功"。
    /// 现在失败路径摘掉刚注册的新任务、把记账恢复成旧 guid、返回 Err：状态与改造前一致，
    /// 调用方会提示失败并可重试。
    pub async fn update_job(&self, job: &SysJobModel) -> Result<(), SchedulerError> {
        // 记录旧任务 guid（add_job 会用新 guid 覆盖 running_jobs[job_id]，需提前取出）
        let old_guid = {
            let running = self.running_jobs.read().await;
            running.get(&job.job_id).copied()
        };

        // 先添加新任务：失败则旧任务原样保留（不丢失）
        let new_guid = self.add_job(job).await?;

        // 再移除旧任务（guid 不同才需要 remove）
        if let Some(old_guid) = old_guid
            && old_guid != new_guid
            && let Err(e) = self.scheduler.remove(&old_guid).await
        {
            // 回滚：摘掉刚注册的新任务，记账恢复为旧 guid（旧任务仍在跑）
            let rollback = self.scheduler.remove(&new_guid).await;
            {
                let mut running = self.running_jobs.write().await;
                if running.get(&job.job_id) == Some(&new_guid) {
                    running.insert(job.job_id, old_guid);
                }
            }
            tracing::error!(
                job_id = job.job_id,
                old_guid = %old_guid,
                new_guid = %new_guid,
                error = %e,
                rollback_failed = rollback.is_err(),
                "更新任务后摘除旧调度失败，已回滚新注册（旧任务保持运行，避免双注册）"
            );
            return Err(SchedulerError::SchedulerInternal(format!(
                "Failed to remove old job after update: {}",
                e
            )));
        }

        Ok(())
    }

    /// 手动执行一次（不注册调度，直接 spawn）
    ///
    /// 使用 AssertUnwindSafe + catch_unwind 捕获任务函数 panic，
    /// 确保 panic 被记录日志且不影响调度器运行时
    pub async fn run_once(&self, job: &SysJobModel) -> Result<RunOnceOutcome, SchedulerError> {
        // b415：只关心「有没有派发出去」的调用方走这里；派发与结局上报是**同一段代码**
        // （委派给 `run_once_observed`），两条入口不可能再出现两个严格度。
        Ok(match self.run_once_observed(job).await? {
            Some(_) => RunOnceOutcome::Started,
            None => RunOnceOutcome::Busy,
        })
    }

    /// 手动派发并**取得结局通道**（b415）。
    ///
    /// 返回 `None` = 本实例已有同任务在执行（`concurrent='1'`），本次未派发；
    /// 返回 `Some(rx)` = 已派发，`rx` 在任务结束时给出 [`TaskRunReport`]。
    ///
    /// 为什么用 channel 而不是让调用方 inline await：inline await 会让任务**可被取消**
    /// （HTTP 客户端断开 ⇒ future 被 drop ⇒ 任务半途而废，备份/清理这类任务会留下半成品）。
    /// 保持 `tokio::spawn` 的不可取消性，只把结局回传，两者兼得。
    pub async fn run_once_observed(
        &self,
        job: &SysJobModel,
    ) -> Result<Option<tokio::sync::oneshot::Receiver<TaskRunReport>>, SchedulerError> {
        let db = self.db.clone();
        let store = self.store.clone();
        let executing_jobs = self.executing_jobs.clone();
        let job_clone = job.clone();

        // 先在本实例的原子闸上**占位**，占不到就如实回报 Busy（见 `RunOnceOutcome` 文档）。
        // 占到的 guard 交给后台任务持有到执行结束——不能在这里 drop，否则闸一松，
        // 401ms 后另一次点击又能派发第二条并发执行。
        let enforce_concurrent = job.concurrent.as_deref().unwrap_or("1") == "1";
        let preacquired = ExecutingFlagGuard::try_acquire(
            self.executing_jobs.clone(),
            job.job_id,
            enforce_concurrent,
        );
        if preacquired.is_none() {
            tracing::info!(
                job_id = job.job_id,
                job_name = %job.job_name,
                "手动执行被跳过：同一任务在本实例执行中（concurrent 禁止并发），如实回报 Busy"
            );
            return Ok(None);
        }

        let (report_tx, report_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // catch_unwind 捕获 async fn 内部的 panic，防止 panic 跨 spawn 边界传播
            // 注意：std::panic::catch_unwind 无法捕获 async fn poll 时的 panic，
            // 必须使用 futures::FutureExt::catch_unwind 对 Future 本身进行捕获
            let result = AssertUnwindSafe(execute_with_logging(
                &db,
                store,
                &executing_jobs,
                &job_clone,
                preacquired,
            ))
            .catch_unwind()
            .await;

            match result {
                Ok(report) => {
                    // 接收方可能已放弃等待（请求超时/断开）：发送失败不是错误，忽略即可。
                    let _ = report_tx.send(report);
                }
                Err(panic_err) => {
                    tracing::error!(
                        "任务执行 panic: job_id={}, job_name={}, panic={:?}",
                        job_clone.job_id,
                        job_clone.job_name,
                        panic_err
                    );
                    // ExecutingFlagGuard 的 Drop 已在 unwind 过程中清除标记；
                    // sender 随 panic 一并 drop ⇒ 等待方收到 RecvError，按"执行中断"回报。
                }
            }
        });

        Ok(Some(report_rx))
    }

    /// 关闭调度器，停止所有定时任务（P0-R81-020）
    ///
    /// 用于优雅关闭流程：在 main.rs 的 shutdown 流程中调用。
    /// 内部通过克隆 TokioScheduler 获得 `&mut self` 访问权（tokio-cron-scheduler 的
    /// shutdown 方法签名为 `&mut self`，但其内部状态均为 Arc 共享，克隆后调用 shutdown
    /// 会影响原始实例的调度循环）。
    ///
    /// 建议调用方使用 `tokio::time::timeout` 包装以防关闭流程卡死：
    /// ```ignore
    /// let _ = tokio::time::timeout(Duration::from_secs(10), scheduler.shutdown()).await;
    /// ```
    pub async fn shutdown(&self) -> Result<(), SchedulerError> {
        tracing::info!("正在关闭调度器...");
        // 克隆 TokioScheduler（共享内部 Arc 状态）以获取 owned 实例，
        // 从而可以调用需要 `&mut self` 的 shutdown 方法。
        // 由于内部 scheduler 字段为 Arc<RwLock<Scheduler>>，克隆后调用 shutdown
        // 仍会影响原始实例的调度循环。
        let mut sched = (*self.scheduler).clone();
        sched.shutdown().await.map_err(|e| {
            SchedulerError::SchedulerInternal(format!("Failed to shutdown scheduler: {}", e))
        })?;
        tracing::info!("调度器已关闭");
        Ok(())
    }
}

// ==================== 内部函数 ====================

/// flow_timeout_scan 注册判定（**双开关 AND**：`[flow].enabled` 且 cron 非空）。
///
/// 提取为纯函数便于单测锁定（§5.24：关闭态"任务不注册"语义此前只有日志、
/// 无测试锁定；注册调用点已改用本函数，行为逐字节等价）。
fn flow_scan_should_register(enabled: bool, timeout_scan_cron: &str) -> bool {
    enabled && !timeout_scan_cron.trim().is_empty()
}

/// 校验 cron 表达式合法性
///
/// 使用 `croner::Cron::from_str` 解析（与 tokio-cron-scheduler 内部使用的 cron 解析库一致，
/// 避免同时引入 cron 和 croner 两个功能重复的 crate）
///
/// FIX-Cron: tokio-cron-scheduler 0.15.1 的 `Job::new_async` 内部使用
/// `CronParser::builder().seconds(Seconds::Required)` 强制要求 6 字段（含秒）cron 表达式，
/// 而默认的 `Cron::from_str` 接受 5 字段格式。为保持校验与实际调度行为一致，
/// 这里也使用 `Seconds::Required` 构建解析器，提前拒绝 5 字段表达式。
fn validate_cron(cron_str: &str, tz: chrono_tz::Tz) -> Result<(), SchedulerError> {
    // 解析口径与装载完全同源：`common::cron_compat::parse_cron` 内含 Quartz 归一
    // 并使用 `Seconds::Required + dom_and_dow(true)`（b81 §10 N-23）。
    let cron =
        crate::common::cron_compat::parse_cron(cron_str).map_err(SchedulerError::InvalidCron)?;
    // 触发一次 next_occurrence 计算以尽早暴露无效模式（如 2月30日）。
    // b321：参照时刻带 [scheduler].timezone——字段语义与注册路径同一时区，
    // 否则"校验按 UTC、执行按配置时区"的分裂会让非法模式漏检/误检。
    cron.find_next_occurrence(&chrono::Utc::now().with_timezone(&tz), false)
        .map_err(|e| {
            SchedulerError::InvalidCron(format!("Failed to calculate next execution time: {}", e))
        })?;
    Ok(())
}

/// 执行中标记守卫
///
/// RAII 模式：创建时标记执行中，Drop 时清除标记。
/// 确保即使任务函数 panic，标记也会被清除，避免 concurrent='1' 任务永久禁用。
///
/// 注意：由于 `tokio::sync::RwLock` 的 write() 是 async，不能在同步 Drop 中调用，
/// 因此本 guard 采用 `std::sync::Mutex<HashMap>` 存储标记的独立 map。
/// 调度闭包内不跨 await 持有此锁，符合 std::sync::Mutex 在异步上下文的使用约束。
struct ExecutingFlagGuard {
    flags: Arc<std::sync::Mutex<HashMap<i64, bool>>>,
    job_id: i64,
    /// 是否需要清除（若并发跳过则不需要清除）
    armed: bool,
}

impl ExecutingFlagGuard {
    /// 原子化 check-and-set 获取执行权（防止 TOCTOU 竞态）
    ///
    /// 在同一锁内完成「检查是否已在执行」与「标记执行中」两步操作，
    /// 避免 check-then-set 分离导致的并发重复执行（P0-6/P0-30）。
    ///
    /// 参数：
    /// - `enforce_concurrent`: 是否强制并发禁止（concurrent='1' 时为 true）
    ///
    /// 返回：
    /// - `Some(guard)`: 获取执行权成功（已标记 `executing_jobs[job_id]=true`）
    /// - `None`: 已有任务在执行中（仅 enforce_concurrent=true 时返回）
    fn try_acquire(
        flags: Arc<std::sync::Mutex<HashMap<i64, bool>>>,
        job_id: i64,
        enforce_concurrent: bool,
    ) -> Option<Self> {
        {
            let mut map = flags.lock().unwrap_or_else(|e| e.into_inner());
            if enforce_concurrent && map.get(&job_id).copied().unwrap_or(false) {
                return None;
            }
            map.insert(job_id, true);
        }
        Some(Self {
            flags,
            job_id,
            armed: true,
        })
    }

    /// 释放前清除标记（正常路径可显式调用，避免等待 Drop）
    fn disarm(&mut self) {
        if self.armed {
            let mut map = self.flags.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&self.job_id);
            self.armed = false;
        }
    }
}

impl Drop for ExecutingFlagGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut map = self.flags.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&self.job_id);
        }
    }
}

/// 主任务生命周期 RAII 守卫（P0-5 分布式锁泄漏修复）
///
/// 背景：任务函数 panic 时（execute_inner 未捕获前），`renew_handle.abort()` 与
/// `lock_release()` 均不会执行 → 续期任务继续每 30s 无限续锁，分布式锁被本实例
/// 永久持有，该 job 此后永远不会再执行（直到进程重启）。
///
/// 本守卫保证无论正常返回、业务失败还是 panic/unwind（Drop），续期任务都会被 abort，
/// 分布式锁都会被释放（Drop 中 spawn 异步执行 CAS 释放，避免误删其他实例的锁）。
struct JobLockGuard {
    /// 续期任务句柄（Drop 中 abort，防止无限续锁）
    renew_handle: Option<tokio::task::JoinHandle<()>>,
    /// 共享态存储句柄（Drop 中 spawn `lock_release` 用）
    store: Arc<dyn crate::shared_store::SharedStore>,
    /// 已获取的分布式锁句柄（含 fencing token，CAS 释放凭据）
    handle: crate::shared_store::LockHandle,
    /// 是否已释放（防重复 abort/release）
    armed: bool,
}

impl JobLockGuard {
    fn new(
        renew_handle: tokio::task::JoinHandle<()>,
        store: Arc<dyn crate::shared_store::SharedStore>,
        handle: crate::shared_store::LockHandle,
    ) -> Self {
        Self {
            renew_handle: Some(renew_handle),
            store,
            handle,
            armed: true,
        }
    }

    /// 正常路径收尾：abort 续期任务 + 等待 CAS 释放锁（保持与旧逻辑一致的显式释放）
    ///
    /// b530：与 `common::held_lock::HeldLock::release` 同族修复——先 await CAS 返回再
    /// disarm。`execute_with_logging` 的 future 在收尾 await 上被取消时，armed 仍为真，
    /// Drop 会派生同 token 的 CAS 释放（幂等），不会让锁空等 TTL。
    async fn finish(&mut self) {
        if let Some(h) = self.renew_handle.take() {
            h.abort();
        }
        if self.armed {
            let result = self.store.lock_release(&self.handle).await;
            self.armed = false;
            // best-effort：释放失败仅告警（锁在 TTL 到期后自然失效）
            if let Err(e) = result {
                tracing::warn!(
                    lock_key = %self.handle.key,
                    error = %e,
                    "分布式锁释放失败（将在 TTL 到期后自然失效）"
                );
            }
        }
    }

    /// 同步 abort 续期任务（Drop 兜底用；release 因 async 走 spawn）
    fn abort_and_spawn_release(&mut self) {
        if let Some(h) = self.renew_handle.take() {
            h.abort();
        }
        if self.armed {
            self.armed = false;
            let store = self.store.clone();
            let handle = self.handle.clone();
            // Drop 兜底路径：走统一后台任务范式（超时 + panic 隔离 + 失败留痕计数）
            crate::common::background::spawn_tracked(
                "lock_release_on_drop",
                crate::common::background::LIGHT_DB_BUDGET,
                Some(crate::observability::metrics::MetricsRegistry::global()),
                async move {
                    // best-effort：释放失败仅告警（锁在 TTL 到期后自然失效）
                    if let Err(e) = store.lock_release(&handle).await {
                        tracing::warn!(
                            lock_key = %handle.key,
                            error = %e,
                            "分布式锁释放失败（将在 TTL 到期后自然失效）"
                        );
                    }
                },
            );
        }
    }
}

impl Drop for JobLockGuard {
    fn drop(&mut self) {
        // panic/unwind 路径兜底：abort 续期 + 异步释放锁，杜绝锁永久持有
        self.abort_and_spawn_release();
    }
}

/// 执行任务并写日志（统一执行逻辑，供定时触发和手动执行复用）
///
/// 分布式锁：通过 `store.lock_acquire`（SETNX + UUID fencing token）实现，
/// 多实例部署时防止任务重复执行（P0-58）
/// 并发控制：concurrent='1' 时通过原子 check-and-set 跳过重叠执行（P0-6/P0-30）
/// 超时控制：60 秒
/// 异常隔离：使用 ExecutingFlagGuard 确保即使 panic 标记也被清除
/// b656：任务所属租户必须处于 Active（平台租户 0 恒放行）。
///
/// 定时触发在闭包内先做一次预检（非 Active 用 DEBUG 跳过，避免每分钟刷 WARN）；
/// `execute_with_logging` 再做权威判定，统一兜住手动 `run_once`/`run_once_observed`
/// 与预检后瞬间被停用的竞态。租户事实读取失败 fail-closed 返回 Err。
async fn ensure_job_tenant_active(
    db: &DatabaseConnection,
    store: &Arc<dyn crate::shared_store::SharedStore>,
    tenant_id: i64,
    denied_decision: crate::common::tenant::TenantGateDecision,
) -> Result<(), crate::common::error::ServiceError> {
    let tenant_service =
        crate::service::sys_tenant_service::SysTenantService::new(db.clone(), store.clone());
    // b657：带脱敏指标观测的门禁（定时预检 Skipped / 权威执行入口 Rejected）。
    tenant_service
        .ensure_tenant_active_observed(
            crate::common::tenant::TenantGateChannel::SchedulerJob,
            denied_decision,
            tenant_id,
        )
        .await
}

async fn execute_with_logging(
    db: &DatabaseConnection,
    store: Arc<dyn crate::shared_store::SharedStore>,
    executing_jobs: &Arc<std::sync::Mutex<HashMap<i64, bool>>>,
    job: &SysJobModel,
    preacquired: Option<ExecutingFlagGuard>,
) -> TaskRunReport {
    // b656：租户运行态权威门禁（先于分布式锁/并发占位/执行/日志落库）。
    // 非 Active 返回 failed=true 的 not_run：手动接口如实返回 4xx 原因，定时路径预检已跳过。
    if let Err(e) = ensure_job_tenant_active(
        db,
        &store,
        job.tenant_id,
        crate::common::tenant::TenantGateDecision::Rejected,
    )
    .await
    {
        tracing::warn!(
            job_id = job.job_id,
            job_name = %job.job_name,
            tenant_id = job.tenant_id,
            error = %e.message,
            "任务未执行：所属租户非 Active 或运行时状态读取失败（fail-closed）"
        );
        return TaskRunReport::not_run(&e.message);
    }
    // 分布式锁：TTL 90 秒（REGRESS-008：原 30s < 任务 60s 超时，锁过期后可重复执行）
    // 多实例部署时，其他实例获取锁失败则跳过本次执行
    // P0-6/30 改进：fencing token（UUID）由 store 实现层生成并封装进 LockHandle，
    // 释放/续期均走 CAS 校验，避免误删/误续其他实例持有的锁
    let lock_key = format!("lock:scheduler:{}", job.job_id);
    let lock_result = store.lock_acquire(&lock_key, LOCK_TTL_SECS).await;

    // 存储故障 fail-closed 策略（P0-R81-012）：
    // - 存储不可用时直接跳过本次执行，避免多实例部署下的任务重复执行
    // - 之前采用降级模式（视为获取锁成功继续执行），多实例部署会导致任务重复执行
    // - 现在 fail-closed：错误时 tracing::error! 记录并 return，跳过执行
    // - 单实例部署下若有存储依赖则需尽快恢复，否则任务不执行
    //
    // M-6 Major 告警提升：存储持续故障会导致所有定时任务停止执行，需运维介入。
    // 原先使用 warn 级别，告警系统通常不监控 warn；改为 error 级别确保告警触发。
    let lock_handle = match lock_result {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                "Redis 连接失败，跳过本次任务执行以避免多实例重复 (job_id={}, job_name={}, error={})。\
                 注意：共享态存储持续故障会导致所有定时任务停止执行，需运维介入恢复",
                job.job_id,
                job.job_name,
                e
            );
            return TaskRunReport::not_run("共享态存储不可用（fail-closed，避免多实例重复执行）");
        }
    };

    let Some(lock_handle) = lock_handle else {
        tracing::debug!("任务 {} 被其他实例持有分布式锁，跳过本次执行", job.job_name);
        return TaskRunReport::not_run("另一实例正在执行该任务（分布式锁被占用）");
    };

    let concurrent = job.concurrent.as_deref().unwrap_or("1");
    let enforce_concurrent = concurrent == "1";

    // 原子化 check-and-set 获取执行权（防止 TOCTOU 竞态导致重复执行）。
    //
    // 手动执行（`run_once`）在上游**先占闸**再 spawn —— 它需要"占不到"这个结论来如实
    // 回报 `RunOnceOutcome::Busy`，而占到的 guard 必须一路持有到执行结束（在这里重新
    // try_acquire 会因为闸已被自己占住而必然失败 ⇒ 任务被静默跳过）。因此本函数接受
    // 预占的 guard：`Some` 直接接管，`None` 走与定时触发完全相同的原子 check-and-set。
    let mut guard = match preacquired {
        Some(g) => g,
        None => match ExecutingFlagGuard::try_acquire(
            executing_jobs.clone(),
            job.job_id,
            enforce_concurrent,
        ) {
            Some(g) => g,
            None => {
                tracing::debug!("任务 {} 禁止并发，跳过本次执行", job.job_name);
                // 释放分布式锁（本实例并发跳过，允许其他实例或其他周期执行）
                // P0-6/30 改进：使用 CAS 释放，避免误删其他实例持有的锁
                // b71 吞错治理：释放失败必须留痕——未释放的锁要等 TTL 才自动过期，
                // 期间该任务在所有实例上都被跳过；原 `let _ =` 让这种"任务静默停摆 N 分钟"
                // 在日志里完全没有信号。
                if let Err(e) = store.lock_release(&lock_handle).await {
                    tracing::warn!(
                        job = %job.job_name,
                        error = %e,
                        "并发跳过后的分布式锁释放失败：该任务将冻结到锁 TTL 自然过期"
                    );
                }
                return TaskRunReport::not_run("同一任务正在执行（concurrent 禁止并发）");
            }
        },
    };

    let start = std::time::Instant::now();

    // R8-CONC-007: 启动锁续期任务，任务执行过半时续期
    //
    // 续期间隔取 LOCK_RENEW_INTERVAL_SECS（= TASK_TIMEOUT_SECS / 2），确保任务执行过半时触发续期。
    // 续期使用 CAS（`store.lock_renew`），仅当锁仍为本实例的 fencing token 时才延长 TTL，
    // 避免误续期其他实例持有的锁。
    //
    // 续期任务在独立 tokio::spawn 中运行，与主任务并发：
    // - 主任务完成（成功/失败/超时）后，调用 abort() 取消续期任务
    // - 续期失败（锁丢失）时仅 warn 告警，不中止主任务（无法安全回滚已开始的执行）
    //   锁丢失意味着另一实例可能已开始执行相同任务，需运维介入排查
    let renew_handle = {
        let store = store.clone();
        let lock_handle = lock_handle.clone();
        let job_name_clone = job.job_name.clone();
        let job_id = job.job_id;
        tokio::spawn(async move {
            // 首次 sleep 一个完整间隔，避免刚获取锁就立即续期
            tokio::time::sleep(Duration::from_secs(LOCK_RENEW_INTERVAL_SECS)).await;
            loop {
                // catch_unwind 捕获单次续期迭代内的 panic，避免 panic 终止续期任务
                // 导致分布式锁无人续期而过期（参考 add_job/run_once 的 catch_unwind 写法）。
                // 注意：catch_unwind 放在 loop 体内每次迭代捕获，而非包裹整个 loop，
                // 这样 panic 后可主动 break 停止续期，避免吞掉 panic 继续空转。
                let result = AssertUnwindSafe(store.lock_renew(&lock_handle, LOCK_TTL_SECS))
                    .catch_unwind()
                    .await;

                match result {
                    Ok(Ok(true)) => {
                        tracing::trace!(
                            "任务 {} 的分布式锁续期成功 (job_id={})",
                            job_name_clone,
                            job_id
                        );
                        // 继续下一轮续期
                        tokio::time::sleep(Duration::from_secs(LOCK_RENEW_INTERVAL_SECS)).await;
                    }
                    // 续期失败（false = 锁已被他人持有/过期；Err = 存储故障，与原
                    // `unwrap_or(0) → false` 等价归入锁丢失处理）：仅告警并停止续期
                    Ok(Ok(false)) | Ok(Err(_)) => {
                        tracing::warn!(
                            "任务 {} 的分布式锁续期失败，锁可能已被其他实例获取 (job_id={})。\
                             另一实例可能正在重复执行此任务，需运维介入排查",
                            job_name_clone,
                            job_id
                        );
                        // 锁已丢失，停止续期（继续重试也只会失败）
                        break;
                    }
                    Err(panic_err) => {
                        tracing::error!(
                            "分布式锁续期任务 panic: job_id={}, job_name={}, panic={:?}",
                            job_id,
                            job_name_clone,
                            panic_err
                        );
                        // panic 后无法确定锁状态，停止续期
                        break;
                    }
                }
            }
        })
    };

    // P0-5：RAII 守卫接管续期任务句柄与锁释放——任何退出路径（含 panic/Drop）都会
    // abort 续期任务并释放分布式锁，杜绝"任务 panic → 续期任务无限续锁 → job 永久禁用"。
    let mut lock_guard = JobLockGuard::new(renew_handle, store.clone(), lock_handle.clone());

    // 执行任务（捕获 panic，避免 panic 跨 spawn 边界传播）
    // P0-5 加固：catch_unwind 包裹，任务函数 panic 转为业务失败而非中断主流程，
    // 确保后续 finish()（abort 续期 + 释放锁）一定执行。
    let (status, message, exception_info) =
        match AssertUnwindSafe(execute_inner(&job.invoke_target, job.tenant_id))
            .catch_unwind()
            .await
        {
            Ok(Ok(msg)) => ("0", msg, String::new()),
            Ok(Err(e)) => {
                // B11：业务执行失败需在 tracing 日志层可见。DB 层 sys_job_log 已记录失败，
                // 但此前缺 tracing::error!，导致日志/告警系统（通常只监控 error 级）无法感知业务失败。
                tracing::error!(
                    "任务执行业务失败: job_id={}, job_name={}, error={:?}",
                    job.job_id,
                    job.job_name,
                    e
                );
                ("1", format!("Job execution failed: {}", e), e.to_string())
            }
            Err(panic_err) => {
                // 任务函数 panic：记录并视为失败（P0-5：不让 panic 中断主流程导致锁泄漏）
                tracing::error!(
                    "任务函数 panic: job_id={}, job_name={}, panic={:?}",
                    job.job_id,
                    job.job_name,
                    panic_err
                );
                (
                    "1",
                    format!("Job execution panicked: {:?}", panic_err),
                    format!("{:?}", panic_err),
                )
            }
        };

    let elapsed = start.elapsed().as_millis();

    // G-09：job 执行指标（counter + histogram）——观测分层的 Prometheus 面。
    // 与 sys_job_log 落库共用同一计时点（elapsed），页面报表与专业运维监控口径一致。
    crate::observability::metrics::MetricsRegistry::global().record_job_execution(
        &job.job_name,
        status,
        elapsed as u64,
    );

    // 正常路径显式释放标记
    guard.disarm();

    // 正常路径收尾：abort 续期任务 + CAS 释放分布式锁（panic 路径由 lock_guard 的 Drop 兜底）
    lock_guard.finish().await;

    // 写日志（失败不影响主流程）
    // 多租户：调度器无登录操作者上下文，日志归属**按 job 行自身 tenant_id** 落库
    // （平台级系统任务 tid=0），避免租户任务日志落到平台维度导致租户侧不可见。
    let log_am = sys_job_log::ActiveModel {
        tenant_id: Set(job.tenant_id),
        job_name: Set(job.job_name.clone()),
        job_group: Set(job.job_group.clone()),
        invoke_target: Set(job.invoke_target.clone()),
        job_message: Set(Some(format!("{} (elapsed {}ms)", message, elapsed))),
        status: Set(Some(status.to_string())),
        exception_info: if exception_info.is_empty() {
            Set(None)
        } else {
            Set(Some(exception_info))
        },
        // G-09：耗时独立落列（报表聚合口径）；job_message 字符串保留兼容展示
        duration_ms: Set(Some(elapsed as i64)),
        create_time: Set(Some(crate::common::datetime::now_naive())),
        ..Default::default()
    };
    // R5-IDEMP-35：写入失败不再单次放弃，改为有界重试（复用 utils::retry 助手），
    // 重试耗尽后 error 日志携带 job_id / job_name / job_group，便于反查是哪条任务日志丢失。
    // 闭包内 clone 数据库连接与 ActiveModel，构造所有权自足的 future（避免借用生命周期问题）。
    if let Err(e) = retry_async(JOB_LOG_WRITE_RETRY, || {
        let db = db.clone();
        let am = log_am.clone();
        async move { SysJobLogRepository::new(db).insert(am).await }
    })
    .await
    {
        tracing::error!(
            job_id = job.job_id,
            job_name = %job.job_name,
            job_group = %job.job_group,
            "写入任务日志失败（已尝试 {} 次，放弃）: {}",
            JOB_LOG_WRITE_RETRY.max_attempts,
            e
        );
    }

    // b415：结局回传给派发方（job_log 的 message 与这里**同源同串**，用户看到的提示
    // 与日志里的记录不可能不一致）。
    let report_message = format!("{} (elapsed {}ms)", message, elapsed);
    if status == "0" {
        TaskRunReport::succeeded(elapsed as u64, report_message)
    } else {
        TaskRunReport::failed(elapsed as u64, report_message)
    }
}

/// 执行任务内部函数
///
/// - 从 registry 查表获取任务函数
/// - **档位闸（b144）**：`job_tid != 0` 时只允许 `TenantNeutral` 目标，否则拒绝执行
/// - 超时控制：TASK_TIMEOUT_SECS 秒
///
/// R5-TYPE-19：错误类型改为 `Box<dyn Error + Send + Sync>`，支持类型化错误传播。
///
/// 为什么闸在这一层而不是只放在创建/编辑处：存量 `sys_job` 行可能指向"当时没闸、
/// 现在被划为平台专属"的目标；行级租户归属只证明"这行是你的"，不证明"这个动作是你
/// 能做的"。两处都判，创建侧给早拒（不让任务建成一条永远失败的行），执行侧是最后防线。
/// 拒绝文案与"未注册"分开，是因为 invoke_target 集合本身在本仓是公开源码，
/// 不存在"枚举注册名"的泄露面——把它做成同一条消息只会牺牲可诊断性。
async fn execute_inner(
    invoke_target: &str,
    job_tid: i64,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    if !registry::tenant_may_invoke(job_tid, invoke_target) {
        tracing::warn!(
            target = invoke_target,
            tenant_id = job_tid,
            "拒绝执行：该 invoke_target 属平台专属，租户拥有的任务不得触发"
        );
        return Err(
            crate::tr!("msg.scheduler.invoke_target_denied", target = invoke_target).into(),
        );
    }
    let func = registry::get_task(invoke_target).ok_or_else(|| {
        crate::tr!(
            "msg.scheduler.invoke_target_not_found",
            target = invoke_target
        )
    })?;

    // REGRESS-008：使用常量 TASK_TIMEOUT_SECS，与 LOCK_TTL_SECS 保持联动
    tokio::time::timeout(Duration::from_secs(TASK_TIMEOUT_SECS), func())
        .await
        .map_err(|_| crate::tr!("msg.scheduler.job_timeout", secs = TASK_TIMEOUT_SECS))?
}

/// 注册内置任务函数
///
/// 对齐内置初始数据，invoke_target 完整字符串作为 key。
/// 同时注册日志保留期清理任务 cleanup_expired_logs（P0-R81-019）。
///
/// 注意：cleanup_expired_logs 任务函数本身只执行清理逻辑，
/// 调度时间由 `register_builtin_scheduled_jobs` 中的 cron "0 0 3 * * *" 控制。
/// 此处注册函数仅用于通过 invoke_target 调用（如手动执行测试）。
/// 保留期清理「上次成功」标记键（SharedStore，TTL 7 天）。
///
/// 为什么需要标记（b73 实测）：清理 cron 固定在 **03:00**，而发布/重启窗口几乎总落在凌晨之外——
/// dev 机连续错过 2 天后，`sys_frontend_error` 有 30529 行已超 7 天保留期仍在库。
/// "错过就没有下一次补偿"属结构性缺口：没有标记就无从判断是否跑过。
pub(crate) const RETENTION_LAST_RUN_KEY: &str = "retention:last_success_at";
/// 启动补跑判定阈值（小时）。取 **20 < 24**：既能在错过整日后补上，又不会在
/// "今天 03:00 刚跑过"的清晨重启里重复删一轮（重复删除本身幂等，但会白耗一轮 IO）。
const RETENTION_CATCHUP_AFTER_HOURS: i64 = 20;
/// 标记 TTL（秒）——大于补跑阈值即可，留 7 天为长停机房重启后仍能识别"很久没跑过"。
const RETENTION_MARKER_TTL_SECS: u64 = 7 * 24 * 3600;
/// 多副本共库时"谁来补跑"的抢占键 TTL（秒）：仅抢到锁的实例执行，其余静默跳过。
const RETENTION_CATCHUP_CLAIM_TTL_SECS: u64 = 600;
/// 启动补跑的预算上限：清理体内部各步已各自容错，这里只保证"卡死可观测"（AGENTS B.6）。
const RETENTION_CATCHUP_BUDGET: Duration = Duration::from_secs(600);

/// 保留期清理**整轮互斥**键（SharedStore）。
///
/// 为什么必须有（b310 立）：三条触发径（03:00 cron / 手动 invoke_target / 启动补跑）
/// 都落到 `run_cleanup_expired_logs`，而它此前**没有任何互斥**。多副本共库且各副本都跑
/// 调度器时，同一窗口会被并发处理：两个实例各导出一份**内容相同**的 JSONL（归档目录
/// 出现重复对象）、各自给同一段 `(first_oper_id,last_oper_id)` 登记锚点（锚点重复 ⇒
/// 链校验对同一段重复记账）、后到的 DELETE 影响 0 行但整轮仍报成功。
/// 单副本看不出问题，正是它长期没被发现的原因。
pub(crate) const RETENTION_RUN_LOCK_KEY: &str = "retention:cleanup:run_lock";
/// 运行锁 TTL（秒）：整轮清理是"分钟级"任务，取 1 小时作为进程崩溃后的自愈上界。
const RETENTION_RUN_LOCK_TTL_SECS: u64 = 3600;

// 三个阈值之间的**结构不变式**用编译期断言钳住（比运行时测试更强：写错就编不过）。
// ① 补跑阈值必须 < 24h，否则"今天 03:00 刚跑过"的清晨重启会再扫一轮全表；
// ② 标记 TTL 必须 > 补跑阈值，否则标记先过期 ⇒ 每次启动都判定"很久没跑过"。
const _: () = assert!(
    RETENTION_CATCHUP_AFTER_HOURS < 24,
    "补跑阈值必须小于 24 小时，否则清晨重启会重复清理"
);
const _: () = assert!(
    RETENTION_MARKER_TTL_SECS > (RETENTION_CATCHUP_AFTER_HOURS as u64) * 3600,
    "标记 TTL 必须大于补跑阈值，否则标记先过期导致每轮启动都补跑"
);

/// 补跑判定（纯函数，便于矩阵单测）：标记文本 + "当前时间" ⇒ 是否需要补跑。
///
/// 缺失 / 不可解析 ⇒ `true`（fail-safe 偏向多跑一轮，删除幂等无害）；
/// 可解析且距今 `< RETENTION_CATCHUP_AFTER_HOURS` 小时 ⇒ `false`。
fn retention_catchup_needed(marker: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> bool {
    match marker.and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok()) {
        Some(at) => {
            at.with_timezone(&chrono::Utc) + chrono::Duration::hours(RETENTION_CATCHUP_AFTER_HOURS)
                <= now
        }
        None => true,
    }
}

/// 启动期保留期清理补跑判定（b73，AGENTS B.6「漏跑必须可观测并可自愈」）。
///
/// 判据：`retention:last_success_at` 标记缺失 / 不可解析 / 超过
/// [`RETENTION_CATCHUP_AFTER_HOURS`] 小时 ⇒ 需要补跑。**读失败按"需要补跑"处理**
/// （fail-safe 偏向多跑一轮：删除幂等，而漏跑会让积压无限增长）。
///
/// 多副本共库：先以 `set_nx_ex` 抢占 `retention:last_success_at:catchup_claim`，抢不到的实例直接跳过，
/// 避免 N 个实例同时扫全表。整体受 `[sys_log].retention_catchup_on_start` 门控
/// （启动只读；集成测试基线钳制为 false，防每个 TestContext 启动都跑一轮清理）。
async fn catch_up_retention_if_stale(
    db: DatabaseConnection,
    config: Arc<Settings>,
    store: Arc<dyn crate::shared_store::SharedStore>,
) {
    if !config.sys_log.retention_catchup_on_start {
        return;
    }
    let last = match store.get(RETENTION_LAST_RUN_KEY).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("读取保留期清理标记失败（按需要补跑处理）: {e}");
            None
        }
    };
    let need = retention_catchup_needed(last.as_deref(), chrono::Utc::now());
    if !need {
        return;
    }
    let claim_key = format!("{RETENTION_LAST_RUN_KEY}:catchup_claim");
    let claimed = match store
        .set_nx_ex(&claim_key, "1", RETENTION_CATCHUP_CLAIM_TTL_SECS)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            // 抢占接口本身故障 ⇒ 跳过补跑（等下次启动或 03:00 cron）——
            // 补跑是"锦上添花"的自愈路径，不得在共享态异常时再压一轮全表扫描
            tracing::warn!("保留期清理补跑抢占失败（本轮跳过）: {e}");
            return;
        }
    };
    if !claimed {
        tracing::info!("保留期清理补跑已由其它实例抢占，本实例跳过");
        return;
    }
    tracing::warn!(
        last_run = last.as_deref().unwrap_or("<无标记>"),
        "错过 03:00 调度窗口，启动期补跑一轮保留期清理"
    );
    let archive = JobScheduler::storage_for_archive(&config);
    let task_store = store.clone();
    crate::common::background::spawn_tracked(
        "retention_catchup",
        RETENTION_CATCHUP_BUDGET,
        Some(crate::observability::metrics::MetricsRegistry::global()),
        async move {
            if let Err(e) = run_cleanup_expired_logs(db, &config, archive, task_store).await {
                tracing::error!("启动期保留期清理补跑失败: {e}");
            }
        },
    );
}

/// cleanup_expired_logs 清理体（批五十九抽取）：cron 闭包、invoke_target 手动触发、
/// 启动期补跑（b73）**三径同源**——同一实现、同一结局留痕。
///
/// 返回汇总消息（清理行数）；retention_mode=keep 时返回跳过说明。
pub(crate) async fn run_cleanup_expired_logs(
    db: DatabaseConnection,
    config: &Settings,
    archive_storage: Option<Arc<dyn crate::storage::StorageBackend>>,
    store: Arc<dyn crate::shared_store::SharedStore>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let started = std::time::Instant::now();

    // 整轮互斥（单点收敛：三条触发径共用本函数，闸放在这里即全部覆盖）。
    // b332：原实现用裸 `set_nx_ex(key, owner, ttl)` + 释放前 `get` 比对 owner 再 `del`，
    // 看似 fencing，**实为两次独立往返的非原子 check-then-act**：A 的 TTL(3600s) 过期后
    // B 用新 owner 抢占成功；若 B 在 A 的 `get`（读到旧 owner=自己）与 `del` 之间写入，
    // A 的比较通过并 `del` 删掉 B 的锁 ⇒ C 再抢入，两个实例同时归档 + 写重复锚点。
    // 与 b325 修 `with_write_guard` 的是同一族（陈旧持锁者删后继者锁）。改用共享态的
    // CAS 锁原语 `lock_acquire`（写入 UUID fencing token 封装进 LockHandle）+ `lock_release`
    // （仅 token 匹配才删：Redis Lua / local 单语句 WHERE token=?），窗口被原子化。
    let lock_handle = match store
        .lock_acquire(RETENTION_RUN_LOCK_KEY, RETENTION_RUN_LOCK_TTL_SECS)
        .await
    {
        Ok(Some(handle)) => handle,
        Ok(None) => {
            // 另一个实例正在清同一窗口：跳过是**正确结局**，不是失败。
            // 不写 `retention:last_success_at`（真实那一轮会写），不记失败指标。
            tracing::info!("保留期清理已由其它实例执行中，本实例跳过本轮（运行锁被占用）");
            return Ok("cleanup_expired_logs 跳过（另一实例持有运行锁）".to_string());
        }
        Err(e) => {
            // fail-closed：共享态不可用时无法保证互斥 ⇒ 宁可不跑（数据保留），
            // 也不能冒着"重复导出 + 重复锚点"的风险跑一轮。
            crate::observability::metrics::MetricsRegistry::global().record_job_execution(
                "cleanup_expired_logs",
                "1",
                0,
            );
            return Err(format!("保留期清理运行锁获取失败（fail-closed，本轮跳过）: {e}").into());
        }
    };

    let outcome = cleanup_expired_logs_inner(db, config, archive_storage).await;

    // 释放走 CAS（仅 fencing token 匹配才删）：即使本实例的 TTL 已过期、后继者 B 已接管，
    // 这里的 token 也不匹配 B 的锁 ⇒ 不会误删。幂等，故与 Drop/TTL 兜底可并存。
    if let Err(e) = store.lock_release(&lock_handle).await {
        tracing::warn!(
            "保留期清理运行锁释放失败（TTL {}s 后自动过期）: {e}",
            RETENTION_RUN_LOCK_TTL_SECS
        );
    }
    let cost_ms = started.elapsed().as_millis() as u64;
    match &outcome {
        Ok(summary) => {
            // b285：status 必须与 sys_job_log.status 及 record_job_execution 白名单同口径
            // （"0"=成功 / "1"=失败）。此前传 "success"/"failed" 被白名单静默丢弃，
            // DB 故障时过期日志堆积而 /metrics 全程绿灯（b187 fail-open 的观测侧复辟）。
            crate::observability::metrics::MetricsRegistry::global().record_job_execution(
                "cleanup_expired_logs",
                "0",
                cost_ms,
            );
            // 标记"本轮已完成"：供下次启动判断是否需要补跑。写失败不致命——
            // 最坏结果是下次多补跑一轮（删除幂等），故 best-effort + WARN 留痕。
            if let Err(e) = store
                .set_ex(
                    RETENTION_LAST_RUN_KEY,
                    &chrono::Utc::now().to_rfc3339(),
                    RETENTION_MARKER_TTL_SECS,
                )
                .await
            {
                tracing::warn!("保留期清理标记写入失败（下次启动可能多补跑一轮，幂等无害）: {e}");
            }
            tracing::info!("cleanup_expired_logs 结局留痕: {summary}（耗时 {cost_ms} ms）");
        }
        Err(e) => {
            // 失败**不写标记** ⇒ 下次启动必然补跑（失败可见、可自愈）
            crate::observability::metrics::MetricsRegistry::global().record_job_execution(
                "cleanup_expired_logs",
                "1",
                cost_ms,
            );
            tracing::error!("cleanup_expired_logs 执行失败（未写标记，下次启动将补跑）: {e}");
        }
    }
    outcome
}

/// b187：把各子清理的失败标签折叠成整轮结局——空 ⇒ Ok（全成功）；非空 ⇒ Err（**逐条列出，
/// 一项都不吞**）。纯函数便于双向证伪：失败不得静默消失、成功不得误报失败。
///
/// 为什么必须有这一层：改造前内层每个子清理的 `Err` 臂只写日志、函数末尾恒 `Ok`，于是外层
/// 「失败不写标记 ⇒ 下次启动补跑」与 `record_job_execution(..., "1", ...)` 全是死代码——
/// DB 故障时过期日志无限堆积而 `/metrics` 全程绿灯（失败被洗成成功 = fail-open）。
fn retention_outcome(failures: &[String]) -> Result<String, String> {
    if failures.is_empty() {
        Ok("cleanup_expired_logs 完成".to_string())
    } else {
        Err(format!(
            "cleanup_expired_logs 有 {} 类清理失败（本轮不写成功标记，下次启动补跑）: {}",
            failures.len(),
            failures.join("; ")
        ))
    }
}

/// 为单个异常 IP 创建撞库告警（`login_anomaly_detector` 的可测内核，b273 提取）。
///
/// 返回"告警是否已创建"。去重（SETNX `ttl_secs` 秒）→ 建告警通知：
/// - `Ok(false)`：去重命中（30 分钟内已告警，本轮跳过）；
/// - 存储故障（`set_nx_ex` Err）：fail-open 仍创建——**宁可重复也不漏报**。
///
/// **P-1：notice 落库失败时必须回收去重键。** 否则该 IP 的告警在 TTL 窗口内被
/// "去重命中 ⇒ continue"吞掉，TTL 过期后失败登录已滑出 5 分钟统计窗口 ⇒ 这次撞库
/// 告警**永久丢失**——恰是本函数 fail-open 取向声称要防的"漏报"。回收本身
/// best-effort：删除失败只留痕（TTL 兜底，键最终消失，不会永久卡死）。
async fn alert_login_anomaly_for_ip(
    store: &dyn crate::shared_store::SharedStore,
    notice_service: &crate::service::sys_notice_service::SysNoticeService,
    ip: &str,
    count: i64,
    ttl_secs: u64,
) -> bool {
    let dedup_key = format!("login_anomaly:{}", ip);
    // SETNX 去重：TTL 窗口内同一 IP 不重复创建告警
    // P3 修复: 区分存储错误与 key 已存在，共享态存储故障时仍创建告警（宁可重复也不漏报）
    let acquired = match store.set_nx_ex(&dedup_key, "1", ttl_secs).await {
        Ok(true) => true,   // 成功获取去重锁
        Ok(false) => false, // key 已存在，跳过
        Err(e) => {
            tracing::warn!(
                "login_anomaly_detector: Redis 去重查询失败，仍创建告警: {}",
                e
            );
            true // 存储故障时仍创建告警（fail-open for alerting）
        }
    };

    if !acquired {
        tracing::debug!(
            "login_anomaly_detector: IP {} 在 {} 分钟内已告警，跳过",
            ip,
            ttl_secs / 60
        );
        return false;
    }

    let dto = crate::service::sys_notice_service::NoticeAddDto {
        notice_title: crate::tr!("notice.login_anomaly.title", ip = ip),
        notice_type: "1".to_string(),
        notice_content: Some(crate::tr!(
            "notice.login_anomaly.content",
            minutes = crate::common::constants::LOGIN_ANOMALY_WINDOW_MINS,
            ip = ip,
            count = count
        )),
        status: Some("0".to_string()),
        remark: Some(format!("auto-detected;ip={};count={}", ip, count)),
        notify_email: false,
    };

    match notice_service
        // 系统级（定时任务）无操作者租户上下文 → 平台租户 0
        .add_notice(dto, "system/scheduler", 0, None)
        .await
    {
        Ok(_) => {
            tracing::warn!(
                "login_anomaly_detector: 已为 IP {} 创建告警通知（失败 {} 次）",
                ip,
                count
            );
            true
        }
        Err(e) => {
            tracing::error!("login_anomaly_detector: 为 IP {} 创建告警失败: {}", ip, e);
            // P-1：回收去重键（best-effort）——下轮 5 分钟扫描即可重发，与
            // "宁可重复也不漏报"同一取向；删除失败只留痕（TTL 兜底）。
            if let Err(del_err) = store.del(std::slice::from_ref(&dedup_key)).await {
                tracing::error!(
                    "login_anomaly_detector: 回收去重键失败（TTL 到期前该 IP 告警丢失）: {}",
                    del_err
                );
            }
            false
        }
    }
}

/// 清理体本体（被 [`run_cleanup_expired_logs`] 包装以统一留痕）。
async fn cleanup_expired_logs_inner(
    db: DatabaseConnection,
    config: &Settings,
    archive_storage: Option<Arc<dyn crate::storage::StorageBackend>>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // b187：收集各类清理的失败标签（各表仍独立清理、互不中断）；末尾统一折叠成结局，
    // 让外层的"失败不写标记 + metric failed + 下次补跑"重新成为活代码。
    let mut failures: Vec<String> = Vec::new();

    // b420：备份产物保留收敛（租户数据包），**必须排在 `retention_mode=keep` 早退之前**。
    //
    // 两者的保留档位是两件事：`retention_mode=keep` 说的是"日志不清理"，而租户数据包
    // 是导出产物（每次几十~几百 MB，此前是全仓唯一只增不减的备份产物）。把收敛写在
    // keep 早退之后，会让"为了留日志而关掉清理"的部署顺手也关掉数据包收敛——两个开关
    // 被一个无关字段绑架。默认 `tenant_export_retain_count = 0` ⇒ 本段是零行为变化的空转。
    //
    // 复用 `SysBackupService::cleanup_excess_tenant_exports`（删除走 `delete_backups`
    // 的 canonicalize 路径校验），不另写一份删除实现。
    {
        let backup_service = crate::service::sys_backup_service::SysBackupService::new(
            db.clone(),
            std::sync::Arc::new(config.clone()),
        );
        match backup_service.cleanup_excess_tenant_exports().await {
            Ok(0) => {}
            Ok(n) => tracing::info!("cleanup_expired_logs: 清理过期租户数据包 {} 份", n),
            Err(e) => {
                tracing::error!("cleanup_expired_logs: 清理租户数据包失败: {}", e);
                failures.push(format!("租户数据包保留: {e}"));
            }
        }
    }

    // b434：回收站软删行的**到期自动彻底删除**，同样**必须排在 `retention_mode=keep`
    // 早退之前**。理由与 b420 数据包收敛同构、后果更硬：`retention_mode` 管的是"日志留不留"，
    // 回收站留多久是另一件事。写在 keep 早退之后 ⇒ 为合规留日志的部署会连带把回收站永久冻结
    // （软删行只增不减、磁盘只涨），而管理端开关显示"已开启"——配置与实际行为静默分裂。
    //
    // 整段复用 `recycle_service::auto_purge`（判据/级联/删除语句与手动彻底删除同一实现），
    // 这里只负责档位解析、结局留痕与失败登记。档位 `off` 时**一次 SQL 都不发**（现状等价）。
    {
        let purge_mode = config.recycle.auto_purge_mode();
        if purge_mode != crate::config::settings::RecyclePurgeMode::Off {
            let retention_days = config.recycle.retention_days();
            let report = crate::service::recycle_service::auto_purge(
                &db,
                retention_days,
                config.recycle.batch_limit(),
                !purge_mode.deletes(),
            )
            .await;
            if report.failures.is_empty() {
                if report.dry_run {
                    tracing::info!(
                        "cleanup_expired_logs: 回收站演练档（dry_run）——本会彻底删除 {} 行（保留 {} 天），未动数据",
                        report.total,
                        report.retention_days
                    );
                } else if report.total > 0 || report.skipped > 0 {
                    tracing::info!(
                        "cleanup_expired_logs: 回收站自动彻底删除 {} 行（跳过 {} 行，保留 {} 天）: {:?}",
                        report.total,
                        report.skipped,
                        report.retention_days,
                        report
                            .tables
                            .iter()
                            .map(|t| (t.table.as_str(), t.rows, t.skipped))
                            .collect::<Vec<_>>()
                    );
                }
            } else {
                // 失败标签与其它清理臂同族：折叠进 outcome ⇒ 本轮不写成功标记 ⇒ 下次启动补跑。
                // 部分表成功、部分失败时也走这里（成功的行已提交，失败的下一轮继续）。
                tracing::error!(
                    "cleanup_expired_logs: 回收站自动清理有 {} 张表失败（成功 {} 行）: {}",
                    report.failures.len(),
                    report.total,
                    report.failures.join("; ")
                );
                failures.push(format!("回收站软删行保留: {}", report.failures.join("; ")));
            }
        }
    }

    let mode = config.sys_log.retention_mode();
    if mode == crate::config::settings::LogRetentionMode::Keep {
        tracing::info!(
            "内置任务 cleanup_expired_logs：retention_mode=keep（显式保留档），日志清理跳过"
        );
        // 数据包收敛已经跑过：若它失败，结局必须如实上报（不得被 keep 档洗成"跳过"）
        return match retention_outcome(&failures) {
            Ok(_) => Ok(
                "retention_mode=keep（显式保留档），日志清理跳过（备份产物收敛已执行）".to_string(),
            ),
            Err(e) => Err(e.into()),
        };
    }
    tracing::info!("内置任务 cleanup_expired_logs 开始执行：清理过期日志");

    // 清理操作日志
    let oper_log_service = crate::service::sys_oper_log_service::SysOperLogService::new(db.clone());
    let logininfor_service =
        crate::service::sys_logininfor_service::SysLogininforService::new(db.clone());

    let retention_days = config.sys_log.retention_days();

    // oper_log：链感知删除（锚点登记 + Archive 档导出），物理删除由
    // service 内部事务编排保证"锚点先行"
    match oper_log_service
        .cleanup_old_logs(retention_days, mode, archive_storage.clone())
        .await
    {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理操作日志 {} 条（保留 {} 天，模式 {}）",
                affected,
                retention_days,
                mode.as_str()
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理操作日志失败: {}", e);
            failures.push(format!("操作日志: {e}"));
        }
    }

    // logininfor：无防篡改链，直接按保留期删除
    match logininfor_service.cleanup_old_logs(retention_days).await {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理登录日志 {} 条（保留 {} 天）",
                affected,
                retention_days
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理登录日志失败: {}", e);
            failures.push(format!("登录日志: {e}"));
        }
    }

    // b397：job_log——调度日志此前无自动保留期清理（只有管理端手动删/清空），
    // 高频任务（每分钟）一年约 52 万行无限增长。与登录日志同族（运维观测数据，
    // 价值半衰期一致）复用同一 retention_days；无防篡改链，直接按期删除。
    // 直调 repository 而非 SysJobService：后者的构造签名依赖 Arc<JobScheduler>
    // （调度器本体），清理轮在调度器内部，拉进来是循环依赖。
    let job_log_repo = crate::repository::sys_job_log::SysJobLogRepository::new(db.clone());
    let cutoff = crate::common::datetime::cutoff_days_ago(retention_days);
    match job_log_repo.delete_older_than(cutoff, None).await {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理调度日志 {} 条（保留 {} 天）",
                affected.rows_affected,
                retention_days
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理调度日志失败: {}", e);
            failures.push(format!("调度日志: {e}"));
        }
    }

    // frontend_error：前端错误/性能埋点按独立短保留期清理（批五十四）
    //
    // 背景：service 层 clean() 此前为死方法（零调用点）——e2e 实测 10 天堆积
    // 12 万行（97% 为 web vitals info 级埋点），表单调膨胀。观测数据与
    // 错误信号分离短保留（默认 7 天，[sys_log].frontend_error_retention_days）。
    //
    // 分档（批七十九）：这张表 99.93% 是性能采样（实测 101 272 / 101 342），而性能回归
    // 往往要隔几个月回头对基线——按错误的短保留期清它，等于把基线当垃圾清掉。
    // 因此 `[sys_log].frontend_vital_retention_days` 可单独给采样一档。
    // **未配置时走改造前那一条无条件删除**（同一函数、同一谓词），存量部署零行为变化；
    // 只有真分档才拆成两条互斥删除（IN / NOT IN 并集覆盖全表，不漏清也不重复清）。
    let frontend_error_service =
        crate::service::sys_frontend_error_service::SysFrontendErrorService::new(db.clone());
    let fe_retention = config.sys_log.frontend_error_retention_days();
    let vital_retention = config.sys_log.frontend_vital_retention_days();
    let frontend_cleanup = match vital_retention {
        None => frontend_error_service.clean(fe_retention, None).await,
        Some(vital_days) => frontend_error_service
            .clean_split_vital(vital_days, fe_retention, None)
            .await
            .map(|(vitals, others)| vitals + others),
    };
    match frontend_cleanup {
        Ok(affected) => match vital_retention {
            None => {
                tracing::info!(
                    "cleanup_expired_logs: 清理前端错误/埋点 {} 条（保留 {} 天）",
                    affected,
                    fe_retention
                );
            }
            Some(vital_days) => {
                tracing::info!(
                    "cleanup_expired_logs: 清理前端错误/埋点 {} 条（性能采样保留 {} 天，其余保留 {} 天）",
                    affected,
                    vital_days,
                    fe_retention
                );
            }
        },
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理前端错误/埋点失败: {}", e);
            failures.push(format!("前端错误/埋点: {e}"));
        }
    }

    // sys_audit_change：变更留痕按合规保留期清理（批五十七）
    //
    // 无防篡改链（写后只读快照域），直删安全；默认 180 天
    // （[sys_log].audit_change_retention_days）。
    let audit_change_service =
        crate::service::sys_audit_change_service::SysAuditChangeService::new(db.clone());
    let ac_retention = config.sys_log.audit_change_retention_days();
    match audit_change_service.clean_expired(ac_retention).await {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理变更留痕 {} 条（保留 {} 天）",
                affected,
                ac_retention
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理变更留痕失败: {}", e);
            failures.push(format!("变更留痕: {e}"));
        }
    }

    // sys_msg_send_log：按 create_time 清理过期终态（成功 status='0' / 失败终态
    // status='1'，失败终态 send_time 恒 NULL 故旧口径永远漏删）；
    // 仍有重试额度的 status='2' 待重试永不清理；重试额度耗尽（retry_count>=max）
    // 的僵尸待重试行已不可再投递，按终态纳入清理，默认 90 天
    // （[sys_log].msg_send_log_retention_days）。
    let msg_service = crate::service::sys_msg_service::SysMsgService::new(
        db.clone(),
        std::sync::Arc::new(config.clone()),
        // 本函数只用 msg_service 做日志清理（不触重试写闸）；构造期给一个同库 LocalStore
        // 即可，不引入生产共享态参数、不改函数签名与三处调用点。
        std::sync::Arc::new(crate::shared_store::LocalStore::new(db.clone())),
    );
    let msl_retention = config.sys_log.msg_send_log_retention_days();
    match msg_service.clean_send_logs_expired(msl_retention).await {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理消息发送记录 {} 条（保留 {} 天）",
                affected,
                msl_retention
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理消息发送记录失败: {}", e);
            failures.push(format!("消息发送记录: {e}"));
        }
    }

    // b398：web_hook_log——推送记录此前无自动保留期清理（只有管理端手动"清空"），
    // 每次出站投递一行 + 失败重试再一行，活跃租户长期运行无限增长（b397 横向检索
    // 漏判的同类缺口：当时只枚举了 oper/logininfor/frontendError/audit_change/
    // msg_send_log/job_log 六面）。与 msg_send_log 同族（投递结果日志，价值半衰期
    // 短）独立一档默认 30 天（[sys_log].web_hook_log_retention_days = 改造前服务内
    // 遮蔽常量的语义等价；该常量已删，手动"清空"保留段同读本键）。无防篡改链，
    // 直调 repository（谓词与 clean_retention_and_all 的保留段共用同一自由函数）。
    let web_hook_log_repo =
        crate::repository::sys_web_hook_log::SysWebHookLogRepository::new(db.clone());
    let whl_retention = config.sys_log.web_hook_log_retention_days();
    let cutoff = crate::common::datetime::cutoff_days_ago(whl_retention);
    match web_hook_log_repo.delete_older_than(cutoff, None).await {
        Ok(affected) => {
            tracing::info!(
                "cleanup_expired_logs: 清理推送记录 {} 条（保留 {} 天）",
                affected,
                whl_retention
            );
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理推送记录失败: {}", e);
            failures.push(format!("推送记录: {e}"));
        }
    }

    // b405：AI 历史窗口的存量收敛（b404 写入路径裁剪的补充通道）。
    //
    // 写入后裁剪（save_history）只在该用户下次写入时生效——不再写入的用户
    // （离职/停用）存量永不清理，窗口上限对它们是空头支票。每日清理轮按
    // GROUP BY 找超窗组、逐组复用同一裁剪实现（ai::service 单源）。组数帽
    // 500 防单轮拖爆（清理轮整体有 600s 超时），超出的组下轮继续渐进收敛；
    // `[ai].history_max_per_user = 0`（窗口禁用）时整类跳过——与管理端"保留
    // 无限历史"的意图一致，不记失败。
    let ai_max = config.ai.history_max_per_user;
    if ai_max > 0 {
        match crate::ai::service::trim_all_history_windows(&db, ai_max, 500).await {
            Ok((groups, deleted)) => {
                tracing::info!(
                    "cleanup_expired_logs: AI 历史窗口收敛 {} 组、删除 {} 条（每用户保留 {} 条）",
                    groups,
                    deleted,
                    ai_max
                );
            }
            Err(e) => {
                tracing::error!("cleanup_expired_logs: AI 历史窗口收敛失败: {}", e);
                failures.push(format!("AI 历史: {e}"));
            }
        }
    } else {
        tracing::info!(
            "cleanup_expired_logs: AI 历史窗口收敛已禁用（[ai].history_max_per_user = 0，窗口关闭）"
        );
    }

    // b407：录制回放执行记录保留期清理（run + 关联任务行，第十一类子清理）。
    //
    // `sys_op_recording_run` 每次回放一行（含逐步骤 detail_json，单行上界数百 KB）、
    // `sys_task` 每次任务一行——两者此前**都没有任何运行期清理通道**（只有管理端
    // 逐条删除），高频回放一年数十万行无限增长（b397 调度日志 / b398 推送记录 /
    // b404 AI 历史 / b405 存量收敛的同族延续）。口径跟随 job_log 先例：运维观测
    // 数据价值半衰期一致，复用 `[sys_log].retention_days`；无防篡改链直接删。
    // task 侧只清终态行（pending/running 可能还在跑，清理轮无权断言其结局——
    // replay 域孤儿 running 由 b177 周期回收器先落成 failed；其余类型的孤儿由 b418 的
    // 通用回收器 `SysTaskService::reconcile_stale_open_tasks` 落成 failed，下一轮自然可清）。
    // run 按 started_at、task 按 create_time（可空列，NULL 恒不匹配 lt = 保守不删）。
    let rec_run_repo = crate::repository::op_recording::OpRecordingRepository::new(db.clone());
    let task_repo = crate::repository::sys_task::SysTaskRepository::new(db.clone());
    let cutoff = crate::common::datetime::cutoff_days_ago(retention_days);
    // b632/b636：异步导出/导入文件随任务行保留期一起清理（删行前先删存储对象）。
    // 存储后端在清理轮由 `storage_for_archive` 按同一套存储配置构造；None 时跳过
    // （不阻断既有任务行清理，只记录在失败摘要由运维排查存储配置）。
    if let Some(storage) = archive_storage.as_ref() {
        let cleanup_targets = [
            (
                crate::service::async_export_service::ASYNC_EXPORT_TASK_TYPE,
                "异步导出产物",
            ),
            (
                crate::service::async_import_service::ASYNC_IMPORT_TASK_TYPE,
                "异步导入文件",
            ),
        ];
        for (task_type, label) in cleanup_targets {
            match task_repo
                .find_finished_by_type_before(task_type, cutoff)
                .await
            {
                Ok(tasks) => {
                    for t in &tasks {
                        if task_type == crate::service::async_export_service::ASYNC_EXPORT_TASK_TYPE
                        {
                            crate::service::async_export_service::delete_job_files_with_storage(
                                storage.as_ref(),
                                t.task_id,
                                t.tenant_id,
                            )
                            .await;
                        } else {
                            crate::service::async_import_service::delete_job_files_with_storage(
                                storage.as_ref(),
                                t.task_id,
                                t.tenant_id,
                            )
                            .await;
                        }
                    }
                    if !tasks.is_empty() {
                        tracing::info!(
                            "cleanup_expired_logs: 清理{} {} 个（保留 {} 天）",
                            label,
                            tasks.len(),
                            retention_days
                        );
                    }
                }
                Err(e) => {
                    // 标签字面量保留在此处（而非只从循环变量拼出）：形状锁按源码点名
                    // "异步导出产物: "，动态 label 会让锁看不见失败类别；异步导入同臂登记。
                    let tag = if task_type
                        == crate::service::async_export_service::ASYNC_EXPORT_TASK_TYPE
                    {
                        "异步导出产物: "
                    } else {
                        "异步导入文件: "
                    };
                    tracing::error!("cleanup_expired_logs: 查询待清理{}失败: {}", label, e);
                    failures.push(format!("{tag}{e}"));
                }
            }
        }
    }
    let run_del = rec_run_repo.delete_runs_older_than(cutoff, None).await;
    let task_del = task_repo.delete_finished_older_than(cutoff, None).await;
    match (run_del, task_del) {
        (Ok(runs), Ok(tasks)) => {
            tracing::info!(
                "cleanup_expired_logs: 清理录制回放记录 {} 条 + 终态任务行 {} 条（保留 {} 天）",
                runs.rows_affected,
                tasks.rows_affected,
                retention_days
            );
        }
        (Err(e), _) => {
            tracing::error!("cleanup_expired_logs: 清理录制回放记录失败: {}", e);
            failures.push(format!("录制回放记录: {e}"));
        }
        (_, Err(e)) => {
            tracing::error!("cleanup_expired_logs: 清理终态任务行失败: {}", e);
            failures.push(format!("终态任务行: {e}"));
        }
    }

    // 按日轮转日志**文件**（app.log.YYYY-MM-DD）按保留期清理（b384 第六类）。
    //
    // 背景：tracing_appender::rolling::daily 只新建不删除，logs/ 目录此前
    // 无限堆积（同族先例：整库备份曾堆积 130+ 份/15GB+ 后才补轮转清理）。
    // 判据与防穿越白名单单源在 common::log_file（与 monitor_log_handler
    // 共用同一份格式判据）；retention_days=0 = 管理员显式禁用（不记失败）。
    // 日期口径：文件名日期是 UTC（tracing_appender 内部用 UTC），today 取
    // Utc::now().date_naive() 同源。
    // b387：同步 FS（read_dir/remove_file 遍历目录）**必须丢进 blocking 池**
    // ——清理体每天最多跑一次看似无害，但目录条目多时（外置日志目录混入
    // 其它文件）read_dir 会阻塞 Tokio worker（rust_hygiene_scan
    // fs_outside_blocking 判据点名；与 :826 chunk_cleanup 同模式）。
    let log_dir = config.log.file_path.clone();
    let retention = config.log.file_retention_days;
    let today = chrono::Utc::now().date_naive();
    let cleanup_result = tokio::task::spawn_blocking(move || {
        crate::common::log_file::cleanup_expired_log_files(&log_dir, retention, today)
    })
    .await
    .unwrap_or_else(|e| Err(format!("日志文件清理任务 panic: {e}")));
    match cleanup_result {
        Ok(None) => {
            tracing::info!(
                "cleanup_expired_logs: 日志文件清理已禁用（[log].file_retention_days = 0）"
            );
        }
        Ok(Some(stats)) => {
            tracing::info!(
                "cleanup_expired_logs: 清理轮转日志文件 {} 个（保留期内 {} 个，白名单外跳过 {} 个，删除失败 {} 个；保留 {} 天）",
                stats.removed,
                stats.kept,
                stats.skipped,
                stats.failed,
                config.log.file_retention_days
            );
            // 单文件删除失败（权限/占用）不整轮置败：文件清理可下轮重试，
            // 且与五类 DB 清理的"Err 臂必须登记"语义不同——这里 Err 只留给
            // 目录级 I/O 失败。
            if stats.failed > 0 {
                failures.push(format!(
                    "日志文件: {} 个文件删除失败（下轮重试）",
                    stats.failed
                ));
            }
        }
        Err(e) => {
            tracing::error!("cleanup_expired_logs: 清理日志文件失败: {}", e);
            failures.push(format!("日志文件: {e}"));
        }
    }

    // sys_shared_kv：过期键清扫不在此任务内（b191 收口 N-189-A）。
    //
    // 批五十四曾在此计算 `let _now_ms = ...` 打算物理清扫，但该语句从未接线——
    // 一个计算后即丢弃的死变量，却让本任务Doc声称覆盖"过期共享键"。真正的清扫
    // 自批八十五起由 `shared_store::gc::spawn_shared_store_gc`（main.rs 常驻任务，
    // 每间隔执行 `cleanup_expired_shared_rows`，三方言 DELETE + 与读路径同口径）承担；
    // redis 档 TTL 由 Redis 天然过期、本表零写入。故此处删去死代码与虚假能力声明。
    // b384 增补第六类（轮转日志文件）后，本任务折叠六类 failures：
    // oper_log/logininfor/frontend_error/audit_change/msg_send_log/日志文件。

    retention_outcome(&failures).map_err(std::convert::Into::into)
}

fn register_builtin_tasks(
    db: DatabaseConnection,
    config: Arc<Settings>,
    archive_storage: Option<Arc<dyn crate::storage::StorageBackend>>,
    store: Arc<dyn crate::shared_store::SharedStore>,
) {
    // 手动触发入口即下方既有 registry 项 "cleanup_expired_logs"（b54 建立的
    // invoke_target 注册，管理页「执行一次」可达）——批五十九经其清理体抽取
    // （run_cleanup_expired_logs）获得全部七类清理能力，无需重复注册。
    //
    // **档位口径（b144）**：`invoke_target` 是查表调用，所以"租户能填哪个 target"
    // 就是"租户能跑哪段代码"。默认档 `PlatformOnly` 覆盖 `cleanup_expired_logs`
    // （跨租户删日志 + 推进平台标记）与 `alertEvalTask.run`（逐租户评估规则并派发
    // 通知，且共用 `alert:evaluate` 资源闸）；三个 `demoTask.*` 是纯日志、不改任何
    // 状态，故显式登记为 `TenantNeutral`——否则"示例任务"这一既有能力对租户直接消失
    // （项目定位：不得把能力整块砍掉），而它们砍不掉的那一半是跨租户写路径。

    // demoTask.demoNoParams — 无参数示例任务
    // 演示调度器最简调用形式：无参数、返回成功消息
    registry::register_tenant_neutral_task(
        "demoTask.demoNoParams",
        Arc::new(|| {
            Box::pin(async {
                tracing::info!("demoTask.demoNoParams 示例任务触发（无参数）");
                Ok(crate::tr!("msg.scheduler.demoNoParams_success"))
            })
        }),
    );

    // demoTask.demoParams('demo') — 带参数示例任务
    // 演示带字符串参数的任务调用形式
    registry::register_tenant_neutral_task(
        "demoTask.demoParams('demo')",
        Arc::new(|| {
            Box::pin(async {
                tracing::info!("demoTask.demoParams('demo') 示例任务触发（带字符串参数）");
                Ok(
                    "demoParams 示例任务执行成功，参数: demo（无业务逻辑，仅演示参数传递）"
                        .to_string(),
                )
            })
        }),
    );

    // demoTask.demoMultipleParams('stepby', true, 2000L, 316.5F, 100) — 多参数示例任务
    // 演示多类型参数（字符串/布尔/长整型/浮点/整型）的任务调用形式
    registry::register_tenant_neutral_task(
        "demoTask.demoMultipleParams('stepby', true, 2000L, 316.5F, 100)",
        Arc::new(|| {
            Box::pin(async {
                tracing::info!("demoTask.demoMultipleParams 示例任务触发（多类型参数）");
                Ok(
                    "demoMultipleParams 示例任务执行成功（无业务逻辑，仅演示多参数传递）"
                        .to_string(),
                )
            })
        }),
    );

    // cleanup_expired_logs — 保留期清理任务（P0-R81-019；批五十九统一清理体）
    // 清理超保留期的操作日志/登录日志/前端错误/变更留痕/发送记录五类
    // （过期共享键由 main.rs 常驻的 shared_store::gc 承担，不在此任务内，见 N-189-A）
    // （run_cleanup_expired_logs 统一清理体，与 03:00 cron 完全同源——
    //   历史版本此入口仅覆盖 oper_log/logininfor 两类，b56/b57 新增的五类清理
    //   在手动触发路径缺失，本替换为真实修复）。
    // 调度时间：每日凌晨 3:00（由 register_builtin_scheduled_jobs 中 cron "0 0 3 * * *" 控制）；
    // 手动触发：管理页「执行一次」经本 registry 项调用。
    let cleanup_db = db.clone();
    let cleanup_config = config.clone();
    let cleanup_archive = archive_storage.clone();
    let cleanup_store = store.clone();
    registry::register_task(
        "cleanup_expired_logs",
        Arc::new(move || {
            let db = cleanup_db.clone();
            let config = cleanup_config.clone();
            let archive_storage = cleanup_archive.clone();
            let store = cleanup_store.clone();
            Box::pin(async move {
                tracing::info!("任务 cleanup_expired_logs 调用：手动触发保留期清理");
                run_cleanup_expired_logs(db, &config, archive_storage, store).await
            })
        }),
    );

    tracing::info!("内置任务注册完成: {:?}", registry::list_registered_tasks());
}

// ==================== 单元测试 ====================
//
// 覆盖意图：
// - validate_cron / SchedulerError / ExecutingFlagGuard / JobLockGuard / register_builtin_tasks /
//   execute_inner 均为纯逻辑，不依赖外部 DB/Redis，逐分支覆盖。
// - 涉及分布式锁 / 任务日志写入的 execute_with_logging 与 JobScheduler 生命周期测试，
//   通过 LocalStore（与测试同库的 SQL 承载）实现，不依赖外部 Redis；
//   锁键使用 UUID 后缀避免跨测试运行残留。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::error::ServiceError;
    use crate::config::Settings;
    use crate::entity::sys_job::ActiveModel as SysJobActiveModel;
    use crate::repository::sys_job::SysJobRepository;
    use crate::repository::sys_job_log::SysJobLogRepository;
    use crate::service::IpLocationService;
    use crate::shared_store::LocalStore;
    use crate::utils::ip_location::IpLocator;
    use sea_orm::NotSet;

    /// 唯一化锁键（避免跨测试运行残留未过期锁导致抢占失败）
    fn unique_lock_key(base: &str) -> String {
        format!("{base}-{}", uuid::Uuid::new_v4())
    }

    /// 生产码视图（剔除本测试模块）：needle 若按全文匹配会被测试源码自己喂饱（AGENTS ㊴）。
    fn production_view() -> &'static str {
        let src = include_str!("mod.rs");
        let cut = src
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("测试模块边界必须存在");
        &src[..cut]
    }

    // ---- b348：cron 失配检测必须留在触发闭包里（多实例下 edit 只热更编辑实例）----

    /// 形状锁（可证伪）：add_job 的触发闭包必须包含「重读 cron 失配 ⇒ 跳过 + 经
    /// self_weak 重注册」三段。任何一段被拆掉（比如 b342 式重读后不再比对 cron），
    /// 多实例部署下 edit_job 只热更编辑实例，其他实例到点仍按**旧 cron 真实执行**
    /// （任务在用户已废弃的时刻跑、产生外部副作用）⇒ 本测试红。
    #[test]
    fn cron_mismatch_check_stays_in_fire_closure() {
        let sched = production_view();
        assert!(
            sched.contains("let reg_cron = cron_str.clone();"),
            "add_job 必须捕获注册时归一化 cron 快照（失配判定的基准）"
        );
        assert!(
            sched.contains("normalize_quartz_cron(fresh_raw_cron) != reg_cron"),
            "触发闭包必须在 b342 重读后比对 DB 当前 cron 与注册快照（失配即本注册过期）"
        );
        assert!(
            sched.contains("cron 失配自愈重注册失败"),
            "失配分支必须经 self_weak 重注册新 cron（自愈；仅跳过不重注册会让非编辑实例停在旧 cron 到重启）"
        );
        assert!(
            sched.contains("pub fn update_job_erased"),
            "自愈重注册必须走类型擦除边 update_job_erased（直接 await update_job 构成递归 future，Send 无法证明）"
        );
        assert!(
            sched.contains("sched.update_job_erased(&job).await"),
            "自愈必须复用 update_job 的失败回滚语义（先加新后摘旧）"
        );
        assert!(
            !sched.contains("let _ = sched.remove_job(job_id).await;"),
            "自愈不得忽略 remove_job 失败后继续 add（旧注册残留 + 记账覆盖 = 双注册）"
        );
    }

    // ---- b297：手动更新与定时任务必须共用同一把 update 锁 ----

    /// 形状锁（可证伪）：两条 `update_now` 调用路径必须共用
    /// `IP_LOCATION_UPDATE_LOCK_KEY` 单一常量。任何一处退回裸字面量或改用不同键，
    /// 都会让"手动+定时并发写同一 .tmp/.bak"重新失去互斥 ⇒ 本测试红。
    #[test]
    fn mmdb_update_lock_key_is_single_source_across_handler_and_scheduler() {
        let sched = production_view();
        assert!(
            sched.contains("crate::common::constants::IP_LOCATION_UPDATE_LOCK_KEY"),
            "scheduler 必须抢跨入口 update 锁常量（无条件，与 cluster_mode 解耦）"
        );
        assert!(
            sched.contains("update_lock.release().await"),
            "scheduler 必须在 update_now 完成后释放 update 锁（RAII 之外显式释放）"
        );

        let handler = crate::common::prod_scan::prod_file(
            "src/handler/ip_location_handler.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert!(
            handler.contains("crate::common::constants::IP_LOCATION_UPDATE_LOCK_KEY"),
            "handler 必须用同一把 update 锁常量，不得用裸字面量（两处漂移即无互斥）"
        );
        assert!(
            !handler.contains("\"ip_location:update:lock\""),
            "handler 不得再出现裸锁键字面量（必须走单一常量）"
        );
    }

    // ---- b332：保留期运行锁必须用原子 CAS（陈旧持锁者不得删后继者锁）----

    /// 形状守卫（可证伪）：retention 锁的获取/释放必须走 `lock_acquire`/`lock_release`
    /// 原子 CAS 原语。旧实现 `set_nx_ex(owner)` + `get` 比对 + `del` 是非原子
    /// check-then-act——TTL 过期后 B 抢占、A 在 get/del 窗口仍会删掉 B 的锁（b325 同族）。
    /// 生产视图剔除测试模块，避免测试里的负控字面量自喂饱（AGENTS ㊴）。
    #[test]
    fn retention_run_lock_uses_atomic_cas_not_check_then_delete() {
        let sched = production_view();
        assert!(
            sched.contains("lock_acquire(RETENTION_RUN_LOCK_KEY"),
            "retention 锁获取必须走 lock_acquire（UUID fencing token），不得裸 set_nx_ex"
        );
        assert!(
            sched.contains("lock_release(&lock_handle)"),
            "retention 锁释放必须走 lock_release CAS（token 匹配才删）"
        );
        // 负控：函数体里不得再有"get 比对 owner + 裸 del"的非原子释放。
        // needle 用 concat! 拼出，避免测试自身字面量喂饱断言（AGENTS ㊴/b280 教训）。
        let get_owner = concat!("store.", "get(RETENTION_RUN_LOCK_KEY)");
        let bare_del = concat!("store.", "del(&[RETENTION_RUN_LOCK_KEY");
        assert!(
            !sched.contains(get_owner),
            "retention 释放不得再 get 比对 owner（非原子 check-then-act 会误删后继锁）"
        );
        assert!(
            !sched.contains(bare_del),
            "retention 释放不得再裸 del 锁键（必须 token 匹配的 CAS）"
        );
        // 变异实证夹具：把 CAS 释放摘掉后判据必须能识别（证明非恒真锁）。
        let regressed = sched.replace("lock_release(&lock_handle)", "let _ = &lock_handle");
        assert!(
            !regressed.contains("lock_release(&lock_handle)"),
            "夹具：摘掉 CAS 释放后判据必须判否"
        );
    }

    // ---- b187：保留期清理失败传播（消除"Err 洗成 Ok"fail-open）----

    /// 结局折叠的双向证伪：空失败 ⇒ Ok；任一失败 ⇒ Err 且逐条点名、不吞。
    #[test]
    fn retention_outcome_folds_failures_and_never_washes_them_ok() {
        assert!(retention_outcome(&[]).is_ok(), "无失败必须 Ok");
        let one = vec!["操作日志: db down".to_string()];
        let err = retention_outcome(&one).expect_err("有失败必须 Err，不得折叠成 Ok");
        assert!(err.contains("1 类清理失败"), "失败类别数必须点名: {err}");
        assert!(err.contains("操作日志: db down"), "失败标签必须带出: {err}");
        assert!(err.contains("下次启动补跑"), "必须声明补跑语义: {err}");

        let many = vec![
            "操作日志: db down".to_string(),
            "登录日志: locked".to_string(),
            "前端错误/埋点: io".to_string(),
            "变更留痕: timeout".to_string(),
            "消息发送记录: disk full".to_string(),
        ];
        let err2 = retention_outcome(&many).expect_err("多类失败必须 Err");
        assert!(err2.contains("5 类清理失败"), "五类都要计数: {err2}");
        for label in &many {
            assert!(err2.contains(label), "每类失败标签都必须在结局里: {err2}");
        }
    }

    /// 形状锁：内层每类清理的 Err/失败臂都必须各自 push 到 failures，且末尾走 retention_outcome；
    /// 少一处 push（改回只打日志）或缺 outcome 调用 ⇒ 本测试红（防回归成恒 Ok）。
    /// 当前十二臂 = 九类 DB 清理（操作/登录/调度/前端埋点/变更留痕/消息发送/推送记录/
    /// AI 历史/录制回放 run+task）加上日志文件两条臂（目录级 I/O 失败 + 单文件删除失败
    /// 计数）：后两臂语义不同（整类失败 vs 可重试的部分失败），都必须登记。
    /// 录制回放臂占 2 处 push：run 与 task 是两个独立删除器，可各自失败、各自登记。
    ///
    /// **b400 修正**：b397（调度日志）/ b398（推送记录）各加了一类子清理，本锁的计数与
    /// 文案没跟着改 ⇒ 自那两批起本测试恒红。这正是"新增一类清理必须同批改计数锁"的
    /// 反例，计数与清单同批维护。**b405 延续**：AI 历史窗口收敛同批改 10。
    /// **b407 延续**：录制回放执行记录（run + 终态 task）同批改 12。
    /// **b420 延续**：备份产物保留（租户数据包超量收敛）同批改 13。它与其它臂有一个
    /// 结构区别——**排在 `retention_mode=keep` 早退之前**（keep 只管日志，不该连带关掉
    /// 备份产物收敛），所以它的 push 在"日志清理"那一段之外；数量锁仍按同一函数体计数。
    #[test]
    fn cleanup_inner_every_err_arm_records_failure_and_folds_outcome() {
        let pv = production_view();
        let inner = pv
            .find("async fn cleanup_expired_logs_inner(")
            .expect("内层清理函数必须存在");
        let tail = pv
            .find("fn register_builtin_tasks(")
            .expect("内层清理函数边界必须存在");
        let body = &pv[inner..tail];
        let push_count = body.matches("failures.push(").count();
        assert_eq!(
            push_count, 15,
            "十五臂登记：九类 DB 清理（oper_log/logininfor/job_log/frontend_error/audit_change/msg_send/web_hook_log/ai_history/replay_run_task）各 1-2 处（replay 臂 run 与 task 可独立失败故 2 处）+ 日志文件 2 处（目录级 + 文件级）+ 备份产物保留 1 处（b420，排在 keep 早退之前）+ 回收站软删行保留 1 处（b434，同样排在 keep 早退之前）+ 异步导出产物 1 处（b632，排在删任务行之前），实际 {push_count} 处"
        );
        // b632：第 15 臂（异步大导出产物随任务行保留期清理）必须登记失败标签，
        // 且查询/删除发生在 `delete_finished_older_than` 之前（先删文件再删行，否则
        // 行删掉后再也找不到 task_id，产物成永久孤儿）。
        assert!(
            body.contains("异步导出产物: "),
            "异步导出产物清理失败必须登记失败标签（否则部分文件清不掉会被洗成'本轮全成功'）"
        );
        // b636：异步导入文件与异步导出共用同一保留期清理臂（仍计 1 处 push，不改变臂数），
        // 其失败标签同样必须留在源码里，否则导入原件/报告清不掉会被洗成“本轮全成功”。
        assert!(
            body.contains("异步导入文件: "),
            "异步导入文件清理失败必须登记失败标签（否则部分文件清不掉会被洗成'本轮全成功'）"
        );
        let export_cleanup_at = body
            .find("find_finished_by_type_before(")
            .expect("异步导出产物清理臂必须存在");
        let task_delete_at = body
            .find("delete_finished_older_than(cutoff, None)")
            .expect("终态任务行删除器必须存在");
        assert!(
            export_cleanup_at < task_delete_at,
            "异步导出产物清理必须排在终态任务行删除之前（先删文件再删行，否则无法按 task_id 找回产物）"
        );
        // b420：第 13 臂必须真的是"备份产物保留"，不能被换成别的臂来凑数
        assert!(
            body.contains("租户数据包保留"),
            "备份产物保留臂必须登记失败标签（否则收敛失败会被洗成'本轮全成功'）"
        );
        // b434：第 14 臂（回收站软删行到期彻底删除）的三条硬约束：
        // ① 必须真的接线（判据字面量比本函数任何生产注释更具体，防自吞）；
        // ② 必须调单源实现 `recycle_service::auto_purge`（内联一份 DELETE = 与手动彻底删除
        //    漂移成两套判据，级联/租户/时间条件三处都会分叉）；
        // ③ 必须排在 `retention_mode=keep` 早退**之前**（keep 只管日志；写在它之后等于
        //    为合规留日志的部署把回收站永久冻结，而开关仍显示已开启）。
        assert!(
            body.contains("crate::service::recycle_service::auto_purge("),
            "回收站自动清理必须复用 recycle_service::auto_purge 单源实现"
        );
        assert!(
            body.contains("回收站软删行保留: "),
            "回收站自动清理失败必须登记失败标签（否则部分表删不掉会被洗成'本轮全成功'）"
        );
        let purge_at = body
            .find("crate::service::recycle_service::auto_purge(")
            .expect("回收站自动清理臂必须存在");
        let keep_at = body
            .find("if mode == crate::config::settings::LogRetentionMode::Keep {")
            .expect("keep 早退分支必须存在");
        assert!(
            purge_at < keep_at,
            "回收站自动清理必须排在 retention_mode=keep 早退之前（否则 keep 档会把回收站保留期一起冻结）"
        );
        // b407：录制回放执行记录清理必须在清理轮内复用 [sys_log].retention_days（同族口径，
        // 挪走/换键 = 保留期口径分裂），且 run 与 task 两个删除器都被接线（少一个 = 无限增长漏网）
        assert!(
            body.contains("delete_runs_older_than(cutoff, None)")
                && body.contains("delete_finished_older_than(cutoff, None)"),
            "录制回放 run 与终态 task 两个删除器都必须接线（只删一个 = 另一张表继续无限增长）"
        );
        assert!(
            body.contains("cutoff_days_ago(retention_days)"),
            "回放记录保留期必须读 [sys_log].retention_days（同族口径与 job_log 一致）"
        );
        // b405：AI 历史收敛必须在清理轮内且读同一个配置键（挪走/换键 = 窗口口径分裂）
        assert!(
            body.contains("trim_all_history_windows(&db, ai_max, 500)"),
            "AI 历史窗口收敛必须经 ai::service 单源函数（内联 SQL = 双份漂移）"
        );
        assert!(
            body.contains("config.ai.history_max_per_user"),
            "AI 历史收敛必须读 [ai].history_max_per_user（窗口口径与写入路径同源）"
        );
        assert!(
            body.contains("retention_outcome(&failures)"),
            "内层末尾必须经 retention_outcome 折叠结局（改回恒 Ok 会让补跑/metric 成死代码）"
        );
        // b387：第六类（日志文件）的同步 FS 清理体必须经 spawn_blocking 调用
        // （rust_hygiene_scan 的 fs_outside_blocking 判据是**定义级**——同步 fn
        // 内的 read_dir/remove_file 恒命中，调用方是否包 blocking 池它看不见，
        // 由本断言钉住；移除包装 = Tokio worker 被目录遍历阻塞 = 豁免理由失真）。
        assert!(
            body.contains("tokio::task::spawn_blocking")
                && body.contains("cleanup_expired_log_files"),
            "第六类日志文件清理必须经 blocking 池调用（调用方契约由豁免表理由声明，本断言钉实现——判据字面量必须比本函数任何生产注释更具体，防自吞）"
        );
        // b285：外层两条结局必须传白名单接受的 status（"0"/"1"，与 sys_job_log 同口径）。
        // 旧形状锁只查 `"failed"` 字面量存在——传 "failed"/"success" 时字面量在、但
        // record_job_execution 的白名单会静默丢弃 ⇒ 结局指标恒缺、锁却绿（假绿）。
        // 现在逐字钉住 "0"/"1"，并禁这两个调用点出现白名单外状态，退化即红。
        assert!(
            pv.contains("record_job_execution(\n                \"cleanup_expired_logs\",\n                \"0\","),
            "Ok 结局必须传 status=\"0\"（sys_job_log 同口径），传 \"success\" 会被白名单丢弃"
        );
        assert!(
            pv.contains("record_job_execution(\n                \"cleanup_expired_logs\",\n                \"1\","),
            "Err 结局必须传 status=\"1\"，传 \"failed\" 会被白名单丢弃（b187 fail-open 观测复辟）"
        );
        let cleanup_region = &pv[inner..];
        let call_head =
            "record_job_execution(\n                \"cleanup_expired_logs\",\n                \"";
        for bad in ["success", "failed"] {
            assert!(
                !cleanup_region.contains(&format!("{call_head}{bad}\"")),
                "cleanup 结局不得传白名单外状态 {bad:?}：会被 record_job_execution 静默丢弃"
            );
        }
    }

    /// 形状锁（P-1，b273）：login_anomaly 告警创建失败必须回收去重键。
    ///
    /// 行为在调度闭包里（无 DB 夹具可直测），按 b187 形状锁先例钉生产码：`Err` 臂
    /// 必须对 `login_anomaly:{ip}` 调 `store.del`——改回"只打日志不回收"会让该 IP 的
    /// 撞库告警在 TTL 窗口内被去重分支吞掉、TTL 过期后失败登录滑出统计窗口 ⇒ 永久
    /// 漏报。同时钉住内核的三条既有语义：SETNX 去重、存储故障 fail-open、去重命中跳过
    /// （提取内核不得丢分支），以及闭包循环必须走内核（不得内联展开回旧形状）。
    #[test]
    fn login_anomaly_notice_err_arm_reclaims_dedup_key() {
        let pv = production_view();
        let start = pv
            .find("async fn alert_login_anomaly_for_ip(")
            .expect("可测内核必须存在（不得内联回闭包）");
        let rest = &pv[start..];
        let end = rest
            .find("\n/// ")
            .expect("内核函数体边界必须存在（下一个 doc 项）");
        let body = rest[..end].split_whitespace().collect::<Vec<_>>().join(" ");

        assert!(
            body.contains("store.del(std::slice::from_ref(&dedup_key))"),
            "notice Err 臂必须回收去重键（P-1）：实际: {}",
            &body[..body.len().min(600)]
        );
        assert!(
            body.contains("set_nx_ex(&dedup_key"),
            "去重 SETNX 分支必须仍在"
        );
        assert!(
            body.contains("仍创建告警"),
            "存储故障 fail-open 分支必须仍在（宁可重复也不漏报）"
        );
        assert!(body.contains("return false;"), "去重命中跳过分支必须仍在");
        // 调用面：闭包循环必须经内核（内联展开即丢形状锁保护面）
        assert!(
            pv.contains("alert_login_anomaly_for_ip(\n                            store.as_ref(),"),
            "闭包循环必须调用可测内核"
        );
        // 回收失败不得吞（留痕钉住）：del 的 Err 臂必须有日志
        assert!(
            body.contains("回收去重键失败"),
            "del 失败必须留痕（TTL 兜底语义要说清）"
        );
    }

    /// 纯函数：从「构造函数名 → 函数体」的映射里取 `build(..., <bool>)` 的委派值。
    /// 返回 `None` 表示该函数里没有唯一的委派点（缺失或出现多次都算坏了）。
    fn delegated_flag(src: &str, fn_name: &str) -> Option<bool> {
        let start = src.find(&format!("pub async fn {fn_name}("))?;
        let body_rest = &src[start..];
        // 函数体边界：下一个 `pub async fn` / `async fn` / `fn ` 顶格声明
        let end = [
            "\n    pub async fn ",
            "\n    pub fn ",
            "\n    async fn ",
            "\n    fn ",
        ]
        .iter()
        .filter_map(|pat| body_rest[1..].find(pat).map(|i| i + 1))
        .min()
        .unwrap_or(body_rest.len());
        let body = &body_rest[..end];
        let mut hits = Vec::new();
        let needle = "Self::build(";
        let mut idx = 0;
        while let Some(pos) = body[idx..].find(needle) {
            let abs = idx + pos;
            let tail = &body[abs..];
            // 括号配平取完整实参表：实参里可能有 `Arc::new(WsHub::default())`
            // 这类自带 `)` 的表达式，取第一个 `)` 会把调用截断成「非字面量」。
            let mut depth = 0usize;
            let mut close = None;
            for (i, ch) in tail.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close = close?;
            // rustfmt 多行调用会在末参后留尾逗号：先去掉尾部空白与尾逗号再取末参。
            let args = tail[needle.len()..close]
                .trim_end()
                .trim_end_matches(',')
                .trim_end();
            // 末位顶层实参必须恰为字面量 `true` / `false`（不靠字符串后缀猜）。
            let mut arg_depth = 0usize;
            let mut last_start = 0usize;
            for (i, ch) in args.char_indices() {
                match ch {
                    '(' | '{' | '[' => arg_depth += 1,
                    ')' | '}' | ']' => arg_depth = arg_depth.saturating_sub(1),
                    ',' if arg_depth == 0 => last_start = i + 1,
                    _ => {}
                }
            }
            let flag = match args[last_start..].trim() {
                "true" => true,
                "false" => false,
                _ => return None, // 委派值不是字面量布尔 ⇒ 判据输入坏了，不猜
            };
            hits.push(flag);
            idx = abs + needle.len();
        }
        if hits.len() == 1 { Some(hits[0]) } else { None }
    }

    /// 两条入口的委派值必须是**字面量**且方向相反：生产 `new` ⇒ true，harness 专用 ⇒ false。
    /// 这条锁钉的是"生产路径没被顺手改成不注册 cron"以及"harness 没退回 `new`"两个方向。
    #[test]
    fn builtin_cron_registration_has_two_explicit_entry_points() {
        let src = production_view();
        assert_eq!(
            delegated_flag(src, "new"),
            Some(true),
            "生产路径 `JobScheduler::new` 必须委派 `Self::build(..., true)`（注册内置 cron）"
        );
        assert_eq!(
            delegated_flag(src, "new_without_builtin_crons"),
            Some(false),
            "harness 入口必须委派 `Self::build(..., false)`（不注册内置 cron）"
        );
        // b679：共享 WsHub 的生产入口同样必须注册内置 cron（调度器后台任务要推送站内信）
        assert_eq!(
            delegated_flag(src, "new_with_ws_hub"),
            Some(true),
            "共享 WsHub 入口必须委派 `Self::build(..., true)`（注册内置 cron）"
        );
        // 反脆弱：判据自己必须能对坏形状返回 None（否则"恒 Some(true)"也能过）
        assert_eq!(
            delegated_flag("pub async fn new(   ) { Self::build(a, b, c, d) }", "new"),
            None,
            "非字面量委派值必须判坏（不得猜）"
        );
        assert_eq!(
            delegated_flag(
                "pub async fn new() { Self::build(a, true); Self::build(a, false) }",
                "new"
            ),
            None,
            "一个函数里出现两个委派点必须判坏"
        );
        // 采集面自证：生产视图里真的有三处 `Self::build(`（不是扫了个空文件）
        assert_eq!(
            src.matches("Self::build(").count(),
            3,
            "生产视图必须恰有三条委派点（new / new_without_builtin_crons / new_with_ws_hub）"
        );
    }

    /// 纯函数：取 `pub async fn NAME(` 的函数体（以下一个顶格方法声明为界）。
    /// 取不到返回 `None` ⇒ 调用方必须响亮失败，不得把「函数不见了」读成「形状合规」。
    fn fn_body<'a>(src: &'a str, name: &str) -> Option<&'a str> {
        let start = src.find(&format!("pub async fn {name}("))?;
        let rest = &src[start..];
        let end = [
            "\n    pub async fn ",
            "\n    pub fn ",
            "\n    async fn ",
            "\n    fn ",
        ]
        .iter()
        .filter_map(|pat| rest[1..].find(pat).map(|i| i + 1))
        .min()
        .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    /// 空白归一：把函数体压成单空格序列，供形状锚点匹配（排版不参与判定）。
    fn flatten(body: &str) -> String {
        body.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// 从函数体里取 `load_from_db_with(job_repo, <flag>)` 的实参 flag（**按参数语义取**，
    /// 不是按 `", false"` 这段字节匹配）。
    ///
    /// 取不到唯一字面量 ⇒ `None`：委派值写成变量、调用出现两次、或整段不见了，都属于
    /// 「判据的输入坏了」，必须与「形状合规」可区分（AGENTS 前言 ⑰ / 61(e)）。
    fn catch_up_flag(body: &str) -> Option<bool> {
        let flat = flatten(body);
        let needle = "load_from_db_with(";
        let mut hits = Vec::new();
        let mut idx = 0usize;
        while let Some(pos) = flat[idx..].find(needle) {
            let open = idx + pos + needle.len();
            let close = flat[open..].find(')')?;
            let args = &flat[open..open + close];
            let flag = args.split(',').next_back()?.trim();
            hits.push(match flag {
                "true" => true,
                "false" => false,
                _ => return None,
            });
            idx = open + close;
        }
        if hits.len() == 1 { Some(hits[0]) } else { None }
    }

    /// 重同步函数体的形状判据（纯函数，返回违规清单；空集 = 合规）。
    ///
    /// 匹配一律在**空白归一**后的文本上做：锚点若按原始字节匹配，`cargo fmt` 折一次行就会
    /// 让锁红在排版上而不是代码事实上（AGENTS 前言 ⑰ / 61(e) 同族）。
    fn reload_jobs_gaps(body: &str) -> Vec<String> {
        let flat = flatten(body);
        let mut gaps = Vec::new();

        // ① 只按 guid 逐条摘除。内置 cron（保留期清理 / 启动补跑 / 流程超时扫描）由
        // `register_builtin_tasks` 直接注册、**不在这张表里**，所以任何「清空调度器」的
        // 写法都会把它们一并带走——那不是重同步，是把内置任务删了。
        if !flat.contains("self.scheduler.remove(&guid)") {
            gaps.push(
                "必须逐个 guid 调用 self.scheduler.remove(&guid)（不得换成任何整体清理）"
                    .to_string(),
            );
        }
        for banned in ["shutdown", "remove_all", "clear_all"] {
            if flat.contains(banned) {
                gaps.push(format!(
                    "出现清空调度器的写法 {banned}：内置 cron 不在 running_jobs 里，会被一并带走"
                ));
            }
        }
        if flat.contains(".clear()") {
            gaps.push("出现 .clear()：映射整体清空会连并发的人工新增一起抹掉".to_string());
        }

        // ② 恢复不得补跑 misfire（那是「换了一个库」，不是「错过调度窗口」）。
        match catch_up_flag(body) {
            Some(false) => {}
            Some(true) => gaps.push(
                "重同步不得补跑 misfire：恢复链顺手执行任务等于把一个回档动作变成写动作\
                 （任务可能跨租、可能有外部投递副作用）"
                    .to_string(),
            ),
            None => gaps.push(
                "必须以唯一一次 load_from_db_with(job_repo, false) 收尾（缺失 / 出现多次 / \
                 委派值不是字面量都算判据输入坏了）"
                    .to_string(),
            ),
        }

        // ③ 摘除映射前必须按 guid 比对（先比对、后摘除）：期间管理页可能正在增删任务。
        match (
            flat.find("if running.get(&job_id) == Some(&guid)"),
            flat.find("running.remove(&job_id)"),
        ) {
            (Some(g), Some(r)) if g < r => {}
            _ => gaps.push(
                "摘除 running_jobs 前必须先按 guid 比对（无守卫的整体抹除会误清并发的人工新增）"
                    .to_string(),
            ),
        }
        // ③b b587：必须先成功摘除调度器注册，再清 running_jobs 记账——反过来会在
        // remove 失败时丢掉唯一能找到旧 guid 的线索（旧注册孤儿 + 重载后双注册）。
        match (
            flat.find("self.scheduler.remove(&guid)"),
            flat.find("running.remove(&job_id)"),
        ) {
            (Some(r), Some(m)) if r < m => {}
            _ => gaps.push(
                "必须先成功摘除调度器注册再清 running_jobs 记账（否则摘除失败会留下无人可见的旧注册）"
                    .to_string(),
            ),
        }

        // ④ 尽力而为：单条摘除失败就地留痕并继续，不得把一次恢复变成整体失败。
        if flat.contains("self.scheduler.remove(&guid).await?") {
            gaps.push(
                "摘除失败不得上抛：恢复因某条脏数据整体报「失败」会诱导运维再点一次恢复，\
                 而那才是不可逆动作"
                    .to_string(),
            );
        } else if !flat.contains("continue") {
            gaps.push("摘除失败必须 WARN 后继续处理其余任务（不得静默跳过整批）".to_string());
        }

        gaps
    }

    /// 备份恢复后的调度器重同步：四条形状约束都由生产函数体本身作证。
    ///
    /// 这一族成立的条件是「摘干净 + 装载新库里的一切 + 不动内置任务 + 不执行任务」；任何
    /// 一条被后来人「顺手优化」掉都会留下静默的行为分裂（管理页显示的和实际跑的不是同一个
    /// 东西），所以钉在码上而不是注释里（AGENTS ⑮：写了没接线=没写，注释同理）。
    #[test]
    fn reload_jobs_shape_lock_is_executed_and_falsifiable() {
        let src = production_view();
        let body = fn_body(src, "reload_jobs").expect("reload_jobs 必须在生产码里存在");
        // 采集面自证：函数体视图不得是空的或被截断（区间取歪时 gaps 会「恒绿」）。
        assert!(
            body.contains("load_from_db_with") && body.chars().count() > 400,
            "重同步函数体视图异常（区间没取到）：长度 {}",
            body.chars().count()
        );
        assert!(
            reload_jobs_gaps(body).is_empty(),
            "真实树必须 0 违规，实际：{:?}",
            reload_jobs_gaps(body)
        );

        // 对照组：启动装载仍必须补跑 misfire（不得被「统一」成 false——那会砍掉 misfire 策略）。
        let startup = fn_body(src, "load_from_db").expect("load_from_db 必须在生产码里存在");
        assert_eq!(
            catch_up_flag(startup),
            Some(true),
            "启动装载必须保持 catch_up_misfires=true"
        );
        // b587：装载必须经 update_job 安全替换残留旧注册，不得直接 add_job 覆盖记账。
        let loader = crate::common::prod_scan::fn_body(src, "async fn load_from_db_with(")
            .expect("load_from_db_with 必须在生产码里存在");
        assert!(
            loader.contains("self.update_job(&job).await"),
            "装载必须走 update_job（摘除失败保留旧记账时直接 add_job 会双注册）"
        );
        assert!(
            !loader.contains("self.add_job(&job).await"),
            "装载不得直接 add_job 覆盖 running_jobs 记账"
        );

        // 尺自身的反脆弱：委派值不是字面量 / 出现两次，都必须取不到而不是"猜一个"。
        assert_eq!(
            catch_up_flag("fn a() { self.load_from_db_with(job_repo, flag).await?; }"),
            None,
            "非字面量委派值必须判坏（不得猜）"
        );
        assert_eq!(
            catch_up_flag(
                "fn a() { self.load_from_db_with(job_repo, false).await?; x(); self.load_from_db_with(job_repo, false).await?; }"
            ),
            None,
            "同一个装载调用出现两次必须判坏（无法判定哪一次生效）"
        );
        assert_eq!(
            catch_up_flag("fn a() {}"),
            None,
            "没有装载调用必须判坏（不得读成合规）"
        );

        // 反证（合规不得误报）：排版差异不得改变结论——逗号后无空格仍须放行。
        let reformatted = body.replace(
            "load_from_db_with(job_repo, false)",
            "load_from_db_with(job_repo,false)",
        );
        assert!(
            reload_jobs_gaps(&reformatted).is_empty(),
            "空格/排版差异不得判成违规（判据不得红在 cargo fmt 上）：{:?}",
            reload_jobs_gaps(&reformatted)
        );

        // 正控一：把 guid 换成 job_id（「remove 也接受 job_id 啊」的直觉）⇒ 必须报「逐个 guid」。
        let guid_lost = reload_jobs_gaps(&body.replace(
            "self.scheduler.remove(&guid)",
            "self.scheduler.remove(job_id)",
        ));
        assert!(
            guid_lost.iter().any(|g| g.contains("逐个 guid")),
            "摘错对象必须点名「必须逐个 guid 摘除」，实际：{:?}",
            guid_lost
        );

        // 正控二：加一句「更彻底」的 shutdown ⇒ 必须点名内置 cron 被带走。
        let with_shutdown = body.replace(
            "if let Err(e) = self.scheduler.remove(&guid).await",
            "let _ = self.scheduler.shutdown(true).await; if let Err(e) = self.scheduler.remove(&guid).await",
        );
        let gaps = reload_jobs_gaps(&with_shutdown);
        assert!(
            gaps.iter().any(|g| g.contains("清空调度器")),
            "出现 shutdown 必须点名「内置 cron 会被一并带走」，实际：{:?}",
            gaps
        );

        // 正控三：恢复链改成补跑 misfire ⇒ 必须报「不得补跑」。
        let catch_up = body.replace(
            "load_from_db_with(job_repo, false)",
            "load_from_db_with(job_repo, true)",
        );
        assert!(catch_up != body, "变异锚点必须命中真实函数体");
        let gaps = reload_jobs_gaps(&catch_up);
        assert!(
            gaps.iter().any(|g| g.contains("不得补跑 misfire")),
            "恢复链改成补跑 misfire 必须报违规，实际：{:?}",
            gaps
        );
        // 反证：只改排版不改语义（无空格）不得被这一条判红——已由上面的 reformatted 断言覆盖，
        // 这里再单独确认尺本身认得它，否则"恒绿"与"认得出"在两处会漂。
        assert_eq!(catch_up_flag(&reformatted), Some(false));

        // 正控四：去掉按 guid 比对的守卫 ⇒ 必须报「先比对后摘除」。
        let no_cas = body.replace("if running.get(&job_id) == Some(&guid) {", "if true {");
        let gaps = reload_jobs_gaps(&no_cas);
        assert!(
            gaps.iter().any(|g| g.contains("按 guid 比对")),
            "缺少 guid 守卫必须报违规，实际：{:?}",
            gaps
        );

        // 正控五：把失败分支上抛 ⇒ 必须报「尽力而为」。
        let fail_fast = body.replace(
            "if let Err(e) = self.scheduler.remove(&guid).await",
            "self.scheduler.remove(&guid).await?; //",
        );
        assert!(
            fail_fast != body,
            "变异锚点必须命中真实函数体（否则这条正控是虚锁：AGENTS ㉖）"
        );
        let gaps = reload_jobs_gaps(&fail_fast);
        assert!(
            gaps.iter().any(|g| g.contains("不得上抛")),
            "摘除失败上抛必须报「尽力而为」违规，实际：{:?}",
            gaps
        );

        // 判据自身活性：空函数体不可能合规（否则「把实现整段删掉」也能过）。
        assert!(
            reload_jobs_gaps("").len() >= 4,
            "空体必须报满各条违规（不得返回空集），实际 {}",
            reload_jobs_gaps("").len()
        );
    }

    /// flow_timeout_scan 注册判定双开关 AND 回归（§5.24：关闭态语义此前无测试锁定）
    #[test]
    fn test_flow_scan_should_register() {
        // 默认组合：enabled=true + cron 非空 ⇒ 注册
        assert!(flow_scan_should_register(true, "0 */10 * * * *"));

        // 开关一：enabled=false ⇒ 不注册（即使 cron 非空）
        assert!(!flow_scan_should_register(false, "0 */10 * * * *"));

        // 开关二：cron 为空 / 纯空白 ⇒ 不注册（即使 enabled=true）
        assert!(!flow_scan_should_register(true, ""));
        assert!(!flow_scan_should_register(true, "   "));

        // 空白裁剪生效：cron 带首尾空白但仍含表达式 ⇒ 注册
        assert!(flow_scan_should_register(true, "  0 */10 * * * *  "));
    }

    /// 构造一个测试用 sys_job Model（concurrent='1'、misfire_policy='3'）
    fn job(id: i64, name: &str, cron: &str, invoke: &str) -> SysJobModel {
        SysJobModel {
            tenant_id: 0,
            job_id: id,
            job_name: name.to_string(),
            job_group: "DEFAULT".to_string(),
            invoke_target: invoke.to_string(),
            cron_expression: Some(cron.to_string()),
            misfire_policy: Some("3".to_string()),
            concurrent: Some("1".to_string()),
            status: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            del_flag: Some("0".to_string()),
        }
    }

    /// 加载配置（先注入合法 JWT 密钥，规避 validate_secrets 拒绝占位密钥）
    fn load_settings() -> Settings {
        unsafe {
            std::env::set_var(
                "JWT_SECRET",
                "a-very-long-jwt-secret-key-for-testing-32+chars",
            );
        }
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
        let path = format!("{}/config/config.toml", dir);
        Settings::from_file(&path).expect("加载 config/config.toml 失败（请确认文件存在）")
    }

    /// 构建完整 JobScheduler（LocalStore 承载，与测试 DB 同库）
    async fn build_scheduler() -> Option<Arc<JobScheduler>> {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let settings = Arc::new(load_settings());
        let ip_locator = Arc::new(IpLocator::new_with_xdb(
            &settings.ip_location.mmdb_path,
            &settings.ip_location.xdb_path,
            settings.ip_location.xdb_enabled,
        ));
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let ip_location_service = IpLocationService::new(
            db.clone(),
            store.clone(),
            settings.clone(),
            ip_locator.clone(),
        );
        let scheduler = Arc::new(
            JobScheduler::new(db.clone(), store, ip_location_service, settings)
                .await
                .unwrap(),
        );
        Some(scheduler)
    }

    // ---------- validate_cron ----------

    #[test]
    fn test_validate_cron_valid_6_field() {
        assert!(validate_cron("0 0 3 * * *", chrono_tz::UTC).is_ok());
        assert!(validate_cron("0 */5 * * * *", chrono_tz::UTC).is_ok());
        assert!(validate_cron("0 0 4 * * 2", chrono_tz::UTC).is_ok());
    }

    #[test]
    fn test_validate_cron_rejects_garbage() {
        assert!(matches!(
            validate_cron("", chrono_tz::UTC),
            Err(SchedulerError::InvalidCron(_))
        ));
        assert!(matches!(
            validate_cron("not-a-cron", chrono_tz::UTC),
            Err(SchedulerError::InvalidCron(_))
        ));
    }

    #[test]
    fn test_validate_cron_rejects_5_field() {
        // tokio-cron-scheduler 0.15 强制要求 6 字段（含秒），5 字段应被提前拒绝
        assert!(matches!(
            validate_cron("0 3 * * *", chrono_tz::UTC),
            Err(SchedulerError::InvalidCron(_))
        ));
    }

    #[test]
    fn test_validate_cron_accepts_quartz_seed_style() {
        // 种子任务 `sys_job` 的 `0/10 * * * * ?` 是 Quartz 风格：归一后必须能装载。
        // b81 实测：修复前 change_status 只改 DB，add_job 报 invalid step syntax，
        // 任务永远不会被调度（WARN "DB 已更新为运行，重启后生效" 是假承诺）。
        assert!(validate_cron("0/10 * * * * ?", chrono_tz::UTC).is_ok());
        assert!(validate_cron("0/15 * * * * ?", chrono_tz::UTC).is_ok());
        assert!(validate_cron("0/20 * * * * ?", chrono_tz::UTC).is_ok());
    }

    // ---------- SchedulerError ----------

    #[test]
    fn test_scheduler_error_display() {
        assert_eq!(
            SchedulerError::InvalidCron("bad".to_string()).to_string(),
            "invalid cron expression: bad"
        );
        assert_eq!(
            SchedulerError::SchedulerInternal("oops".to_string()).to_string(),
            "scheduler internal error: oops"
        );
    }

    #[test]
    fn test_scheduler_error_into_service_error() {
        let e: ServiceError = SchedulerError::InvalidCron("bad".to_string()).into();
        assert_eq!(e.code, 400);
        let e: ServiceError = SchedulerError::SchedulerInternal("oops".to_string()).into();
        assert_eq!(e.code, 500);
    }

    // ---------- ExecutingFlagGuard ----------

    #[test]
    fn test_executing_flag_guard_acquire_and_drop() {
        let flags = Arc::new(std::sync::Mutex::new(HashMap::new()));
        {
            let guard = ExecutingFlagGuard::try_acquire(flags.clone(), 1, true).unwrap();
            assert_eq!(flags.lock().unwrap().get(&1), Some(&true));
            // 并发禁止时再次获取返回 None
            assert!(ExecutingFlagGuard::try_acquire(flags.clone(), 1, true).is_none());
            drop(guard);
        }
        // Drop 应清除标记
        assert!(!flags.lock().unwrap().contains_key(&1));
    }

    #[test]
    fn test_executing_flag_guard_enforce_false_allows_reentry() {
        let flags = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let _g1 = ExecutingFlagGuard::try_acquire(flags.clone(), 7, true).unwrap();
        // concurrent != '1' 时允许覆盖执行（enforce_concurrent=false）
        assert!(ExecutingFlagGuard::try_acquire(flags.clone(), 7, false).is_some());
    }

    #[test]
    fn test_executing_flag_guard_disarm_is_idempotent() {
        let flags = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut guard = ExecutingFlagGuard::try_acquire(flags.clone(), 5, true).unwrap();
        guard.disarm();
        assert!(!flags.lock().unwrap().contains_key(&5));
        // 二次 disarm / drop 不应 panic 或重复清除
        guard.disarm();
        drop(guard);
        assert!(!flags.lock().unwrap().contains_key(&5));
    }

    // ---------- b73 保留期清理补跑判定 ----------

    /// 补跑判定的四角矩阵：无标记 / 垃圾标记 / 新鲜标记 / 过期标记。
    ///
    /// 可证伪性：把"缺失 ⇒ 需要补跑"改成 `false`（永不补跑）即红第一例——那正是本次要修的
    /// "错过 03:00 就整日无补偿"；把阈值比较方向写反即红后两例。
    #[test]
    fn retention_catchup_needed_matrix() {
        use chrono::{DateTime, TimeZone, Utc};
        let now: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 10, 17, 10, 0, 0).unwrap();

        // ① 无标记（全新库 / 标记 TTL 过期）⇒ 必须补跑
        assert!(
            retention_catchup_needed(None, now),
            "无标记必须判为需要补跑（否则首轮永不清理）"
        );
        // ② 标记不可解析（跨版本格式漂移 / 被手工写坏）⇒ 同样补跑，不得静默跳过
        assert!(
            retention_catchup_needed(Some("not-a-timestamp"), now),
            "垃圾标记必须判为需要补跑（fail-safe 偏向多跑一轮，删除幂等）"
        );
        // ③ 2 小时前刚成功 ⇒ 不补跑（避免清晨重启重复扫全表）
        let fresh = (now - chrono::Duration::hours(2)).to_rfc3339();
        assert!(
            !retention_catchup_needed(Some(&fresh), now),
            "新鲜标记不得触发补跑"
        );
        // ④ 超过阈值（25 小时）⇒ 补跑（这正是 dev 机连续错过两日 03:00 的真实形态）
        let stale = (now - chrono::Duration::hours(25)).to_rfc3339();
        assert!(
            retention_catchup_needed(Some(&stale), now),
            "超阈值标记必须触发补跑"
        );
        // ⑤ 阈值边界内一侧（19h）不补跑、外侧（21h）补跑——钳住 20h 这个取值本身
        let near_below = (now - chrono::Duration::hours(19)).to_rfc3339();
        let near_above = (now - chrono::Duration::hours(21)).to_rfc3339();
        assert!(!retention_catchup_needed(Some(&near_below), now));
        assert!(retention_catchup_needed(Some(&near_above), now));
    }

    /// 标记键与抢占键不得同名（同名会让"上次成功"写进抢占键、补跑判定永远读不到）。
    /// 阈值之间的结构不变式不在此重复断言——已由模块级 `const _: () = assert!(…)` 编译期钳住。
    #[test]
    fn retention_marker_and_claim_keys_are_distinct() {
        assert_ne!(
            RETENTION_LAST_RUN_KEY,
            format!("{RETENTION_LAST_RUN_KEY}:catchup_claim")
        );
    }

    // ---------- register_builtin_tasks ----------

    #[tokio::test]
    async fn test_register_builtin_tasks_registers_expected_targets() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let settings = Arc::new(
            Settings::from_file(&format!(
                "{}/config/config.toml",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("测试加载 config.toml 失败"),
        );
        let archive_storage: Option<Arc<dyn crate::storage::StorageBackend>> = None;
        // b73：手动触发路径与 cron 同源，需共享态（写"上次成功"标记）⇒ 用 LocalStore 承载
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(crate::shared_store::LocalStore::new(db.clone()));
        register_builtin_tasks(db, settings, archive_storage, store);
        let targets = registry::list_registered_tasks();
        for expected in [
            "demoTask.demoNoParams",
            "demoTask.demoParams('demo')",
            "demoTask.demoMultipleParams('stepby', true, 2000L, 316.5F, 100)",
            "cleanup_expired_logs",
        ] {
            assert!(
                targets.iter().any(|t| t == expected),
                "内置任务未注册: {expected}"
            );
        }
    }

    // ---------- execute_inner ----------

    #[tokio::test]
    async fn test_execute_inner_unknown_target_errors() {
        let err = execute_inner("unitTest.no.such.task", 0).await.unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn test_execute_inner_registered_task_returns_ok() {
        let target = "unitTest.scheduler.quick";
        registry::register_task(
            target,
            Arc::new(|| Box::pin(async { Ok("done-ok".to_string()) })),
        );
        // tid=0（平台）恒可触发，与档位无关
        let msg = execute_inner(target, 0).await.unwrap();
        assert_eq!(msg, "done-ok");
    }

    /// **租户不得触发平台专属任务**（b144 跨租户写路径的收口判据）。
    ///
    /// 三条各挡一种退化：① 档位闸生效；② TenantNeutral 仍对租户开放（能力没被砍）；
    /// ③ 未注册目标按默认档拒绝、且不得被"顺手当租户可用"。
    #[tokio::test]
    async fn tenant_jobs_cannot_trigger_platform_only_targets() {
        let denied_target = "unitTest.scheduler.platform-only";
        registry::register_task(
            denied_target,
            Arc::new(|| Box::pin(async { Ok("should-not-run".to_string()) })),
        );
        let err = execute_inner(denied_target, 7)
            .await
            .expect_err("租户任务触发平台专属目标必须被拒");
        assert!(
            err.to_string().contains(denied_target),
            "拒绝文案必须点名目标，否则运维无从判断是哪条任务：{err}"
        );
        assert!(
            !err.to_string().contains("should-not-run"),
            "任务函数一次都不得执行（拒绝必须发生在调用之前，不是执行之后把结果吞掉）"
        );

        let neutral_target = "unitTest.scheduler.tenant-neutral";
        registry::register_tenant_neutral_task(
            neutral_target,
            Arc::new(|| Box::pin(async { Ok("neutral-ok".to_string()) })),
        );
        assert_eq!(
            execute_inner(neutral_target, 7).await.unwrap(),
            "neutral-ok",
            "租户中性任务对租户必须照常可用（不得为了安全砍掉既有能力）"
        );

        // 未注册 ⇒ 无档位 ⇒ 一律按平台专属处理（fail-closed 方向）
        assert!(
            execute_inner("unitTest.never.registered", 7).await.is_err(),
            "未注册目标对租户不得放行"
        );
    }

    /// 真实内置任务的档位必须**由源码形状**证，而不是靠"某个测试先跑过注册"。
    ///
    /// 取源码形状锁而非运行时断言的理由：注册表是进程级全局，运行时断言的结论会由
    /// 测试执行顺序决定（AGENTS 测试门禁 ㉒"绿红由并行度决定"是禁止的形态）。
    /// 比较一律先折叠空白（`cargo fmt` 会折行，按字节比会红在排版上——㉑(e) 同源）。
    #[test]
    fn builtin_task_scopes_are_as_declared_in_source() {
        let flat = |s: &str| -> String { s.split_whitespace().collect::<Vec<_>>().join("") };
        let sched = flat(
            &crate::common::prod_scan::prod_file(
                "src/scheduler/mod.rs",
                &crate::common::prod_scan::Scan::default(),
            )
            .text(),
        );
        let neutral = [
            "demoTask.demoNoParams",
            "demoTask.demoParams('demo')",
            "demoTask.demoMultipleParams('stepby', true, 2000L, 316.5F, 100)",
        ];
        for target in neutral {
            // 两侧同尺：文件折叠过空白，needle 也必须折叠，否则带参数的目标名
            // （`demoMultipleParams('stepby', true, …)` 里有空格）永远匹配不上
            // ——这与 AGENTS ⑯(a)"匹配读全文、显示才截断"是同一族，只是这次错在
            // 归一侧的尺度上（本轮实测首跑就红在这一条）。
            let quoted = format!("\"{}\"", flat(target));
            assert!(
                sched.contains(&format!("registry::register_tenant_neutral_task({quoted}")),
                "{target} 必须以 TenantNeutral 注册：被划成平台专属等于对租户砍掉示例任务这项既有能力"
            );
        }
        let quoted = "\"cleanup_expired_logs\"";
        assert!(
            sched.contains(&format!("registry::register_task({quoted}")),
            "cleanup_expired_logs 必须走默认档（PlatformOnly）注册"
        );
        assert!(
            !sched.contains(&format!("registry::register_tenant_neutral_task({quoted}")),
            "cleanup_expired_logs 跨租户删日志并推进平台标记，绝不得被放宽成租户可触发"
        );
        // alertEvalTask.run 住在告警服务里，同一条默认档要求
        let alert = flat(
            &crate::common::prod_scan::prod_file(
                "src/service/sys_alert_service.rs",
                &crate::common::prod_scan::Scan::default(),
            )
            .text(),
        );
        assert!(
            alert.contains("registry::register_task(\"alertEvalTask.run\""),
            "告警评估任务必须走默认档（逐租户评估并派发通知）"
        );

        // 活性正控：缺陷形状（把 cleanup 改成租户中性）确实会被上面抓住
        let defective = flat(
            r#"registry::register_tenant_neutral_task(
                 "cleanup_expired_logs",
                 Arc::new(|| Box::pin(async { Ok(String::new()) })),
             );"#,
        );
        assert!(
            defective.contains("registry::register_tenant_neutral_task(\"cleanup_expired_logs\""),
            "正控自身失效"
        );
    }

    /// b412：内置任务的**空转轮次不得按 INFO 播报**（默认部署每分钟一轮 ⇒ 1440 行/天噪音）。
    ///
    /// 判据取「结局类型 + 级别分派」而不是文案：`AlertEvalOutcome::did_work()` 是级别唯一依据；
    /// `message().contains("跳过")` 这类写法改一句文案即失效（"文案即判据"）。
    /// 反向断言锁住旧形态（`Ok(summary) => tracing::info!`）——只改正向会让旧写法同时通过，
    /// 两者语义相反。变异实证：把分派改回无条件 info ⇒ 正向与反向同时红。
    #[test]
    fn builtin_alert_task_logs_idle_rounds_at_debug_only() {
        // 折叠空白但**保留一个空格**：断言里含中文文案（内部本来就有空格），
        // 用 join("") 会把它粘成 `内置任务alertEvalTask` 而永远匹配不上。
        let flat = |s: &str| -> String { s.split_whitespace().collect::<Vec<_>>().join(" ") };
        let sched = flat(
            &crate::common::prod_scan::prod_file(
                "src/scheduler/mod.rs",
                &crate::common::prod_scan::Scan::default(),
            )
            .text(),
        );
        assert!(
            sched.contains("outcome.did_work()"),
            "alertEvalTask 的日志级别必须按 AlertEvalOutcome::did_work() 分派——\
             无条件 info 会让默认部署每分钟刷一行"
        );
        assert!(
            sched.contains("tracing::debug!(\"内置任务 alertEvalTask:"),
            "空转轮次必须降到 debug（与 tokenRevocationCleanup / webhookStaleConverge 同口径）"
        );
        assert!(
            !sched.contains("Ok(summary) => tracing::info!(\"内置任务 alertEvalTask"),
            "禁止回到「结局是字符串、无条件 info」的旧形态"
        );
    }

    /// 档位与函数必须同一次注册落盘（两张表漂移 ⇒ 判定读到空档位）。
    #[test]
    fn registering_a_task_always_records_its_scope() {
        let target = "unitTest.scope.pairing";
        registry::register_task(target, Arc::new(|| Box::pin(async { Ok("x".to_string()) })));
        assert_eq!(
            registry::task_scope(target),
            Some(registry::TaskScope::PlatformOnly),
            "register_task 必须同时写档位（默认最严）"
        );
        registry::register_tenant_neutral_task(
            target,
            Arc::new(|| Box::pin(async { Ok("y".to_string()) })),
        );
        assert_eq!(
            registry::task_scope(target),
            Some(registry::TaskScope::TenantNeutral),
            "覆盖式注册必须连档位一起覆盖（只换函数会留下旧档位）"
        );
    }

    /// 生产码里一个函数段的起点（`fn` 头行的行首偏移）。
    ///
    /// 只认「行首（允许缩进）+ 可选可见性/`async`/`unsafe` + `fn 名字`」这一形状，
    /// 与 `outbound_client` 的守卫反查同一把尺：不追求 AST（那要引合成解析器），
    /// 代价是段边界由"下一个 `fn` 头行"给——本仓分派路径全在这个形状里。
    fn fn_segment_starts(text: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        for line in text.split_inclusive('\n') {
            let t = line.trim_start();
            let head = [
                "fn ",
                "pub fn ",
                "pub(crate) fn ",
                "async fn ",
                "pub async fn ",
                "pub(crate) async fn ",
                "unsafe fn ",
            ]
            .iter()
            .any(|p| t.starts_with(p));
            if head {
                out.push(offset);
            }
            offset += line.len();
        }
        out
    }

    /// 该函数的名字（头行里第一个 `fn` 之后的标识符），取不到记 `<unknown>`。
    fn fn_name_at(text: &str, start: usize) -> String {
        let rest = &text[start..];
        let head_line = rest.split('\n').next().unwrap_or("");
        let after = head_line
            .split_once("fn ")
            .map(|x| x.1)
            .unwrap_or(head_line);
        let ident: String = after
            .trim_start_matches([' ', '('])
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if ident.is_empty() {
            "<unknown>".to_string()
        } else {
            ident
        }
    }

    /// 纯函数：返回「查表调用了任务函数、但同一个函数段里没有档位闸」的位置。
    ///
    /// `get_task(` 的**定义**本身不算分派点（它自己不执行任务）——否则
    /// `registry.rs` 的 `pub fn get_task(` 会恒被报成缺陷，而把它登记成豁免
    /// 就等于承认"豁免表可以容纳判据自己的形状"（AGENTS ⑯(c)：为不成立的分支编理由）。
    fn ungated_dispatch_sites(text: &str, file: &str) -> Vec<String> {
        let starts = fn_segment_starts(text);
        let mut out: Vec<String> = Vec::new();
        let mut from = 0usize;
        while let Some(rel) = text[from..].find("get_task(") {
            let at = from + rel;
            from = at + 1;
            let seg_start = starts
                .iter()
                .rev()
                .find(|s| **s <= at)
                .copied()
                .unwrap_or(0);
            let seg_end = starts
                .iter()
                .find(|s| **s > at)
                .copied()
                .unwrap_or(text.len());
            let name = fn_name_at(text, seg_start);
            if name == "get_task" {
                continue;
            }
            if !text[seg_start..seg_end].contains("tenant_may_invoke(") {
                out.push(format!("{file}::{name}"));
            }
        }
        out
    }

    /// **档位闸必须覆盖每一个分派点**（b144 补）。
    ///
    /// 立的案：档位判定写在 `execute_inner` 里，而注册表查表（`registry::get_task`）本身
    /// 不设防——新增第二条分派路径（「管理端立即执行」直接查表调用、或某个后台任务图省事
    /// 绕过 `execute_with_logging`）就会**无声绕开**这道跨租户写路径的闸，而本批另外三条用例
    /// （创建侧 400、编辑侧 400、调度执行被拒）判的都是**自己那条链**，照常全绿。
    /// 这正是 b134「存在一次 ≠ 每个入口」在档位面上的形状：覆盖面只能由分派点派生。
    ///
    /// 三条腿互相顶不了：真实树（0 处未加闸）、活性（分派点确实数得到，且不止一个文件参与扫描）、
    /// 合成双向（绕闸必抓 / 闸与查表分处两函数也必抓 / 同段加闸不误报 / 定义本身不误报）。
    #[test]
    fn every_task_dispatch_site_is_behind_the_scope_gate() {
        use crate::common::prod_scan::{ProdFile, Scan, prod_files};
        let files: Vec<ProdFile> = prod_files(&Scan::default());
        // 采集面自证（⑥「扫不到 ≠ 干净」）：面塌了这条判据就只是"没有输出"
        assert!(
            files.len() >= 300,
            "prod_files 采集面异常（本轮 {} 个文件）⇒ 本判据不作数",
            files.len()
        );

        let mut ungated: Vec<String> = Vec::new();
        let mut dispatches = 0usize;
        for f in &files {
            let text = f.text();
            dispatches += text.matches("get_task(").count();
            ungated.extend(ungated_dispatch_sites(&text, &f.rel));
        }
        assert!(
            dispatches >= 1,
            "生产码里一个 get_task 调用点都没数到 ⇒ 判据的输入坏了（采集面/视图口径），不得读成通过"
        );
        assert!(
            ungated.is_empty(),
            "以下位置查表取任务函数却没过档位闸：{ungated:?}"
        );

        // 合成双向：缺陷形状必须被抓，合规形状必须不报
        let defect = "fn dispatch(target: &str) {\n    let f = registry::get_task(target);\n    drop(f);\n}\n";
        assert_eq!(
            ungated_dispatch_sites(defect, "x.rs"),
            vec!["x.rs::dispatch".to_string()],
            "绕过档位闸的分派点必须点名"
        );
        let split = "fn check(t: &str) -> bool {\n    registry::tenant_may_invoke(0, t)\n}\n\
                     fn dispatch(target: &str) {\n    let f = registry::get_task(target);\n    drop(f);\n}\n";
        assert_eq!(
            ungated_dispatch_sites(split, "x.rs"),
            vec!["x.rs::dispatch".to_string()],
            "「文件里出现过档位闸」不能证明每个分派点都过了闸（闸必须与查表同段）"
        );
        let ok = "async fn execute_inner(t: &str, tid: i64) {\n    if !registry::tenant_may_invoke(tid, t) { return; }\n    let f = registry::get_task(t);\n    drop(f);\n}\n";
        assert!(
            ungated_dispatch_sites(ok, "x.rs").is_empty(),
            "合规形状不得报（否则每轮必红，结局是被放宽）"
        );
        let definition = "pub fn get_task(invoke_target: &str) -> Option<TaskFn> {\n    REGISTRY.read().unwrap().get(invoke_target).cloned()\n}\n";
        assert!(
            ungated_dispatch_sites(definition, "registry.rs").is_empty(),
            "get_task 的定义不是分派点"
        );
    }

    // ---------- JobLockGuard（LocalStore） ----------

    /// b530：`finish()` 必须在 CAS await 返回之后才 disarm——旧顺序在 await 上被取消时
    /// 守卫已解除，Drop 不再补发释放，锁只能空等 TTL；共享原语已有行为测试，这里钉住
    /// scheduler 侧同名守卫的语句顺序防回潮（反向：先 disarm 再 await 必红）。
    #[test]
    fn job_lock_guard_finish_disarms_only_after_release_await() {
        let src = include_str!("mod.rs");
        // b538：统一走 `prod_scan::cut_at_test_attr` 剥生产视图，禁止裸 `find("#[cfg(test)]")`。
        let prod = crate::common::prod_scan::cut_at_test_attr(src);
        let impl_start = prod
            .find("impl JobLockGuard {")
            .expect("JobLockGuard 实现块必须在生产码里存在");
        let impl_end = prod[impl_start..]
            .find("impl Drop for JobLockGuard")
            .map(|i| impl_start + i)
            .expect("JobLockGuard Drop 实现必须在生产码里存在");
        let body = &prod[impl_start..impl_end];
        let release_at = body
            .find("lock_release(&self.handle).await")
            .expect("finish 必须等待 lock_release");
        let disarm_at = body.find("self.armed = false").expect("finish 必须 disarm");
        assert!(
            release_at < disarm_at,
            "必须先 await CAS 返回再 disarm；否则 await 被取消时 Drop 不再补发释放"
        );
    }

    #[tokio::test]
    async fn test_job_lock_guard_finish_releases_lock() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> = Arc::new(LocalStore::new(db));
        let key = unique_lock_key("lock:scheduler:unit-lockguard-finish");
        let handle = store.lock_acquire(&key, 60).await.unwrap().unwrap();
        let renew = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let mut guard = JobLockGuard::new(renew, store.clone(), handle);
        guard.finish().await;
        drop(guard);
        // finish() 已 CAS 释放锁：重新抢占应成功
        assert!(
            store.lock_acquire(&key, 60).await.unwrap().is_some(),
            "finish() 应通过 CAS 释放锁"
        );
    }

    #[tokio::test]
    async fn test_job_lock_guard_drop_releases_lock_async() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> = Arc::new(LocalStore::new(db));
        let key = unique_lock_key("lock:scheduler:unit-lockguard-drop");
        let handle = store.lock_acquire(&key, 60).await.unwrap().unwrap();
        let renew = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let guard = JobLockGuard::new(renew, store.clone(), handle);
        drop(guard); // Drop 兜底：abort 续期 + spawn 异步释放锁
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Drop 触发的异步释放已完成：重新抢占应成功
        assert!(
            store.lock_acquire(&key, 60).await.unwrap().is_some(),
            "Drop 应触发异步释放锁"
        );
    }

    // ---------- execute_with_logging（LocalStore + 临时 SQLite） ----------

    #[tokio::test]
    async fn test_execute_with_logging_success_writes_log() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing_jobs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let target = "unitTest.scheduler.success";
        registry::register_task(
            target,
            Arc::new(|| Box::pin(async { Ok("all-good".to_string()) })),
        );
        let job = job(9001, "unit-success", "0 0 3 * * *", target);
        execute_with_logging(&db, store, &executing_jobs, &job, None).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo
            .find_by_job_name("unit-success", None)
            .await
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].status.as_deref(), Some("0"));
        assert!(
            logs[0].job_message.as_deref().unwrap().contains("all-good"),
            "job_message 应包含任务返回消息"
        );
        assert!(
            !executing_jobs.lock().unwrap().contains_key(&9001),
            "执行标记应被清除"
        );
    }

    #[tokio::test]
    async fn test_execute_with_logging_business_failure_writes_error_log() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing_jobs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let target = "unitTest.scheduler.fail";
        registry::register_task(
            target,
            Arc::new(|| {
                Box::pin(async {
                    Err::<String, Box<dyn std::error::Error + Send + Sync>>("boom".into())
                })
            }),
        );
        let job = job(9002, "unit-fail", "0 0 3 * * *", target);
        execute_with_logging(&db, store, &executing_jobs, &job, None).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo.find_by_job_name("unit-fail", None).await.unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].status.as_deref(), Some("1"));
        assert!(logs[0].exception_info.as_deref().unwrap().contains("boom"));
    }

    #[tokio::test]
    async fn test_execute_with_logging_panic_writes_error_log() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing_jobs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let target = "unitTest.scheduler.panic";
        let f: registry::TaskFn = Arc::new(|| {
            Box::pin(async {
                panic!("intentional test panic in scheduler unit test");
            })
        });
        registry::register_task(target, f);
        let job = job(9003, "unit-panic", "0 0 3 * * *", target);
        execute_with_logging(&db, store, &executing_jobs, &job, None).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo.find_by_job_name("unit-panic", None).await.unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].status.as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn test_execute_with_logging_skips_when_lock_held() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing_jobs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        // 预置其他实例持有的锁 → execute_with_logging 的抢占应失败并跳过执行。
        // 锁键必须与实现严格一致：`lock:scheduler:{job_id}`（UUID 只是 LockHandle 内的
        // fencing token，键名不带 UUID——此前 unique_lock_key 预占错了键，真锁照常获取）。
        // migrated_db 每用例独立建库，无跨用例残留锁，无需 UUID 化键名。
        let lock_key = "lock:scheduler:9004".to_string();
        let _foreign = store
            .lock_acquire(&lock_key, 90)
            .await
            .unwrap()
            .expect("预置外部锁应成功");
        let job = job(
            9004,
            "unit-skiplock",
            "0 0 3 * * *",
            "unitTest.scheduler.never",
        );
        execute_with_logging(&db, store, &executing_jobs, &job, None).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo
            .find_by_job_name("unit-skiplock", None)
            .await
            .unwrap();
        assert!(logs.is_empty(), "锁被占用时应跳过执行，不写日志");
    }

    #[tokio::test]
    async fn test_execute_with_logging_skips_concurrent_overlap() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing_jobs = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let job_id = 9005i64;
        executing_jobs.lock().unwrap().insert(job_id, true); // 模拟已有任务在执行
        let job = job(
            job_id,
            "unit-skipconcurrent",
            "0 0 3 * * *",
            "unitTest.scheduler.never",
        );
        execute_with_logging(&db, store.clone(), &executing_jobs, &job, None).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo
            .find_by_job_name("unit-skipconcurrent", None)
            .await
            .unwrap();
        assert!(logs.is_empty(), "并发禁止时应跳过执行，不写日志");
        // 并发跳过会释放已获取的分布式锁：重新抢占应成功
        let lock_key = format!("lock:scheduler:{}", job_id);
        assert!(
            store.lock_acquire(&lock_key, 90).await.unwrap().is_some(),
            "并发跳过时应释放已获取的分布式锁"
        );
    }

    // ---------- JobScheduler 生命周期（LocalStore） ----------

    #[tokio::test]
    async fn test_scheduler_add_and_remove_job() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let j = job(1001, "unit-add", "0 0 3 * * *", "unitTest.scheduler.add");
        let guid = scheduler.add_job(&j).await.unwrap();
        assert_eq!(
            scheduler.running_jobs.read().await.get(&1001).copied(),
            Some(guid)
        );
        scheduler.remove_job(1001).await.unwrap();
        assert!(scheduler.running_jobs.read().await.get(&1001).is_none());
    }

    #[tokio::test]
    async fn test_scheduler_add_invalid_cron_errors() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        // 空 cron
        let j = job(1002, "unit-badcron-empty", "", "unitTest.scheduler.add");
        assert!(matches!(
            scheduler.add_job(&j).await,
            Err(SchedulerError::InvalidCron(_))
        ));
        // 非法 cron 语法
        let j = job(
            1003,
            "unit-badcron-syntax",
            "not-a-cron",
            "unitTest.scheduler.add",
        );
        assert!(matches!(
            scheduler.add_job(&j).await,
            Err(SchedulerError::InvalidCron(_))
        ));
    }

    #[tokio::test]
    async fn test_scheduler_remove_nonexistent_is_ok() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        // 移除不存在的任务应幂等成功（仅告警）
        assert!(scheduler.remove_job(999999).await.is_ok());
    }

    #[tokio::test]
    async fn test_scheduler_update_job_replaces_guid() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let j = job(1004, "unit-update", "0 0 3 * * *", "unitTest.scheduler.add");
        let g1 = scheduler.add_job(&j).await.unwrap();
        let j2 = job(1004, "unit-update", "0 0 4 * * *", "unitTest.scheduler.add");
        scheduler.update_job(&j2).await.unwrap();
        let g2 = scheduler.running_jobs.read().await.get(&1004).copied();
        assert!(g2.is_some());
        assert_ne!(g1, g2.unwrap(), "更新后应使用新 guid");
    }

    /// b587：cron 失配自愈所用的类型擦除边必须保持 update_job 的语义：
    /// 成功替换 guid；新 cron 非法（add 在 remove 之前失败）时旧注册与记账原样保留。
    #[tokio::test]
    async fn test_scheduler_update_job_erased_replaces_guid_and_keeps_old_on_failure() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let job_id = 1005;
        let j = job(
            job_id,
            "unit-erased",
            "0 0 3 * * *",
            "unitTest.scheduler.add",
        );
        let g1 = scheduler.add_job(&j).await.unwrap();
        let j2 = job(
            job_id,
            "unit-erased",
            "0 0 4 * * *",
            "unitTest.scheduler.add",
        );
        scheduler.update_job_erased(&j2).await.unwrap();
        let g2 = scheduler
            .running_jobs
            .read()
            .await
            .get(&job_id)
            .copied()
            .expect("更新后应有新 guid");
        assert_ne!(g1, g2, "类型擦除边必须执行同一 update_job 替换逻辑");

        let bad = job(
            job_id,
            "unit-erased",
            "not-a-cron",
            "unitTest.scheduler.add",
        );
        assert!(matches!(
            scheduler.update_job_erased(&bad).await,
            Err(SchedulerError::InvalidCron(_))
        ));
        assert_eq!(
            scheduler.running_jobs.read().await.get(&job_id).copied(),
            Some(g2),
            "新注册失败时旧注册与记账必须原样保留（不得先删旧）"
        );
        scheduler.remove_job(job_id).await.unwrap();
    }

    #[tokio::test]
    async fn test_scheduler_run_once_executes_and_logs() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let db = scheduler.db.clone();
        let target = "unitTest.scheduler.once";
        registry::register_task(
            target,
            Arc::new(|| Box::pin(async { Ok("once-done".to_string()) })),
        );
        let j = job(1005, "unit-once", "0 0 3 * * *", target);
        scheduler.run_once(&j).await.unwrap();
        // run_once 内部 spawn 执行，等待其完成并写入日志
        tokio::time::sleep(Duration::from_millis(600)).await;
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo.find_by_job_name("unit-once", None).await.unwrap();
        assert_eq!(logs.len(), 1);
    }

    /// b415：手动派发必须能拿到**真实结局**（`run_once_observed`）。
    ///
    /// 立案：`run_once` 只回「已派发」，而 `PUT /monitor/job/run` 据此回 `200 执行成功`——
    /// `invoke_target=noSuchTask.run` 的任务实测同一次执行给出
    /// `200 {"msg":"执行成功"}` 与 `job_log status=1 未找到调用目标`，用户在界面上看到的是成功。
    ///
    /// 判据双向：失败任务必须回 `failed=true` 且消息带原始原因（否则"永远 true"也能绿）；
    /// 成功任务必须回 `failed=false`（否则"永远失败"也算绿）。
    #[tokio::test]
    async fn run_once_observed_reports_the_real_outcome() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let db = scheduler.db.clone();

        // 失败目标：注册一个必定返回 Err 的任务函数
        registry::register_task(
            "unitTest.scheduler.fails",
            Arc::new(|| Box::pin(async { Err::<String, _>("boom-from-unit-test".into()) })),
        );
        let bad = job(
            1007,
            "unit-run-report-fail",
            "0 0 3 * * *",
            "unitTest.scheduler.fails",
        );
        let rx = scheduler
            .run_once_observed(&bad)
            .await
            .unwrap()
            .expect("闸空闲时必须派发");
        let report = tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .expect("结局必须在 10s 内回传")
            .expect("sender 必须存活（panic 之外的路径都要发结局）");
        assert!(report.failed, "任务返回 Err ⇒ 结局必须标记失败");
        assert!(
            report.message.contains("boom-from-unit-test"),
            "结局消息必须带原始原因（否则用户看到「失败」却不知道败在哪）：{}",
            report.message
        );

        // 成功目标
        registry::register_task(
            "unitTest.scheduler.succeeds",
            Arc::new(|| Box::pin(async { Ok("ok-from-unit-test".to_string()) })),
        );
        let good = job(
            1008,
            "unit-run-report-ok",
            "0 0 3 * * *",
            "unitTest.scheduler.succeeds",
        );
        let rx = scheduler
            .run_once_observed(&good)
            .await
            .unwrap()
            .expect("闸空闲");
        let report = tokio::time::timeout(Duration::from_secs(10), rx)
            .await
            .expect("结局必须在 10s 内回传")
            .expect("sender 必须存活");
        assert!(!report.failed, "任务返回 Ok ⇒ 结局不得标记失败");
        assert!(
            report.message.contains("ok-from-unit-test") && report.message.contains("elapsed"),
            "成功消息必须与 job_log 同源（任务消息 + 耗时）：{}",
            report.message
        );

        // 结局必须真的落进 job_log（通道与日志两处同源，不能只回给调用方）
        let log_repo = SysJobLogRepository::new(db.clone());
        let logs = log_repo
            .find_by_job_name("unit-run-report-fail", None)
            .await
            .unwrap();
        assert_eq!(logs.len(), 1, "失败任务必须留下一条 job_log（供事后审计）");
        assert_eq!(logs[0].status.as_deref(), Some("1"));
    }

    /// 手动执行的受理结果必须如实：同一任务在本实例执行中（`concurrent='1'`）时，
    /// `run_once` 必须回 `Busy` 而不是"派发成功"。
    ///
    /// 旧实现无论闸有没有占上都 `Ok(())`，前端据此弹「执行成功」——用户以为又跑了一遍，
    /// 实际 `execute_with_logging` 里的 `try_acquire` 直接跳过本次（㊺ 不可观测的成功）。
    /// 判据只能落在调度器：`executing_jobs` 是进程内私有状态，前端与服务层都看不到。
    #[tokio::test]
    async fn run_once_reports_busy_when_same_job_is_executing() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        registry::register_task(
            "unitTest.scheduler.busy",
            Arc::new(|| Box::pin(async { Ok("busy-probe".to_string()) })),
        );
        let j = job(1006, "unit-busy", "0 0 3 * * *", "unitTest.scheduler.busy");

        // 模拟"同一任务正在执行"：与 execute_with_logging 用同一个原子闸。
        let held = ExecutingFlagGuard::try_acquire(scheduler.executing_jobs.clone(), 1006, true)
            .expect("首次占闸必须成功（否则这条用例的输入已经不成立）");
        assert_eq!(
            scheduler.run_once(&j).await.unwrap(),
            RunOnceOutcome::Busy,
            "闸被占住时必须如实回报 Busy，不得假报 Started"
        );

        // 闸释放后同一调用必须真的派发 —— 否则上面那条断言对"永远返回 Busy"也成立。
        drop(held);
        assert_eq!(
            scheduler.run_once(&j).await.unwrap(),
            RunOnceOutcome::Started,
            "闸空闲时必须真的派发"
        );
    }

    #[tokio::test]
    async fn test_scheduler_load_from_db_registers_jobs() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        let db = scheduler.db.clone();
        let target = "unitTest.scheduler.load";
        registry::register_task(
            target,
            Arc::new(|| Box::pin(async { Ok("load-done".to_string()) })),
        );
        let am = SysJobActiveModel {
            tenant_id: Set(0),
            job_name: Set("unit-load".to_string()),
            job_group: Set("DEFAULT".to_string()),
            invoke_target: Set(target.to_string()),
            cron_expression: Set(Some("0 0 3 * * *".to_string())),
            misfire_policy: Set(Some("3".to_string())),
            concurrent: Set(Some("1".to_string())),
            status: Set(Some("0".to_string())),
            create_by: Set(None),
            create_time: Set(None),
            update_by: Set(None),
            update_time: Set(None),
            remark: Set(None),
            del_flag: Set(Some("0".to_string())),
            job_id: NotSet,
        };
        let repo = SysJobRepository::new(db.clone());
        repo.insert(am).await.unwrap();
        scheduler.load_from_db(&repo).await.unwrap();
        assert!(
            scheduler
                .running_jobs
                .read()
                .await
                .values()
                .next()
                .is_some(),
            "load_from_db 应注册数据库中的启用任务"
        );
    }

    #[tokio::test]
    async fn test_scheduler_shutdown_ok() {
        let Some(scheduler) = build_scheduler().await else {
            return;
        };
        assert!(scheduler.shutdown().await.is_ok());
    }

    /// b332 行为实证：retention 整轮锁用 `lock_acquire`(fencing token) +
    /// `lock_release`(CAS)，A 的 TTL 过期后 B 抢占，A 的陈旧释放不得删掉 B 的锁。
    /// 旧实现 `set_nx_ex(owner)` + get 比对 + 裸 del 在本断面会把 B 的锁删掉
    /// （B 的 `lock_renew` 返回 false），本测试必红。
    #[tokio::test]
    async fn retention_lock_stale_holder_release_keeps_successor_lock() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        let store: Arc<dyn crate::shared_store::SharedStore> = Arc::new(LocalStore::new(db));
        // 唯一化键，避免跨测试残留锁污染
        let key = format!("{}-{}", RETENTION_RUN_LOCK_KEY, uuid::Uuid::new_v4());

        // A 抢锁（ttl=1s），业务体超过租约
        let a = store
            .lock_acquire(&key, 1)
            .await
            .expect("A 抢锁不得报存储错误")
            .expect("A 必须先抢到锁");
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;

        // B 在 A 租约过期后抢占同键
        let b = store
            .lock_acquire(&key, 30)
            .await
            .expect("B 抢锁不得报存储错误")
            .expect("TTL 过期后 B 必须能抢占");

        // A 陈旧释放（旧实现这里是裸 del，会删掉 B 的锁）
        store.lock_release(&a).await.expect("CAS 释放不得报错");

        // B 的锁必须仍在：renew 成功即证明 token 未失配
        assert!(
            store
                .lock_renew(&b, 30)
                .await
                .expect("B renew 不得报存储错误"),
            "A 的陈旧释放不得删掉 B 的锁（fencing CAS 必须生效）"
        );
    }

    /// b656 真迁移库回归：定时/手动共用的 execute_with_logging 在取锁与执行前校验任务
    /// 所属租户 Active——停用租户任务不得被调用、不得写 job_log；Active 租户照常执行。
    #[tokio::test]
    async fn b656_job_execution_skips_non_active_tenant_and_allows_active() {
        use sea_orm::ConnectionTrait;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        let now = crate::common::datetime::now_naive();
        let future = (now + chrono::Duration::days(30))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        for (tid, status, expire) in [
            (9721, "'0'", format!("'{future}'")),
            (9722, "'1'", "NULL".to_string()),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO sys_tenant (tenant_id, tenant_code, tenant_name, status, expire_time, \
                 create_by, create_time, update_by, update_time, remark, del_flag) \
                 VALUES ({tid}, 'b656_j{tid}', 'b656 任务租户{tid}', {status}, {expire}, 'seed', \
                 '2026-12-05 00:00:00', 'seed', '2026-12-05 00:00:00', '', '0')"
            ))
            .await
            .expect("插入测试租户");
        }
        let target = "unitTest.scheduler.b656TenantGate";
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_task = calls.clone();
        registry::register_tenant_neutral_task(
            target,
            Arc::new(move || {
                let calls = calls_for_task.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok("b656-ok".to_string())
                })
            }),
        );
        let store: Arc<dyn crate::shared_store::SharedStore> =
            Arc::new(LocalStore::new(db.clone()));
        let executing = Arc::new(std::sync::Mutex::new(HashMap::new()));

        let mut disabled_job = job(9722, "b656-disabled", "0 0 3 * * *", target);
        disabled_job.tenant_id = 9722;
        let report =
            execute_with_logging(&db, store.clone(), &executing, &disabled_job, None).await;
        assert!(report.failed, "停用租户任务必须返回 not_run(failed=true)");
        assert!(
            report.message.contains("任务未执行"),
            "manual 执行需如实回报未执行原因: {}",
            report.message
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "停用租户任务函数不得被调用（更不得执行外部副作用）"
        );
        let logs = SysJobLogRepository::new(db.clone())
            .find_by_job_name("b656-disabled", None)
            .await
            .expect("查询任务日志");
        assert!(logs.is_empty(), "被门禁跳过的任务不得写 job_log");

        let mut active_job = job(9724, "b656-active", "0 0 3 * * *", target);
        active_job.tenant_id = 9721;
        let report = execute_with_logging(&db, store, &executing, &active_job, None).await;
        assert!(
            !report.failed,
            "Active 租户任务应正常执行: {}",
            report.message
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let logs = SysJobLogRepository::new(db.clone())
            .find_by_job_name("b656-active", None)
            .await
            .expect("查询任务日志");
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].status.as_deref(), Some("0"));
        assert_eq!(logs[0].tenant_id, 9721, "任务日志归属必须保持任务租户");
    }
}
