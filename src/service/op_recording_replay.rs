// stepby-axum/src/service/op_recording_replay.rs
//! 操作回放执行器（录制链路的执行半边）。
//!
//! ## 回放怎么"再执行一次"
//!
//! 三条候选路径，选第三条：
//!
//! | 方案 | 做法 | 为什么不选 |
//! |---|---|---|
//! | ① 进程内 `Router::oneshot` | 把构造好的请求直接投给路由 | 绕过网络、中间件顺序、限流与审计——回放**通过**了不代表线上通过，恰好毁掉回放最重要的价值（端到端验证） |
//! | ② 服务层直调 | 按路径映射到 service 方法 | 路径→方法映射表本身就要维护，且 DAO/校验/权限全跳过；录下来的"用户操作"被解释成"另一段代码" |
//! | ③ 回环 HTTP（本实现） | 以配置里的监听端口为基址重发请求 | 走的是**和生产完全同一条链路**（中间件、权限、限流、审计全在），因此"回放绿"是有意义的证据 |
//!
//! 方案 ③ 的两个前提都写死在代码里：
//! - **目标地址不由录制内容决定**：基址取 `config.server.port`，步骤只允许提供 `path`。
//!   历史脏数据里若出现绝对 URL，回放侧再拒一次（写入侧也拒，见 `validate_step_path`）。
//! - **身份用执行者自己的令牌**：录制里不存 `Authorization`（采集侧已排除），回放时把
//!   触发者的令牌逐跳注入 ⇒ 回放能做什么，取决于**触发者**的权限，不会因为"别人录的"
//!   而获得额外能力（无提权面）。
//!
//! ## 为什么要后台跑
//!
//! 一趟 30 步 × 每步最多 15s 最坏 7 分钟，超过任何合理的请求超时。因此回放**先建任务行
//! 再异步执行**，进度经既有 `sys_task` + WS `taskProgress` 推给前端浮层；调用方立刻拿到
//! `runId` / `taskId`，随后按需轮询 `/tool/recording/run/{runId}` 看逐步骤结论。
//!
//! ## 结论为什么有四档
//!
//! `success` / `failed` / `partial` / `running`。`partial` 是必要的：`stopOnError=false`
//! 时"跑完 5 步错 2 步"与"第 3 步就停了"是两种不同的结论，压成一个 `failed` 会让使用者
//! 以为后半段没执行（那正是他下一步要判断的事）。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::NaiveDateTime;
use sea_orm::{NotSet, Set};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::common::error::ServiceError;
use crate::common::i18n::pick;
use crate::entity::sys_op_recording_run::{ActiveModel as RunActiveModel, Model as RunModel};
use crate::entity::sys_op_recording_step::Model as StepModel;
use crate::entity::sys_task::Model as SysTaskModel;
use crate::repository::op_recording::OpRecordingRepository;
use crate::service::op_recording::{
    OpRecordingService, extract_json_path, parse_extract_rules, redact_json_like, substitute_vars,
    validate_step_path,
};
use crate::service::sys_task_service::TaskCreateDto;
use crate::state::AppState;

/// 单步出站超时上限（秒）
pub const MAX_STEP_TIMEOUT_SECS: u64 = 30;
/// 单步出站超时默认值（秒）
pub const DEFAULT_STEP_TIMEOUT_SECS: u64 = 15;
/// 一次回放的整体预算（秒）：超过即判超时并落 `failed`，不无限占用后台槽位。
///
/// 取 600 的判据：200 步 × 3s 平均 ≈ 10 分钟，正好是"一整段人工流程"的量级上限；
/// 再长就应该拆成多个录制，而不是让一个后台任务跑一小时。
pub const REPLAY_BUDGET_SECS: u64 = 600;
/// 步骤循环的预算（秒）：必须**严格小于**后台任务的取消线，留出落终态的时间。
///
/// 为什么不能直接用取消线：`spawn_tracked` 的超时是**取消 future**，而落终态写在
/// `execute_steps` 返回之后 —— 取消那一刻清理一次都不执行，`op_recording_run` 与
/// `sys_task` 会永久停在 `running`（b140(a)：写在 `await` 之后的清理不是清理保证）。
/// 所以预算必须在循环内部判，让"判到点"与"落终态"在同一个不会被丢弃的位置完成。
///
/// 为什么是 500 而不是 540：预算在**每次迭代开头**判，所以在预算边界前一刻起跑的那一步
/// 仍会跑满它自己的出站超时（上限 [`MAX_STEP_TIMEOUT_SECS`]）。最坏路径是
/// 「步骤预算 + 单步超时 + 收尾余量」，只把后两项算进去，落终态才真的不会被腰斩。
pub const REPLAY_STEP_BUDGET_SECS: u64 = 500;
/// 收尾余量（秒）：落运行终态 + 任务收口 + 进度写库。
pub const REPLAY_SETTLE_MARGIN_SECS: u64 = 60;
/// 关系由编译期钳住：有人把任一预算调到撞上取消线，**构建失败**而不是某次真实腰斩。
const _: () = assert!(
    REPLAY_STEP_BUDGET_SECS + MAX_STEP_TIMEOUT_SECS + REPLAY_SETTLE_MARGIN_SECS
        <= REPLAY_BUDGET_SECS,
    "回放步骤预算 + 单步超时上限 + 收尾余量不得超过后台取消线，否则落终态会被腰斩"
);
/// 响应体留存上限（字节）：只留开头用于归因，不把大响应搬进库。
pub const RESPONSE_EXCERPT_BYTES: usize = 2048;
/// 回放启动闸的租约（秒）：窗口只有「查 running + 两次插入」三个快 DB 操作，
/// 30s 与 PAT/部门闸同档——正常路径靠显式释放，TTL 只是持锁进程崩溃时的止损。
const REPLAY_START_LOCK_TTL_SECS: u64 = 30;
/// `running` 运行行的陈旧线（秒）：超过它仍在 `running` 的行只可能是进程崩溃 / panic /
/// 取消留下的孤儿——正常执行的整条链路（步骤预算 500 + 单步上限 30 + 收尾 60）被
/// 后台取消线 600 封顶，结构上不可能跑得更久。留 180s 余量给跨副本时钟偏差与收尾写库。
///
/// 为什么必须有这条线：孤儿 `running` 会让 `find_running_run_of` 永远返回 Some，
/// 该录制此后**永久 409**（没有任何取消入口），任务页也永久停在"进行中"。
/// b174 实测本表不在任何启动兜底里 ⇒ b177 补上 `OpRecordingReplayService::spawn_stale_run_reclaimer`
/// 的周期扫描（启动首轮立即执行 + 每 [`STALE_RECLAIM_INTERVAL_SECS`] 一轮）。
pub const STALE_RUN_AFTER_SECS: u64 = REPLAY_BUDGET_SECS + 180;

/// 周期性回收的单轮上限：正常库里孤儿是个位数，上限只防止一次扫全表。
pub const STALE_RECLAIM_BATCH: u64 = 100;
/// 周期性回收的周期（秒）：与登录异常检测同档（5 分钟）。
///
/// 为什么不是"只在启动时扫一次"：进程可能连续运行数周，期间崩溃的孤儿（例如 OOM / panic）
/// 若只在下次启动才收敛，界面会长期显示一次永不结束的"运行中"。惰性回收（`start` 入口）
/// 只覆盖"有人再次启动同一录制"，没人重试时仍需这一条兜底。
pub const STALE_RECLAIM_INTERVAL_SECS: u64 = 300;
/// 周期性回收每轮的预算：批量 DB 写 + 任务收口，按轻量后台任务档（AGENTS B.6）。
pub const STALE_RECLAIM_BUDGET: Duration = crate::common::background::LIGHT_DB_BUDGET;
/// 后台任务标签（`bg:<label>` 结局族）
pub const STALE_RECLAIM_LABEL: &str = "replayStaleReclaim";
/// 关系由编译期钳住：扫描周期必须小于陈旧线，否则孤儿跨线后仍要等一整个周期。
const _: () = assert!(STALE_RECLAIM_INTERVAL_SECS < STALE_RUN_AFTER_SECS);

/// 陈旧判定：`started_at` 缺失 ⇒ 陈旧的（运行行插入时恒写它，缺它说明这一行不可能有活的
/// 执行者）；未来时刻（时钟回拨）⇒ 不陈旧（宁可多拒一次，不误杀可能仍活着的那次运行）。
fn running_run_is_stale(
    started_at: Option<chrono::NaiveDateTime>,
    now: chrono::NaiveDateTime,
) -> bool {
    match started_at {
        Some(t) => {
            let age = (now - t).num_seconds();
            age >= STALE_RUN_AFTER_SECS as i64
        }
        None => true,
    }
}

/// 409：「该录制已有回放正在运行」并点名运行号。
/// 闸内判据与数据库唯一约束兜底（b175）共用同一文案——两条路径的结局必须可区分于 500。
fn conflict_already_running(run_id: i64) -> ServiceError {
    ServiceError::conflict(pick(
        &format!(
            "该录制已有回放正在运行（运行 #{}），请等它结束或查看其结论后再试",
            run_id
        ),
        &format!(
            "A replay is already running for this recording (run #{}); wait for it to finish or check its result first",
            run_id
        ),
    ))
}

/// 409：启动竞态的兜底文案——读到的那条运行行刚结束，或另一个实例刚插入成功。
/// 刻意不点名运行号：此刻没有可指认的 `running` 行，编一个号会把人支使去查错对象。
fn conflict_start_race() -> ServiceError {
    ServiceError::conflict(pick(
        "该录制刚被另一个启动占用，请稍后重试",
        "Another replay start for this recording just won the race; retry shortly",
    ))
}
/// 逐步骤结局：单步在回放里的最终定性。
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StepOutcome {
    /// 步骤序号（与录制一致）
    pub seq: i32,
    pub method: String,
    pub path: String,
    /// 实际状态码（未发出请求时为 None）
    pub status: Option<i32>,
    /// 是否通过（含"按策略跳过"以外的成功）
    pub ok: bool,
    /// 是否被跳过（前序失败后的批量跳过）
    pub skipped: bool,
    /// 耗时毫秒
    pub duration_ms: u64,
    /// 失败原因（缺变量 / 状态码不符 / 网络错误）
    pub error: Option<String>,
    /// 响应体开头（已脱敏、已截断）
    pub response_excerpt: Option<String>,
}

/// 回放选项
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayOptions {
    /// 遇错即停（默认 true）。false = 跑完全部步骤并汇总成 partial
    #[serde(default = "default_stop_on_error")]
    pub stop_on_error: bool,
    /// 变量表（`{{name}}` 的取值来源；抽取规则抽到的值会覆盖同名的）
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// 单步超时（秒），夹取 1..=30
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// 只回放前 N 步（分片调试用；None = 全部）
    #[serde(default)]
    pub max_steps: Option<i32>,
    /// 预检模式：只解析 + 校验 + 渲染请求，不发任何网络请求
    #[serde(default)]
    pub dry_run: bool,
}

fn default_stop_on_error() -> bool {
    true
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self {
            stop_on_error: true,
            vars: BTreeMap::new(),
            timeout_secs: None,
            max_steps: None,
            dry_run: false,
        }
    }
}

impl ReplayOptions {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(
            self.timeout_secs
                .unwrap_or(DEFAULT_STEP_TIMEOUT_SECS)
                .clamp(1, MAX_STEP_TIMEOUT_SECS),
        )
    }
}

/// 启动回放的返回
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayStartVo {
    pub run_id: i64,
    pub task_id: i64,
    pub total: i32,
    /// 预检模式下返回的渲染结果（真跑时为 None）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<Vec<StepPreview>>,
}

/// 预检渲染的一步
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StepPreview {
    pub seq: i32,
    pub method: String,
    pub url: String,
    pub content_type: Option<String>,
    pub body: Option<String>,
    pub expect_status: Option<i32>,
    /// 该步的问题（缺变量等）；有值即代表真跑时这步必失败
    pub problem: Option<String>,
}

/// 回放详情（运行结论 + 逐步骤）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunDetailVo {
    #[serde(flatten)]
    pub run: RunModel,
    #[serde(rename = "steps")]
    pub steps: Vec<StepOutcome>,
    /// 明细读不出来（true）与"真跑了 0 步"（false + steps 为空）是两种界面。
    #[serde(rename = "stepsUnreadable")]
    pub steps_unreadable: bool,
}

/// 任务行 → 回放来源的引用（b172：任务页「查看录制」跨链的取数）。
///
/// 刻意只给四个字段：任务页只需要"跳到哪条录制、哪个运行"；步骤明细、变量等
/// 一概不给——那个页面已有 `GET .../runs/{runId}`，跨链端点做的是**指路**不是搬运。
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayRefVo {
    pub recording_id: i64,
    pub recording_name: String,
    pub run_id: i64,
    pub run_status: String,
}

/// 一轮陈旧 running 回收的计数（b177）。
///
/// `failed` 与 `reclaimed` 必须分开：前者是"这一轮没处置成功、下一轮还要再来"，
/// 压进同一个数字会让"库里没有孤儿"与"回收一直在失败"无法区分。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimSummary {
    /// 本轮取到的候选行数（超过单轮上限时为上限值）
    pub scanned: usize,
    /// 成功落成 `failed` 的行数
    pub reclaimed: usize,
    /// 处置失败的行数（留痕，下一轮重试）
    pub failed: usize,
}

/// 回放执行器
pub struct OpRecordingReplayService {
    repo: OpRecordingRepository,
    recorder: OpRecordingService,
}

impl OpRecordingReplayService {
    pub fn new(db: sea_orm::DatabaseConnection) -> Self {
        Self {
            repo: OpRecordingRepository::new(db.clone()),
            recorder: OpRecordingService::new(db),
        }
    }

    /// 启动一次回放。
    ///
    /// 返回值里的 `run_id` / `task_id` 在**执行开始前**就已入库，调用方不会拿到
    /// "任务不存在但工作已经开始"的悬空句柄。
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        state: Arc<AppState>,
        recording_id: i64,
        tenant_id: i64,
        tenant_scope: Option<i64>,
        operator: &str,
        operator_id: Option<i64>,
        token: &str,
        base_url: &str,
        options: ReplayOptions,
    ) -> Result<ReplayStartVo, ServiceError> {
        let detail = self.recorder.detail(recording_id, tenant_scope).await?;
        // b406：archived = 退役——编辑面早已拒绝它的步骤修改，执行面（真正出网的
        // 这一刻）必须同口径拒绝；写入侧可能被历史数据或直接改库绕过，回放侧是
        // 第二道校验（AGENTS「判据要问这一刻谁在做那件事」）。draft/ready 可跑
        // （试跑草稿是正常工作流）。
        if detail.recording.status == "archived" {
            return Err(ServiceError::bad_request(pick(
                "录制已归档，无法回放；请先在录制列表中恢复为就绪状态",
                "Recording is archived and cannot be replayed; restore it to ready first",
            )));
        }
        if detail.steps.is_empty() {
            return Err(ServiceError::bad_request(pick(
                "该录制还没有任何步骤，无法回放",
                "This recording has no steps to replay",
            )));
        }
        let mut steps = detail.steps;
        if let Some(limit) = options.max_steps {
            if limit <= 0 {
                return Err(ServiceError::bad_request(pick(
                    "maxSteps 必须大于 0",
                    "maxSteps must be positive",
                )));
            }
            steps.truncate(limit as usize);
        }

        // 预检：渲染全部请求但不发。校验与真跑共用同一段代码（不是另一套"估算"）。
        if options.dry_run {
            let preview = self.preview_steps(&steps, base_url, &options)?;
            return Ok(ReplayStartVo {
                run_id: 0,
                task_id: 0,
                total: steps.len() as i32,
                preview: Some(preview),
            });
        }

        // b172 并发守卫 + b174 收进互斥闸（N-172-A 收口）：同一录制已有 `running`
        // 回放 ⇒ 409 点名运行号；「查 running → 建任务 → 落运行行」三步一个决定，
        // 判据与落库之间的竞态由 write_guard 收成原子窗口（A.1 / b129 同族，跨方言
        // 跨副本同一语义）。闸按 recording_id 分片；抢不到 ⇒ 429（另一个启动正在
        // 进行），运行行落库即释放——此后并发的启动由闸内的 running 判据接管。
        // 放在 dry_run 分支之后：预检只是字符串渲染，不占执行通道，不必拦。
        //
        // 全局重活闸（上限 2）：b320 深审发现取闸点原在两个 handler 里、随 HTTP
        // 响应即释放——闸实际管的是"同时几个启动请求在处理"，而注释声称的
        // "整机最多几个在跑"从不成立。回放的真实成本是**执行期**的连续出站写
        // （每步 ≤30s、≤200 步、可写目标业务数据），必须把许可移进后台任务
        // 持至执行结束，闸满语义才与注释一致：整机同时最多 2 个回放在跑，
        // 第三个启动者拿到 429 + Retry-After（人类可重来 ⇒ 拒绝而非排队，A.2）。
        // dry_run 在此之前已提前返回，预检不占闸。
        // AppError→ServiceError 逐字段迁移（code/message/retry_after/source），429 契约不变。
        let gate_permit = crate::common::resource_gate::try_enter(
            crate::common::resource_gate::HeavyEntry::RecordingReplay,
        )
        .map_err(|e| ServiceError {
            code: e.code,
            message: e.message,
            retry_after: e.retry_after,
            source: e.source,
        })?;
        let key = crate::common::write_guard::recording_replay_key(recording_id);
        let total = steps.len() as i32;
        let (task, run) = crate::common::write_guard::with_write_guard(
            &state.store,
            &key,
            REPLAY_START_LOCK_TTL_SECS,
            || ServiceError::new(429, crate::tr!("error.common.concurrent_conflict")),
            self.start_locked(
                &state,
                recording_id,
                tenant_id,
                operator,
                operator_id,
                &detail.recording.name,
                total,
            ),
        )
        .await?;

        // ③ 异步执行
        let repo = self.repo.clone();
        let token = token.to_string();
        let base = base_url.trim_end_matches('/').to_string();
        let opts = options.clone();
        let state_bg = state.clone();
        let run_id = run.run_id;
        let task_id = task.task_id;
        crate::common::background::spawn_tracked(
            "op_recording_replay",
            Duration::from_secs(REPLAY_BUDGET_SECS),
            Some(crate::observability::metrics::MetricsRegistry::global()),
            async move {
                // 全局重活闸许可移入后台任务：持至执行结束（含逐步出站写），
                // 释放时机 = 回放真正结束，而非 HTTP 响应返回。提前返回/panic
                // 都随闭包 drop 释放，不会泄漏闸位。
                let _replay_gate_permit = gate_permit;
                let outcome = execute_steps(
                    repo.clone(),
                    state_bg.clone(),
                    run_id,
                    task_id,
                    steps,
                    base,
                    token,
                    opts,
                )
                .await;
                if let Err(e) = outcome {
                    // 兜底：任何未预期错误都要落终态，否则任务行会永久停在 running。
                    // 这两次写**不得**丢弃结局（判据见
                    // `replay_settle_writes_must_never_discard_their_outcome`）：兜底路径本身就是
                    // "已经出错了"，它再失败一次若不留痕，日志上就与"任务正在正常跑"逐字节同形（b90⑤）。
                    tracing::warn!(run_id, error = %e, "回放执行异常中止");
                    trace_task_write(
                        "settle_run",
                        run_id,
                        settle_run(&repo, run_id, "failed", 0, total, 0, None, vec![]).await,
                    );
                    trace_task_write(
                        "fail_task",
                        run_id,
                        state_bg
                            .task_service
                            .fail_task(task_id, format!("回放异常中止：{e}"), &state_bg)
                            .await,
                    );
                }
            },
        );

        Ok(ReplayStartVo {
            run_id: run.run_id,
            task_id: task.task_id,
            total,
            preview: None,
        })
    }

    /// [`Self::start`] 的闸内实现。**只能**经 `start` 调用——直接调用会绕过同录制互斥。
    /// 窗口覆盖「读 running → 判断 → 建任务 → 落运行行」整段；运行行落库（自动提交）
    /// 之后由调用方释放闸，spawn 在闸外——执行段不占着启动窗口。
    #[allow(clippy::too_many_arguments)]
    async fn start_locked(
        &self,
        state: &AppState,
        recording_id: i64,
        tenant_id: i64,
        operator: &str,
        operator_id: Option<i64>,
        recording_name: &str,
        total: i32,
    ) -> Result<(SysTaskModel, RunModel), ServiceError> {
        // 闸内重读：抢闸之前不做任何判据读（write_guard 约束 ①），这份快照才是决定用的。
        // 判据是**录制维度**的全局不变量，不得按操作者租户过滤（b175：平台发起的运行行
        // 必须同样挡住租户侧的重复启动）。
        let now = crate::common::datetime::now_naive();
        if let Some(running) = self.repo.find_running_run_of(recording_id).await? {
            if !running_run_is_stale(running.started_at, now) {
                return Err(conflict_already_running(running.run_id));
            }
            self.reclaim_stale_run(state, &running, now).await?;
        }

        // ① 任务进度行（前端浮层据此显示）
        let task = self
            .recorder
            .task_service()
            .create_task(
                TaskCreateDto {
                    task_type: "replay".to_string(),
                    task_name: truncate(&format!("回放：{}", recording_name), 200),
                    total: total as i64,
                    operator_id,
                },
                operator,
                tenant_id,
                state,
            )
            .await?;

        // ② 运行记录（先把 running 落库，再 spawn，避免"跑完了却没有上行"）
        //
        // 数据库唯一约束 `uk_op_recording_run_active`（b175 迁移）是第二道保险：闸失效、
        // 旧版本实例或跨副本并发落库时，第二次 INSERT 会撞唯一索引。撞了不能返回 500——
        // 那会把一次正常的并发冲突读成服务故障；按同一 409 语义收口，并尽量点名正在跑的
        // 运行号。约束挡住的那条若已是陈旧孤儿，回收后重试一次（与闸内判据同一处置）。
        let mut retried = false;
        let run = loop {
            let inserted = self
                .repo
                .insert_run(RunActiveModel {
                    tenant_id: Set(tenant_id),
                    recording_id: Set(recording_id),
                    task_id: Set(Some(task.task_id)),
                    status: Set("running".to_string()),
                    total: Set(total),
                    succeeded: Set(0),
                    failed: Set(0),
                    skipped: Set(0),
                    detail_json: Set(Some("[]".to_string())),
                    operator: Set(Some(operator.to_string())),
                    started_at: Set(Some(now)),
                    finished_at: Set(None),
                    ..Default::default()
                })
                .await;
            match inserted {
                Ok(run) => break run,
                Err(e) if crate::repository::op_recording::is_unique_violation(&e) => {
                    // 撞约束后的重读是一次独立的 DB 调用，它可能自己失败（连接池抖动/超时）。
                    // 这里绝不能像别处那样用 `?` 直接上抛：任务行已在 :456 建好，`?` 会跳过
                    // 本分支全部补偿 ⇒ task 永久停在 running，且运行行没落库 ⇒ 周期回收也
                    // 扫不到它 ⇒ 没有任何自愈通道（b178 / 与同函数另外三条出口同构）。
                    let running = match self.repo.find_running_run_of(recording_id).await {
                        Ok(r) => r,
                        Err(e) => {
                            self.compensate_unstarted_task(
                                state,
                                task.task_id,
                                pick(
                                    "回放未能启动（运行状态确认失败）",
                                    "Replay could not start: failed to confirm run state",
                                )
                                .to_string(),
                            )
                            .await;
                            return Err(e.into());
                        }
                    };
                    match running {
                        Some(running) if !running_run_is_stale(running.started_at, now) => {
                            let conflict = conflict_already_running(running.run_id);
                            self.compensate_unstarted_task(
                                state,
                                task.task_id,
                                conflict.message.clone(),
                            )
                            .await;
                            return Err(conflict);
                        }
                        Some(running) => {
                            if let Err(e) = self.reclaim_stale_run(state, &running, now).await {
                                let conflict = conflict_start_race();
                                self.compensate_unstarted_task(
                                    state,
                                    task.task_id,
                                    conflict.message.clone(),
                                )
                                .await;
                                return Err(e);
                            }
                        }
                        None => {}
                    }
                    if retried {
                        // 回收/重读之后仍然撞约束：只可能是另一个实例刚插入成功。
                        let conflict = conflict_start_race();
                        self.compensate_unstarted_task(
                            state,
                            task.task_id,
                            conflict.message.clone(),
                        )
                        .await;
                        return Err(conflict);
                    }
                    retried = true;
                }
                Err(e) => {
                    // 非唯一冲突：任务行不能孤儿化在"进行中"，否则任务页永远停着一条假进度。
                    self.compensate_unstarted_task(
                        state,
                        task.task_id,
                        pick(
                            "回放未能启动（运行记录落库失败）",
                            "Replay could not start: the run record failed to persist",
                        )
                        .to_string(),
                    )
                    .await;
                    return Err(e.into());
                }
            }
        };

        Ok((task, run))
    }

    /// 回收陈旧 `running` 运行（进程崩溃/超时留下的孤儿）：落 `failed` + 完成时刻，
    /// **保留**已落库的计数与逐步骤明细——那是崩溃前真跑过的证据，回收动作没有资格
    /// 把它们换成 `[]`。任务行是展示面：收口失败只留痕，不阻断本次启动（运行行已释放，
    /// 「至多一条 running」的不变量已经成立）。
    async fn reclaim_stale_run(
        &self,
        state: &AppState,
        running: &RunModel,
        now: NaiveDateTime,
    ) -> Result<(), ServiceError> {
        tracing::warn!(
            run_id = running.run_id,
            recording_id = running.recording_id,
            started_at = ?running.started_at,
            "回收陈旧 running 运行（进程崩溃/超时未收口留下的孤儿），释放该录制的回放通道"
        );
        self.repo
            .update_run(RunActiveModel {
                run_id: Set(running.run_id),
                status: Set("failed".to_string()),
                finished_at: Set(Some(now)),
                ..Default::default()
            })
            .await?;
        if let Some(stale_task_id) = running.task_id {
            // 标签取**函数名**而不是 `fail_stale_task`——`settle_write_labels_match_real_calls`
            // 逐支反查「标签(` 的调用形状，自定义标签会让名单与实参脱钩。
            trace_task_write(
                "fail_task",
                running.run_id,
                state
                    .task_service
                    .fail_task(
                        stale_task_id,
                        pick(
                            "回放已被系统回收：运行超过预算仍未收口（进程崩溃或超时）",
                            "Replay reclaimed by the system: the run exceeded its budget without settling (crash or timeout)",
                        )
                        .to_string(),
                        state,
                    )
                    .await,
            );
        }
        Ok(())
    }

    /// 批量回收陈旧 `running` 运行（b177 / N-174-B 收口）。
    ///
    /// 与 `start` 入口的惰性回收**共用** `reclaim_stale_run`（同一处落 `failed`、
    /// 同一处收口任务行），区别只在触发者：这里由周期任务扫描全表，不要求"有人再次启动"。
    ///
    /// 逐行独立处置：某一行回收失败（DB 抖动 / 任务行已被删除）只计数留痕，不阻断本轮其余行——
    /// 一行失败就整轮回滚，会让它后面的孤儿永远排在队首，形成结构性饥饿。
    pub async fn reclaim_stale_runs(
        &self,
        state: &AppState,
        limit: u64,
    ) -> Result<ReclaimSummary, ServiceError> {
        let now = crate::common::datetime::now_naive();
        // 与 running_run_is_stale 同向：age >= 陈旧线 ⇔ started_at <= now - 陈旧线
        let cutoff = now - chrono::Duration::seconds(STALE_RUN_AFTER_SECS as i64);
        let candidates = self.repo.find_stale_running(cutoff, limit).await?;
        let mut summary = ReclaimSummary {
            scanned: candidates.len(),
            ..Default::default()
        };
        for run in &candidates {
            match self.reclaim_stale_run(state, run, now).await {
                Ok(()) => summary.reclaimed += 1,
                Err(e) => {
                    summary.failed += 1;
                    tracing::warn!(
                        run_id = run.run_id,
                        recording_id = run.recording_id,
                        error = %e.message,
                        "陈旧回放回收失败（下一轮重试，不影响其余行）"
                    );
                }
            }
        }
        Ok(summary)
    }

    /// 启动周期回收循环（b177）：首轮立即执行，此后每 [`STALE_RECLAIM_INTERVAL_SECS`] 一轮。
    ///
    /// 长驻循环不套外层超时（AGENTS B.6 的边界），但**每一轮**都经 `run_tracked`：
    /// 超时 + panic 隔离 + 失败留痕 + `bg:replayStaleReclaim` 指标齐备。
    /// 周期取启动只读常量，不引入热改配置（改了就分裂成"部分实例在扫、部分不在"）。
    pub fn spawn_stale_run_reclaimer(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(STALE_RECLAIM_INTERVAL_SECS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let round_state = state.clone();
                let metrics = Some(state.observability.metrics.clone());
                crate::common::background::run_tracked(
                    STALE_RECLAIM_LABEL,
                    STALE_RECLAIM_BUDGET,
                    metrics,
                    async move {
                        match round_state
                            .op_recording_replay_service
                            .reclaim_stale_runs(&round_state, STALE_RECLAIM_BATCH)
                            .await
                        {
                            Ok(s) if s.reclaimed > 0 => tracing::warn!(
                                scanned = s.scanned,
                                reclaimed = s.reclaimed,
                                failed = s.failed,
                                "回放孤儿 running 周期回收：已把超时未收口的运行落成 failed"
                            ),
                            Ok(s) if s.failed > 0 => tracing::warn!(
                                scanned = s.scanned,
                                failed = s.failed,
                                "回放孤儿 running 周期回收：本轮有行回收失败（下一轮重试）"
                            ),
                            Ok(_) => tracing::debug!("回放孤儿 running 周期回收：本轮无陈旧行"),
                            Err(e) => {
                                tracing::warn!(error = %e.message, "回放孤儿 running 周期回收失败（下一轮重试）")
                            }
                        }
                    },
                )
                .await;
            }
        })
    }

    /// 启动未成功时回收已建好的任务行：任务页不能留一条永远"进行中"的孤儿。
    /// 这是收口写，结局必须留痕（`trace_task_write`），补偿失败不得静默。
    async fn compensate_unstarted_task(&self, state: &AppState, task_id: i64, reason: String) {
        trace_task_write(
            "fail_task",
            task_id,
            state.task_service.fail_task(task_id, reason, state).await,
        );
    }

    /// 预检：渲染每一步的最终请求（含变量替换）并给出问题清单。
    pub fn preview_steps(
        &self,
        steps: &[StepModel],
        base_url: &str,
        options: &ReplayOptions,
    ) -> Result<Vec<StepPreview>, ServiceError> {
        preview_steps(steps, base_url, options)
    }

    pub async fn run_detail(
        &self,
        run_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<RunDetailVo, ServiceError> {
        let run = self
            .repo
            .find_run(run_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t))
            .ok_or_else(|| ServiceError::not_found(pick("回放记录不存在", "Run not found")))?;
        // detail_json 有三种事实：从未写（None）/ 真跑了 0 步（"[]"）/ 读不出来（脏数据或
        // 结构变更）。原先的 `.ok().unwrap_or_default()` 把第三种折成第二种 ⇒ 抽屉显示"0 步"
        // 而 succeeded/failed 仍有数，即"读失败被显示成没有"（㊷①）在后端的断面。
        //
        // `None` 现在也有两种来路（b157 项 10）：这一步从来没跑到（三列计数都是 0）与
        // **序列化失败交出 NULL**。后者配上非零计数就是同一句谎话的另一个形状，所以按
        // "计数说有话、明细说没话"判成读不出来，而不是按"没跑过"判成空。
        let counted = run.succeeded + run.failed + run.skipped;
        let (steps, steps_unreadable) = match run.detail_json.as_deref() {
            None => (Vec::new(), counted > 0),
            Some(raw) => match serde_json::from_str::<Vec<StepOutcome>>(raw) {
                Ok(v) => (v, false),
                Err(e) => {
                    tracing::warn!(run_id, error = %e, "回放明细解码失败：按『读不出来』上报，不得当成 0 步");
                    (Vec::new(), true)
                }
            },
        };
        Ok(RunDetailVo {
            run,
            steps,
            steps_unreadable,
        })
    }

    pub async fn runs_of(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
        limit: u64,
    ) -> Result<Vec<RunModel>, ServiceError> {
        // b483：条数钳制走 `page_args_capped`（单一事实源），越界时上报
        // `x-page-size-clamped`——旧实现 `limit.clamp(1, 100)` 静默替换。
        let limit = crate::common::page::page_args_capped(1, limit, 100).1;
        Ok(self.repo.runs_of(recording_id, tenant_scope, limit).await?)
    }

    /// 任务行 → 回放来源的引用（b172 任务页「查看录制」）。
    ///
    /// 可见性三关，缺一不可：① 任务行下必须真的挂过回放（`op_recording_run.task_id`
    /// 是唯一的结构化关联——任务名里的「回放：X」只是文案，不是数据）；② run 必须在
    /// 调用方租户内（跨租户一律 404，不回答"存在但你看不见"）；③ 录制本体也必须可见
    /// （录制被删后 `purge_children` 会带走 run，但两删之间有时间窗，宁可多拦一道）。
    pub async fn replay_ref_by_task(
        &self,
        task_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<ReplayRefVo, ServiceError> {
        let run = self
            .repo
            .find_run_by_task(task_id)
            .await?
            .filter(|r| tenant_scope.is_none_or(|t| r.tenant_id == t))
            .ok_or_else(|| {
                ServiceError::not_found(pick(
                    "该任务没有关联的回放记录",
                    "No replay run is associated with this task",
                ))
            })?;
        let detail = self.recorder.detail(run.recording_id, tenant_scope).await?;
        Ok(ReplayRefVo {
            recording_id: run.recording_id,
            recording_name: detail.recording.name,
            run_id: run.run_id,
            run_status: run.status,
        })
    }
}

/// 预检：渲染每一步的最终请求（含变量替换）并给出问题清单。
///
/// 与真跑共用 `render_url` / `substitute_vars`，因此"预检没问题但真跑失败"只可能
/// 来自网络或对端行为，不可能来自两套渲染逻辑的漂移。
///
/// 这两个辅助函数是模块私有：这里刻意用代码 Span 而不是文档链接——公有文档链到私有项
/// 会让 `cargo doc -D warnings` 直接失败。该族由 `run-gates.py` 的 `docgate` 常驻判，
/// b145 收口首跑就红在一次新写的同类注释上（EXIT=101）。
pub fn preview_steps(
    steps: &[StepModel],
    base_url: &str,
    options: &ReplayOptions,
) -> Result<Vec<StepPreview>, ServiceError> {
    let base = base_url.trim_end_matches('/');
    // 预检**不推进**变量：抽取规则只在真跑时生效（第 N+1 步引用的 {{var}} 在预检里必然
    // 还没有值，报成"缺变量"才是真话；把抽取规则的点路径当值填进去会把必失败报成正常）
    let vars = options.vars.clone();
    let mut out = Vec::with_capacity(steps.len());
    for st in steps {
        let mut problem: Option<String> = None;
        if let Err(e) = validate_step_path(&st.path) {
            problem = Some(e.to_string());
        }
        let url = match render_url(base, st, &vars) {
            Ok(u) => u,
            Err(e) => {
                problem.get_or_insert(e);
                format!("{base}{}", st.path)
            }
        };
        let body = match st.body.as_deref() {
            Some(b) => match substitute_vars(b, &vars) {
                Ok(rendered) => Some(rendered),
                Err(e) => {
                    problem.get_or_insert(e);
                    Some(b.to_string())
                }
            },
            None => None,
        };
        // **预检不推进变量**：抽取规则的值来自真实响应，预检没有响应。
        // 早先这里把"点路径"当成变量值塞进 vars，于是第二步的 `{{deptId}}` 被替换成
        // 字面量 `data.deptId` 且 problem 为空——预检把"必失败"报成了"正常"。
        out.push(StepPreview {
            seq: st.seq,
            method: st.method.clone(),
            url,
            content_type: st.content_type.clone(),
            body,
            expect_status: st.expect_status,
            problem,
        });
    }
    Ok(out)
}

/// 逐步骤执行（在后台任务里跑）。
#[allow(clippy::too_many_arguments)]
async fn execute_steps(
    repo: OpRecordingRepository,
    state: Arc<AppState>,
    run_id: i64,
    task_id: i64,
    steps: Vec<StepModel>,
    base: String,
    token: String,
    options: ReplayOptions,
) -> Result<(), String> {
    let client = crate::common::outbound_client::build(
        "recording_replay",
        Duration::from_secs(5),
        options.timeout() + Duration::from_secs(2),
    )
    .map_err(|e| format!("回放出站客户端构造失败：{e}"))?;

    let total = steps.len() as i32;
    let mut vars = options.vars.clone();
    let mut outcomes: Vec<StepOutcome> = Vec::with_capacity(steps.len());
    let mut failed = 0i32;
    let mut succeeded = 0i32;
    let mut skipped = 0i32;
    let mut aborted = false;
    let mut budget_hit = false;
    let loop_started = Instant::now();

    for (idx, st) in steps.iter().enumerate() {
        // 预算到点必须在**循环体内**判：外层 `spawn_tracked` 的取消会丢弃整个 future，
        // 那时落终态一次都执行不到（见 REPLAY_STEP_BUDGET_SECS 的注释）。
        if !aborted && loop_started.elapsed() >= Duration::from_secs(REPLAY_STEP_BUDGET_SECS) {
            aborted = true;
            budget_hit = true;
        }
        if aborted {
            skipped += 1;
            let reason = if budget_hit {
                pick(
                    "回放预算到点，本步未执行",
                    "Replay budget exhausted, this step was not executed",
                )
            } else {
                pick(
                    "前序步骤失败，已按 stopOnError 跳过",
                    "Skipped because an earlier step failed (stopOnError)",
                )
            };
            outcomes.push(StepOutcome {
                seq: st.seq,
                method: st.method.clone(),
                path: st.path.clone(),
                status: None,
                ok: false,
                skipped: true,
                duration_ms: 0,
                error: Some(reason.to_string()),
                response_excerpt: None,
            });
            continue;
        }

        let started = Instant::now();
        // b181：出站指标的唯一真相点在 `run_one` 的 `req.send()` 之后（显式三态
        // ok/error/timeout，且只在真正出网时记）。此前这里还叠了一枚 OutboundGuard，
        // Drop 无条件再记一条 ⇒ 每次真实出站双计，且 validate/render/substitute 阶段
        // 尚未出网就失败的步骤也被记成 error 出站（幽灵事实）。删 Guard 后：
        // 出网记一条、未出网不记，指标口径与真实入口一致。
        let outcome = match run_one(&client, &base, &token, st, &mut vars, options.timeout()).await
        {
            Ok((status, excerpt)) => {
                let expect_ok = match st.expect_status {
                    Some(exp) => status == exp,
                    None => (200..400).contains(&status),
                };
                StepOutcome {
                    seq: st.seq,
                    method: st.method.clone(),
                    path: st.path.clone(),
                    status: Some(status),
                    ok: expect_ok,
                    skipped: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: if expect_ok {
                        None
                    } else {
                        Some(match st.expect_status {
                            Some(exp) => format!(
                                "{}（期望 {exp}，实际 {status}）",
                                pick("状态码不符", "Unexpected status code")
                            ),
                            None => format!(
                                "{}（实际 {status}）",
                                pick("期望 2xx/3xx", "Expected 2xx/3xx")
                            ),
                        })
                    },
                    response_excerpt: excerpt,
                }
            }
            Err(e) => StepOutcome {
                seq: st.seq,
                method: st.method.clone(),
                path: st.path.clone(),
                status: None,
                ok: false,
                skipped: false,
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some(e),
                response_excerpt: None,
            },
        };

        if outcome.ok {
            succeeded += 1;
        } else {
            failed += 1;
            if options.stop_on_error {
                aborted = true;
            }
        }
        outcomes.push(outcome);

        // 进度：按"已处理步数"推进（跳过与失败都算已处理——它们是事实，不是待办）
        trace_task_write(
            "update_progress",
            run_id,
            state
                .task_service
                .update_progress(task_id, (idx as i32 + 1) as i64, Some(total as i64), &state)
                .await,
        );

        // 中途把结论写进 detail_json：任务被中断时，已跑完的步骤仍可归因。
        // 失败 ⇒ None ⇒ `NotSet`（本列保持上一拍的值）；不得折成 "[]"——那会把已跑完的
        // N 步证据换成"没有步骤"（b90⑤）。留痕由通道给，站点名可归因。
        let detail = crate::common::json_text::to_json_text_opt(&outcomes, "recording_step_detail");
        trace_task_write(
            "update_run",
            run_id,
            repo.update_run(RunActiveModel {
                run_id: Set(run_id),
                succeeded: Set(succeeded),
                failed: Set(failed),
                skipped: Set(skipped),
                detail_json: match detail {
                    Some(s) => Set(Some(s)),
                    None => NotSet,
                },
                ..Default::default()
            })
            .await,
        );
    }

    let final_status = if budget_hit {
        // 预算到点时即便已跑完的步骤全绿，也不能报 success：还有一批步骤根本没执行，
        // "全绿"会把"没跑完"洗成"跑通了"（㊷①的镜像）。
        "failed"
    } else if failed == 0 {
        "success"
    } else if succeeded == 0 {
        "failed"
    } else {
        "partial"
    };
    let now = crate::common::datetime::now_naive();
    settle_run(
        &repo,
        run_id,
        final_status,
        succeeded,
        failed,
        skipped,
        Some(now),
        outcomes.clone(),
    )
    .await?;

    if final_status == "success" {
        trace_task_write(
            "complete_task",
            run_id,
            state
                .task_service
                .complete_task(
                    task_id,
                    Some(format!(
                        "{} {succeeded}/{total}",
                        pick("回放完成", "Replay finished")
                    )),
                    &state,
                )
                .await,
        );
    } else {
        let msg = if budget_hit {
            format!(
                "{}（{} {}s，已处理 {}/{} 步）",
                pick("回放预算到点", "Replay budget exhausted"),
                pick("预算", "budget"),
                REPLAY_STEP_BUDGET_SECS,
                (succeeded + failed + skipped),
                total
            )
        } else {
            format!(
                "{}：{} {succeeded} / {} {failed} / {} {skipped}",
                pick("回放未全部通过", "Replay did not fully pass"),
                pick("成功", "ok"),
                pick("失败", "failed"),
                pick("跳过", "skipped")
            )
        };
        trace_task_write(
            "fail_task",
            run_id,
            state.task_service.fail_task(task_id, msg, &state).await,
        );
    }
    Ok(())
}

/// 后台链路里对任务表/运行表的写结局不得静默丢弃：失败必须留痕，否则"任务永久停在
/// running"与"任务正在正常跑"在日志上逐字节同形（b90⑤ 的"失败之后谁能看见什么"）。
fn trace_task_write<T, E: std::fmt::Display>(label: &str, run_id: i64, res: Result<T, E>) {
    if let Err(e) = res {
        tracing::warn!(run_id, label, error = %e, "回放收口写库失败（不中断回放，但必须可归因）");
    }
}

/// 落运行终态（幂等：重复调用只改终态字段）。
#[allow(clippy::too_many_arguments)]
async fn settle_run(
    repo: &OpRecordingRepository,
    run_id: i64,
    status: &str,
    succeeded: i32,
    failed: i32,
    skipped: i32,
    finished_at: Option<NaiveDateTime>,
    outcomes: Vec<StepOutcome>,
) -> Result<(), String> {
    repo.update_run(RunActiveModel {
        run_id: Set(run_id),
        status: Set(status.to_string()),
        succeeded: Set(succeeded),
        failed: Set(failed),
        skipped: Set(skipped),
        finished_at: Set(finished_at),
        // 失败 ⇒ NULL 而不是 `"[]"`：后者断言"这一步没跑过任何环节"，而 succeeded/failed
        // 两列当时已经落库，两份事实在同一行里互相矛盾（㊷①的后端断面）。
        detail_json: Set(crate::common::json_text::to_json_text_opt(
            &outcomes,
            "recording_run_detail",
        )),
        ..Default::default()
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// 执行单步：渲染 → 发送 → 抽取 → 返回 (状态码, 响应摘要)。
async fn run_one(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    st: &StepModel,
    vars: &mut BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(i32, Option<String>), String> {
    // 出网前**再校验一次**路径形状：历史数据/直接改库都可能绕过写入侧
    validate_step_path(&st.path).map_err(|e| e.to_string())?;
    let url = render_url(base, st, vars)?;
    let method = reqwest::Method::from_bytes(st.method.as_bytes())
        .map_err(|_| format!("不支持的 HTTP 方法：{}", st.method))?;

    let mut req = client.request(method, &url).timeout(timeout);
    // 身份：执行者自己的令牌（录制里从不存 Authorization）
    req = req.bearer_auth(token);
    if let Some(ct) = st.content_type.as_deref().filter(|c| !c.is_empty()) {
        req = req.header(reqwest::header::CONTENT_TYPE, ct);
    }
    // 录制时存下的可回放头（坏 JSON 直接当没有：它只是元数据，不该让回放失败）
    let stored_headers = st
        .headers_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(raw).ok());
    if let Some(map) = stored_headers {
        for (k, v) in map {
            // 双保险：白名单外的头一律不注入（防历史数据里混进凭据/逐跳头）
            if crate::service::op_recording::REPLAYABLE_HEADERS
                .contains(&k.to_ascii_lowercase().as_str())
            {
                req = req.header(k, v);
            }
        }
    }
    if let Some(body) = st.body.as_deref().filter(|b| !b.is_empty()) {
        let rendered = substitute_vars(body, vars)?;
        req = req.body(rendered);
    }

    let started = Instant::now();
    let resp = req.send().await;
    let elapsed = started.elapsed().as_secs_f64();
    let resp = match resp {
        Ok(r) => {
            crate::observability::metrics::MetricsRegistry::global().record_outbound(
                "recording_replay",
                "ok",
                elapsed,
            );
            r
        }
        Err(e) => {
            let outcome = if e.is_timeout() { "timeout" } else { "error" };
            crate::observability::metrics::MetricsRegistry::global().record_outbound(
                "recording_replay",
                outcome,
                elapsed,
            );
            return Err(format!("{}：{e}", pick("请求发送失败", "Request failed")));
        }
    };

    let status = resp.status().as_u16() as i32;
    // 流式读取开头若干字节：大响应不整体进内存，也不落库
    let mut buf: Vec<u8> = Vec::new();
    let mut body = resp;
    loop {
        if buf.len() >= RESPONSE_EXCERPT_BYTES {
            break;
        }
        match body.chunk().await {
            Ok(Some(chunk)) => {
                let room = RESPONSE_EXCERPT_BYTES - buf.len();
                let take = chunk.len().min(room);
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(e) => {
                // b178：此前 `Err(_) => break` 把"响应体读取中断"折成"响应到此为止"——
                // 无 WARN、无指标，而主出站结局（run_one 的 send 后显式记录）仍记 ok，
                // 于是一次导致后续变量抽取连锁失败的故障在可观测面上**完全消失**（b155-157
                // "读失败不得折成正常值"族在本模块的漏网点）。按故障面分桶记一条子阶段结局：
                // component 加 `:body_read` 后缀带 op（b72），不扩 outcome 枚举；WARN 带 step
                // 序号可归因。已读到的部分仍照旧抽取（大响应只取前若干字节是有意设计）。
                crate::observability::metrics::MetricsRegistry::global().record_outbound(
                    "recording_replay:body_read",
                    "error",
                    started.elapsed().as_secs_f64(),
                );
                tracing::warn!(
                    seq = st.seq,
                    error = %e,
                    "回放响应体读取中断：已收片段可能不完整，后续变量抽取可能失败"
                );
                break;
            }
        }
    }
    let excerpt = if buf.is_empty() {
        None
    } else {
        let text = String::from_utf8_lossy(&buf).to_string();
        Some(truncate(&redact_json_like(&text), RESPONSE_EXCERPT_BYTES))
    };

    // 抽取：只有 2xx 才抽（失败响应里的字段没有语义）
    let extract_rule = st
        .extract_json
        .as_deref()
        .filter(|_| (200..300).contains(&status));
    if let Some(raw) = extract_rule {
        let text = String::from_utf8_lossy(&buf).to_string();
        for (name, path) in parse_extract_rules(raw) {
            if let Some(value) = extract_json_path(&text, &path) {
                vars.insert(name, value);
            }
        }
    }

    Ok((status, excerpt))
}

/// 渲染最终 URL（path / query / 变量替换）。
fn render_url(
    base: &str,
    st: &StepModel,
    vars: &BTreeMap<String, String>,
) -> Result<String, String> {
    let path = substitute_vars(&st.path, vars)?;
    let mut url = format!("{}{}", base.trim_end_matches('/'), path);
    if let Some(q) = st.query_string.as_deref().filter(|q| !q.is_empty()) {
        let rendered = substitute_vars(q, vars)?;
        url.push('?');
        url.push_str(&rendered);
    }
    Ok(url)
}

fn truncate(text: &str, max: usize) -> String {
    crate::service::op_recording::truncate_bytes(text, max).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::sys_op_recording::Model as RecordingModel;
    use crate::entity::sys_op_recording_step::Model as StepModel;
    use crate::service::op_recording::{
        CaptureDecision, MAX_CAPTURED_BODY_BYTES, ScriptFormat, build_script, decide_capture,
        extract_json_path, filter_headers, is_sensitive_field, normalize_extract_rules,
        redact_json_like, redact_query, substitute_vars, truncate_bytes, validate_step_path,
    };

    fn recording() -> RecordingModel {
        RecordingModel {
            tenant_id: 0,
            recording_id: 7,
            name: "部门与用户".to_string(),
            description: Some("建部门→建用户".to_string()),
            source: "ui".to_string(),
            status: "ready".to_string(),
            step_count: 2,
            last_run_status: None,
            last_run_time: None,
            owner_id: Some(1),
            owner_name: Some("admin".to_string()),
            create_time: None,
            update_time: None,
        }
    }

    fn step(seq: i32, method: &str, path: &str, body: Option<&str>) -> StepModel {
        StepModel {
            tenant_id: 0,
            step_id: seq as i64,
            recording_id: 7,
            seq,
            method: method.to_string(),
            path: path.to_string(),
            query_string: None,
            content_type: body.map(|_| "application/json".to_string()),
            body: body.map(|b| b.to_string()),
            headers_json: None,
            extract_json: None,
            expect_status: None,
            note: None,
            create_time: None,
        }
    }

    // ---------- 路径形状 ----------

    #[test]
    fn step_path_rejects_every_ssrf_shape() {
        for bad in [
            "",
            "system/user",
            "http://evil.example/x",
            "https://evil.example/x",
            "//evil.example/x",
            "/a/../b",
            "/a\\b",
        ] {
            assert!(
                validate_step_path(bad).is_err(),
                "非法路径必须被拒（回放目标不得由录制内容决定）：{bad}"
            );
        }
        for good in ["/system/user", "/a/b/c", "/system/user/1"] {
            assert!(validate_step_path(good).is_ok(), "站内路径应通过：{good}");
        }
    }

    // ---------- 采集判定 ----------

    #[test]
    fn capture_only_mutating_and_excludes_known_prefixes() {
        assert_eq!(
            decide_capture("GET", "/system/user", 0),
            CaptureDecision::NotMutating
        );
        assert_eq!(
            decide_capture("HEAD", "/system/user", 0),
            CaptureDecision::NotMutating
        );
        assert_eq!(
            decide_capture("POST", "/system/user", 0),
            CaptureDecision::Capture
        );
        assert_eq!(
            decide_capture("POST", "/auth/login", 0),
            CaptureDecision::Excluded("/auth/")
        );
        assert_eq!(
            decide_capture("DELETE", "/tool/recording/1", 0),
            CaptureDecision::Excluded("/tool/recording")
        );
        assert_eq!(
            decide_capture("POST", "http://x/y", 0),
            CaptureDecision::BadPath
        );
        assert_eq!(
            decide_capture("POST", "/system/user", 200),
            CaptureDecision::Full,
            "达到步数上限必须显式判定为 Full，而不是静默丢弃"
        );
    }

    #[test]
    fn capture_outcome_labels_are_distinct() {
        // 标签必须可区分：全折成 "skipped" 会让"为什么没录进去"无法归因
        let labels = [
            CaptureDecision::Capture.outcome(),
            CaptureDecision::NotMutating.outcome(),
            CaptureDecision::Excluded("/auth/").outcome(),
            CaptureDecision::BadPath.outcome(),
            CaptureDecision::Full.outcome(),
        ];
        let uniq: std::collections::BTreeSet<_> = labels.iter().collect();
        assert_eq!(uniq.len(), labels.len(), "五种采集结局必须有五个不同标签");
    }

    // ---------- 脱敏 ----------

    #[test]
    fn sensitive_fields_are_folded_in_both_json_and_form_shapes() {
        let json = r#"{"userName":"u1","password":"p@ss","nested":{"apiKey":"k"},"list":[{"secret":"s"}]}"#;
        let out = redact_json_like(json);
        assert!(!out.contains("p@ss"), "JSON 里的密码必须被折叠：{out}");
        assert!(!out.contains("\"k\""), "apiKey 必须被折叠：{out}");
        assert!(
            !out.contains("\"s\""),
            "嵌套数组里的 secret 也必须折叠：{out}"
        );
        assert!(out.contains("u1"), "非敏感字段不得误伤：{out}");

        let form = "userName=u1&password=p%40ss&token=abc";
        let out = redact_json_like(form);
        assert!(!out.contains("p%40ss"), "表单形态的密码必须被折叠：{out}");
        assert!(!out.contains("abc"), "表单形态的 token 必须被折叠：{out}");
        assert!(out.contains("u1"), "表单里的非敏感字段不得误伤：{out}");
    }

    #[test]
    fn field_name_matching_ignores_case_and_separators() {
        for name in [
            "Password",
            "old_password",
            "new-password",
            "clientSecret",
            "X-API-KEY",
        ] {
            assert!(is_sensitive_field(name), "{name} 必须被判为敏感");
        }
        for name in ["userName", "deptId", "status"] {
            assert!(!is_sensitive_field(name), "{name} 不得被判为敏感");
        }
    }

    #[test]
    fn query_redaction_keeps_order_and_drops_values_only() {
        let out = redact_query("pageNum=1&password=x&pageSize=10&accessToken=t");
        assert_eq!(out, "pageNum=1&password=***&pageSize=10&accessToken=***");
    }

    // ---------- 截断 ----------

    #[test]
    fn truncation_is_utf8_safe_and_marked() {
        let long = "密".repeat(MAX_CAPTURED_BODY_BYTES); // 每字 3 字节，必然越界
        let (cut, truncated) = truncate_bytes(&long, 10);
        assert!(truncated);
        assert_eq!(
            cut,
            "密".repeat(3),
            "按字符边界截断：10 字节只能容纳 3 个汉字"
        );
        // 截断后必须是合法 UTF-8（`String::from_utf8` 不会因为半字符失败）
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
    }

    // ---------- 变量 ----------

    #[test]
    fn variable_substitution_reports_the_missing_name() {
        let mut vars = BTreeMap::new();
        vars.insert("deptId".to_string(), "12".to_string());
        assert_eq!(
            substitute_vars("/system/dept/{{deptId}}", &vars).unwrap(),
            "/system/dept/12"
        );
        let err = substitute_vars("/system/dept/{{userId}}", &vars).unwrap_err();
        assert!(err.contains("userId"), "错误必须点名缺失的变量：{err}");
        // 未闭合的 `{{` 原样保留（不制造新的失败模式）
        assert_eq!(substitute_vars("a{{b", &vars).unwrap(), "a{{b");
    }

    #[test]
    fn json_path_extraction_handles_objects_and_arrays() {
        let body = r#"{"data":{"rows":[{"id":42}],"total":1},"msg":"ok"}"#;
        assert_eq!(
            extract_json_path(body, "data.rows.0.id").as_deref(),
            Some("42")
        );
        assert_eq!(extract_json_path(body, "msg").as_deref(), Some("ok"));
        assert_eq!(extract_json_path(body, "data.missing"), None);
        assert_eq!(extract_json_path("not json", "a"), None);
    }

    #[test]
    fn extract_rules_are_normalized_and_sorted() {
        let out = normalize_extract_rules(r#"{"b":"data.b","a":"data.a"}"#).unwrap();
        assert_eq!(
            out, r#"{"a":"data.a","b":"data.b"}"#,
            "必须按键排序，保证可 diff"
        );
        for bad in [r#"{"a":"$..id"}"#, r#"{"a b":"x"}"#, r#"{"a":1}"#, r#"[]"#] {
            assert!(
                normalize_extract_rules(bad).is_err(),
                "非法抽取规则必须在写入侧被拒：{bad}"
            );
        }
    }

    // ---------- 头白名单 ----------

    #[test]
    fn header_filter_never_carries_credentials() {
        let headers = vec![
            ("Authorization".to_string(), "Bearer x".to_string()),
            ("Cookie".to_string(), "sid=1".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Request-Id".to_string(), "r1".to_string()),
            ("content-type".to_string(), "text/plain".to_string()),
        ];
        let kept = filter_headers(headers.into_iter());
        assert!(!kept.contains_key("authorization"), "凭据头不得入库");
        assert!(!kept.contains_key("cookie"), "Cookie 不得入库");
        assert_eq!(
            kept.get("content-type").map(String::as_str),
            Some("application/json"),
            "同名头只留第一条"
        );
        assert_eq!(kept.get("x-request-id").map(String::as_str), Some("r1"));
    }

    // ---------- 脚本导出 ----------

    #[test]
    fn curl_script_is_shell_safe_and_ordered() {
        let steps = vec![
            step(1, "POST", "/system/dept", Some(r#"{"deptName":"it's"}"#)),
            step(2, "DELETE", "/system/dept/9", None),
        ];
        let script = build_script(
            ScriptFormat::Curl,
            &recording(),
            &steps,
            "http://127.0.0.1:8080/",
        )
        .expect("Curl 导出只拼接字符串，不经过序列化通道，不可能失败");
        assert!(script.starts_with("#!/usr/bin/env bash"));
        assert!(script.contains("set -euo pipefail"), "脚本必须遇错即停");
        assert!(
            script.contains(r#"'{"deptName":"it'\''s"}'"#),
            "单引号必须按 POSIX 转义，否则脚本语法错误：{script}"
        );
        let pos1 = script.find("第 1 步").unwrap();
        let pos2 = script.find("第 2 步").unwrap();
        assert!(pos1 < pos2, "步骤顺序必须与录制一致");
        assert!(
            !script.contains("Bearer ey"),
            "脚本不得内联任何真实令牌（只引用环境变量）"
        );
    }

    #[test]
    fn http_script_uses_variables_and_base() {
        let steps = vec![step(1, "POST", "/system/dept", Some("{}"))];
        let script = build_script(ScriptFormat::Http, &recording(), &steps, "http://h:1")
            .expect("Http 导出只拼接字符串，不经过序列化通道，不可能失败");
        // 定义侧 @base / @token，引用侧 {{base}} / {{token}}——这是 .http 文件的真实语法，
        // 写成 {base} 或 {base 客户端不会替换，脚本会打到字面地址上。
        assert!(script.contains("@base = http://h:1"));
        assert!(script.contains("@token = "), "必须留出令牌占位行");
        assert!(
            script.contains("POST {{base}}/system/dept"),
            "URL 必须用 {{{{base}}}} 前缀：{script}"
        );
        assert!(script.contains("Authorization: Bearer {{token}}"));
        assert!(
            !script.contains("@token = ey"),
            "令牌占位不得被真实令牌替换"
        );
    }

    #[test]
    fn json_script_round_trips_through_serde() {
        let mut with_meta = step(1, "POST", "/system/dept", Some("{}"));
        with_meta.headers_json = Some(r#"{"accept":"application/json"}"#.to_string());
        with_meta.extract_json = Some(r#"{"deptId":"data.deptId"}"#.to_string());
        let steps = vec![with_meta];
        let script = build_script(ScriptFormat::Json, &recording(), &steps, "http://h:1")
            .expect("导出必须给出真实内容，失败时上抛而不是交空快照");
        let parsed: serde_json::Value = serde_json::from_str(&script).expect("必须是合法 JSON");
        assert_eq!(parsed["steps"].as_array().map(|a| a.len()), Some(1));
        assert_eq!(parsed["baseUrl"], "http://h:1");
        assert_eq!(parsed["steps"][0]["path"], "/system/dept");
        // b148：完整快照——导出件必须带 headers 与 extractJson，否则"导出→导入"后
        // 变量链断掉（下一步引用的 {{deptId}} 没有抽取来源），而文件本身看起来是完整的。
        assert_eq!(
            parsed["steps"][0]["headers"]["accept"], "application/json",
            "导出必须携带可回放头子集"
        );
        assert_eq!(
            parsed["steps"][0]["extractJson"]["deptId"], "data.deptId",
            "导出必须携带抽取规则（否则变量链在导入后断掉）"
        );
        // 反向：没有这两项的步骤不得凭空造出空对象（导入端要能区分「没有」与「空」）
        let plain = vec![step(2, "GET", "/system/dept", None)];
        let parsed_plain: serde_json::Value = serde_json::from_str(
            &build_script(ScriptFormat::Json, &recording(), &plain, "http://h:1")
                .expect("导出必须给出真实内容，失败时上抛而不是交空快照"),
        )
        .expect("合法 JSON");
        assert!(parsed_plain["steps"][0]["headers"].is_null());
        assert!(parsed_plain["steps"][0]["extractJson"].is_null());
    }

    // ---------- 选项夹取 ----------

    #[test]
    fn step_timeout_is_clamped() {
        let mut o = ReplayOptions::default();
        assert_eq!(o.timeout(), Duration::from_secs(DEFAULT_STEP_TIMEOUT_SECS));
        o.timeout_secs = Some(0);
        assert_eq!(o.timeout().as_secs(), 1, "0 秒必须夹到 1，而不是立即超时");
        o.timeout_secs = Some(9999);
        assert_eq!(o.timeout().as_secs(), MAX_STEP_TIMEOUT_SECS);
        assert!(
            o.stop_on_error,
            "默认必须遇错即停（避免把后面的写操作也发出去）"
        );
    }

    // ---------- 陈旧运行收敛 ----------

    #[test]
    fn stale_running_run_verdict_is_boundary_exact() {
        let now = crate::common::datetime::now_naive();
        let at = |secs: i64| Some(now - chrono::Duration::seconds(secs));
        assert!(!running_run_is_stale(at(0), now), "刚起跑的行必须算活着");
        assert!(
            !running_run_is_stale(at(STALE_RUN_AFTER_SECS as i64 - 1), now),
            "差一秒到线仍是活着"
        );
        assert!(
            running_run_is_stale(at(STALE_RUN_AFTER_SECS as i64), now),
            "恰好到线必须算陈旧（边界取 >=，与常量注释一致）"
        );
        assert!(
            running_run_is_stale(None, now),
            "缺 started_at 的行不可能有活执行者 ⇒ 必须回收"
        );
        assert!(
            !running_run_is_stale(Some(now + chrono::Duration::seconds(60)), now),
            "未来时刻（时钟回拨 / 跨副本偏差）不得误杀"
        );
    }

    // ---------- 预检 ----------

    #[test]
    fn preview_renders_and_flags_missing_vars_without_network() {
        let mut missing = step(2, "DELETE", "/system/dept/{{deptId}}", None);
        missing.expect_status = Some(200);
        let steps = vec![
            {
                let mut s = step(
                    1,
                    "POST",
                    "/system/dept",
                    Some(r#"{"deptName":"{{deptName}}"}"#),
                );
                s.extract_json = Some(r#"{"deptId":"data.deptId"}"#.to_string());
                s
            },
            missing,
        ];
        let options = ReplayOptions {
            vars: BTreeMap::from([("deptName".to_string(), "研发部".to_string())]),
            ..Default::default()
        };
        let preview = preview_steps(&steps, "http://127.0.0.1:8080", &options).unwrap();
        assert_eq!(preview.len(), 2);
        assert_eq!(preview[0].url, "http://127.0.0.1:8080/system/dept");
        assert!(preview[0].body.as_deref().unwrap().contains("研发部"));
        assert!(preview[0].problem.is_none());
        // 第 2 步的 deptId 还没被抽到（预检不执行第 1 步），必须点名缺哪个变量
        assert!(
            preview[1]
                .problem
                .as_deref()
                .unwrap_or_default()
                .contains("deptId"),
            "预检必须指出缺失变量，实际：{:?}",
            preview[1].problem
        );
    }

    // ---------- 收口写必须留痕（形状锁） ----------

    /// 取 `at` 之后到第一个 `;` 的语句窗（跨行链式必须在同一个窗里判，
    /// 按相邻字符匹配恰好漏掉真实缺陷那种写法——前言 ⑬ 的同族）。
    fn stmt_window(code: &str, at: usize) -> &str {
        let rest = &code[at..];
        let end = rest.find(';').map(|p| p + 1).unwrap_or(rest.len());
        &rest[..end]
    }

    /// 收口写名单**由生产码视图派生**：每个 `trace_task_write(` 调用的第一个实参（标签串）
    /// 就是它包裹的那个写函数名，逐支取回作为名单。
    ///
    /// 为什么不手抄：手抄版只列了三支，`update_progress` / `update_run` 两支不在名单里
    /// ——把这两支退回裸丢弃，形状锁**照常绿**（"0 违规"来自"没在看"，不是来自"没有"）。
    /// 派生之后，新增一处走留痕通道的收口写会自动进名单；标签形状变了则由
    /// `settle_write_labels_match_real_calls` 那条判据点名。
    fn settle_write_names(code: &str) -> Vec<String> {
        //  needle 逐段拼接：判据源码里不得出现连续字面量（㊴②）
        let call = concat!("trace", "_task_write", "(");
        let mut out: Vec<String> = Vec::new();
        let mut from = 0usize;
        while let Some(rel) = code[from..].find(call) {
            let at = from + rel + call.len();
            // 定义处写作 `fn trace_task_write<`（不带 `(`），所以这里只会命中调用点
            let rest = code[at..].trim_start();
            if let Some(label) = rest.strip_prefix('"').and_then(|s| s.split('"').next())
                && !out.iter().any(|n| n == label)
            {
                out.push(label.to_string());
            }
            from = at;
        }
        out
    }

    /// 「丢弃结局」的字面形状：同样按段拼，反向 needle（谁出现谁红）不得落在判据源码里。
    fn discard_needle() -> &'static str {
        concat!("let", " _ =")
    }

    /// 留痕通道在本模块的**调用点数下限**（本批实测真实树断面 6 处）。
    /// 取实测值而不是"留一档余量"：这是一条棘轮——新增收口写只会往上走，
    /// 往下走说明有站点被退回裸丢弃或整段删除，那正是本锁要抓的事。
    /// 条件与文案共用这一个数（⑧「标签与计数同源」）。
    const MIN_WIRED_TRACE_WRITES: usize = 6;
    /// 派生名单的去重下限（真实树断面 5 支不同标签）。解析坏了会得 0 支，
    /// "名单为空"与"没有违规"在 ① 那条判据里逐字节同形，所以必须单独判（⑥）。
    const MIN_DISTINCT_SETTLE_WRITES: usize = 5;

    /// 逐处扫出「丢弃结局 + 同一语句窗内出现收口写」的形状，返回 1 起的行号。
    /// 名单由调用方传入：同一份尺同时判真实树与合成夹具（两份实现必漂，㉘）。
    fn discarded_settle_writes(code: &str, names: &[String]) -> Vec<usize> {
        let code = code.replace("\r\n", "\n");
        let needle = discard_needle();
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(rel) = code[from..].find(needle) {
            let at = from + rel;
            let window = stmt_window(&code, at);
            if names.iter().any(|n| window.contains(&format!("{n}("))) {
                out.push(code[..at].matches('\n').count() + 1);
            }
            from = at + needle.len();
        }
        out
    }

    /// 派生出的每一支标签，必须在生产码视图里真的以 `标签(` 的形态被调用。
    ///
    /// 这一条把"名单由派生给"这件事本身钉住：若有人把标签写成与函数名无关的串
    /// （如 `"task-fail"` 而实参调 `fail_task(`），名单就悄悄失去约束力——那是
    /// "锁的输入形状坏了"，与"违规归零"在 ① 那条判据里同形。
    #[test]
    fn settle_write_labels_match_real_calls() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let text =
            crate::common::prod_scan::prod_file("src/service/op_recording_replay.rs", &cfg).text();
        let names = settle_write_names(&text);
        assert!(
            names.len() >= MIN_DISTINCT_SETTLE_WRITES,
            "名单由 `trace_task_write` 的标签实参派生，实测 {} 支（下限 {}）\
             ⇒ 解析没跑起来或标签形状变了，不得据此判任何结论：{:?}",
            names.len(),
            MIN_DISTINCT_SETTLE_WRITES,
            names
        );
        for name in &names {
            assert!(
                text.contains(&format!("{name}(")),
                "标签 {name} 在生产码视图里找不到对应的调用形状 `{name}(` ⇒ 名单与实参脱钩"
            );
        }
    }

    /// 兜底与收口路径上对 `op_recording_run` / `sys_task` 的写，结局**不得被丢弃**。
    ///
    /// 立案：本模块的兜底分支此前正是丢弃写法 —— 兜底本身就是"已经出错了"那一刻，
    /// 它再失败一次若不留痕，"任务永久停在 running"与"任务正在正常跑"在日志上
    /// **逐字节同形**（b90⑤ 的"失败之后谁能看见什么"）。
    ///
    /// 方向取"新增即红"而不是"存在即红"（本批已把它清零，故当前真实树必须 0 处），
    /// 并由 `trace_task_write(` 的**调用点数下限**自证采集面：只判"0 违规"而不判
    /// "已知站点仍在"的锁，会在有人整段删除时保持绿（67(c)/㉔）。
    #[test]
    fn replay_settle_writes_must_never_discard_their_outcome() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let file = crate::common::prod_scan::prod_file("src/service/op_recording_replay.rs", &cfg);
        let text = file.text();
        assert!(
            text.contains("spawn_tracked"),
            "生产码视图必须取到后台派发处（取不到 ⇒ 采集面坏了，不得据此判任何结论）"
        );

        // ① 真实树：0 处丢弃（名单取真实树派生结果，不另抄一份）
        let names = settle_write_names(&text);
        let violations = discarded_settle_writes(&text, &names);
        assert!(
            violations.is_empty(),
            "收口写被丢弃 {violations:?}（行号）—— 兜底/收口的失败必须走 trace_task_write 留痕"
        );

        // ② 采集面自证：留痕通道本身必须还在被消费。数字**只写一处**：条件与文案共用
        // `MIN_WIRED_TRACE_WRITES`，否则改阈值时标签会指着旧承诺（⑧「标签与计数同源」
        // ——本轮变异 A2 就是这样暴露的：条件已是 99、文案还打「承诺 ≥5」）。
        let wired = text.matches("trace_task_write(").count();
        assert!(
            wired >= MIN_WIRED_TRACE_WRITES,
            "`trace_task_write(` 调用点实测 {wired} 处（承诺 ≥{MIN_WIRED_TRACE_WRITES}）\
             ⇒ 有收口写被退回裸丢弃或整段删除"
        );

        // ③ 合成违规：**逐支**派生名单各造一处丢弃形状（新增一支收口写自动多一条用例，
        // 不需要有人记得往这里加），另配一处**跨行链式**（按相邻字符匹配的尺会漏那一支）。
        for name in &names {
            let bad_flat = format!("let _ = {name}(task_id, msg, &state).await;\n");
            let hits = discarded_settle_writes(&bad_flat, &names);
            assert_eq!(
                hits.len(),
                1,
                "合成违规（收口写 {name} 被裸丢弃）必须恰被抓到一次，实际 {hits:?}"
            );
        }
        let bad = [
            "let x = 1;\nlet _ = settle_run(&repo, run_id, \"failed\", 0, total, 0, None, vec![]).await;\n",
            "let _ = state\n    .task_service\n    .fail_task(task_id, msg, &state)\n    .await;\n",
            "let _ = repo\n    .update_run(RunActiveModel { status: Set(\"failed\".into()), .. })\n    .await;\n",
        ];
        for (index, code) in bad.into_iter().enumerate() {
            let hits = discarded_settle_writes(code, &names);
            assert_eq!(
                hits.len(),
                1,
                "合成违规 #{index} 必须恰被抓到一次，实际 {hits:?}"
            );
        }

        // ④ 合规与无关形状**不得**报：三种反向退化各挡一种
        let ok = [
            // (a) 走留痕通道
            "trace_task_write(\"fail_task\", run_id, state.task_service.fail_task(task_id, msg, &state).await);\n",
            // (b) 正常路径上抛
            "settle_run(&repo, run_id, \"success\", 1, 0, 0, Some(now), vec![]).await?;\n",
            // (c) 丢弃的**不是**收口写：这一支把判据钉在"收口写"上，放宽它就会误报一片，
            //     结局是被当噪声调宽（⑯(c)）
            "let _ = tokio::spawn(async {});\n",
        ];
        for (index, code) in ok.into_iter().enumerate() {
            let hits = discarded_settle_writes(code, &names);
            assert!(
                hits.is_empty(),
                "合规形状 #{index} 不得报，实际 {hits:?}\n{code}"
            );
        }
    }

    /// 接线反查：`start` 必须是唯一进入回放启动闸的入口，且判据读必须在闸内。
    ///
    /// b178：响应体流式读取的 `Err` 分支不得再是裸 `break`——那会把"读取中断"折成
    /// "响应正常结束"，而主出站结局（run_one 的 send 后显式记录）仍记 ok，
    /// 故障在可观测面完全消失。判据取 run_one 里的 chunk 循环窗口，名由生产码派生。
    #[test]
    fn replay_body_read_error_is_observed_not_folded_into_success() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let text =
            crate::common::prod_scan::prod_file("src/service/op_recording_replay.rs", &cfg).text();
        // 采集面自证：必须在 run_one 里找到 chunk 循环（取不到 = 扫描坏了，不得判"无违规"）
        let run_one_at = text.find("async fn run_one(").expect("run_one 必须存在");
        let chunk_at = text[run_one_at..]
            .find("body.chunk()")
            .expect("run_one 里必须存在响应体 chunk 读取");
        let window = &text[run_one_at + chunk_at..];
        let window = &window[..window.find("let excerpt =").unwrap_or(window.len())];
        assert!(
            window.contains("Err(e) =>"),
            "chunk 读取的 Err 必须具名绑定错误（b178：裸 `Err(_) => break` 会把故障吞掉）"
        );
        assert!(
            window.contains("recording_replay:body_read") && window.contains("\"error\""),
            "chunk 读取失败必须按故障面分桶记录一条 outcome=error（component 带 :body_read）"
        );
        assert!(
            window.contains("tracing::warn!"),
            "chunk 读取失败必须留一条带步骤序号的 WARN 供归因"
        );
    }

    /// 缺陷形状（b172 / N-172-A）：「查 running → 建任务 → 落运行行」三步无互斥，
    /// 双击同刻穿透 ⇒ 目标 API 收到两轮同样的写。闸必须包住整段（读侧在内），
    /// 闸内实现只允许被 `start` 调用一次（多一处调用 = 多一条绕闸路径）。
    #[test]
    fn start_is_the_only_entry_into_the_replay_guard() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let file = crate::common::prod_scan::prod_file("src/service/op_recording_replay.rs", &cfg);
        let text = file.text();
        assert_eq!(
            text.matches("start_locked(").count(),
            2,
            "闸内实现只允许定义 + start 一处调用"
        );
        assert_eq!(
            text.matches("with_write_guard(").count(),
            1,
            "回放启动闸只允许在 start 里抢一次"
        );
        assert_eq!(
            text.matches("recording_replay_key(").count(),
            1,
            "锁键必须由 recording_replay_key 单点派生"
        );

        let start = text.find("pub async fn start(").expect("start 必须存在");
        let end = text[start..]
            .find("async fn start_locked(")
            .expect("start 与闸内实现的边界必须存在")
            + start;
        let body = &text[start..end];
        assert!(
            body.contains("with_write_guard("),
            "抢锁必须发生在 start 内"
        );
        assert!(
            body.contains("recording_replay_key(recording_id)"),
            "锁键必须按录制分片"
        );
        assert!(
            !body.contains("find_running_run_of("),
            "判据读不得留在闸外的 start 段——抢闸之前的快照不能用作决定（write_guard 约束 ①）"
        );

        // b175 / N-172-A：判据读与唯一约束的两条腿各自钉住，缺一条都是「只靠咨询式防重」。
        let locked_start = text
            .find("async fn start_locked(")
            .expect("闸内实现必须存在");
        let locked_end = text[locked_start..]
            .find("async fn reclaim_stale_run(")
            .expect("闸内实现与回收实现的边界必须存在")
            + locked_start;
        let locked = &text[locked_start..locked_end];
        assert!(
            locked.contains("find_running_run_of(recording_id)"),
            "判据必须按录制 ID 全局读（b175：按操作者租户过滤会让平台发起的运行行失明）"
        );
        assert_eq!(
            locked.matches("find_running_run_of(").count(),
            2,
            "闸内必须读一次 running、撞约束后再读一次，两处都走同一全局判据"
        );
        assert_eq!(
            locked.matches("is_unique_violation(").count(),
            1,
            "唯一冲突只允许有一个判定点：撞约束必须映射成 409，不得落到 500"
        );
        assert!(
            locked.matches("compensate_unstarted_task(").count() >= 4,
            "冲突 / 竞态 / 落库失败 / 撞约束后重读失败四条出口都必须补偿已建的任务行\
             （否则任务页永久停在假进度；b178：重读失败曾是唯一漏补偿的出口）"
        );
        // b178：撞约束后的第二次重读必须**就地处理 Err 并补偿**。若退回 `.await?`，
        // 任务行（:456 已建）会永久停在 running，且运行行没落库 ⇒ 周期回收也扫不到，
        // 与另外三条出口的"补偿后退出"语义不一致。取 is_unique_violation 分支窗口来判，
        // 避免误伤闸内第一次读（那次在 create_task 之前，用 ? 上抛无需补偿）。
        let unique_at = locked
            .find("is_unique_violation(")
            .expect("唯一冲突判定点必须存在");
        let after_unique = &locked[unique_at..];
        let branch_end = after_unique
            .find("retried = true")
            .unwrap_or(after_unique.len());
        let unique_branch = &after_unique[..branch_end];
        assert!(
            unique_branch.contains("find_running_run_of(recording_id).await")
                && !unique_branch.contains("find_running_run_of(recording_id).await?")
                && unique_branch.contains("compensate_unstarted_task("),
            "撞约束后重读失败的出口必须就地 match + 补偿，不得用 ? 直接上抛跳过补偿（b178）"
        );
    }

    /// 判据读必须是**录制维度**的：`find_running_run_of` 体内不得出现租户谓词（b175）。
    ///
    /// 这条锁判的是"读侧与不变量同源"——运行行的 tenant 是发起者租户，把它当过滤条件
    /// 就等于用操作者身份回答"这条录制有没有在跑"，跨操作者时必然答错。
    #[test]
    fn running_run_lookup_is_recording_scoped_not_tenant_scoped() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/repository"],
        };
        let file = crate::common::prod_scan::prod_file("src/repository/op_recording.rs", &cfg);
        let text = file.text();
        let start = text
            .find("pub async fn find_running_run_of(")
            .expect("判据读必须存在");
        let end = text[start..]
            .find("pub async fn find_run_by_task(")
            .expect("判据读与下一函数的边界必须存在")
            + start;
        let body = &text[start..end];
        assert!(
            !body.contains("TenantId"),
            "判据按录制维度收敛，不得按租户过滤（b175 缺陷形状）"
        );
        assert!(
            body.contains("RunColumn::RecordingId.eq(recording_id)"),
            "判据必须显式按录制 ID 过滤（否则一次全表 running 会误伤所有录制）"
        );
    }

    /// b181：回放出站指标只能由 run_one 的 send 后显式三态记录产出（一次出网一条），
    /// 不得再叠 OutboundGuard——Guard 的 Drop 会无条件再记一条，且把未出网失败记成 error。
    #[test]
    fn replay_outbound_is_recorded_once_at_send_not_by_a_guard() {
        let cfg = crate::common::prod_scan::Scan {
            strip_test_code: true,
            comments: crate::common::prod_scan::Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src/service"],
        };
        let text =
            crate::common::prod_scan::prod_file("src/service/op_recording_replay.rs", &cfg).text();
        // ① 真相点：run_one 里 send 后必须有主出站的三态记录（ok + timeout/error 两分支 = 2 处调用）
        let main_record = "record_outbound(\n                \"recording_replay\",";
        let n_main = text.matches(main_record).count();
        assert!(
            n_main == 2,
            "run_one 的 send 结局分支应各有 1 处主出站记录（Ok + Err），实测 {n_main}——\
             多一处即双计、少一处即漏记"
        );
        // ② 不得有同名 Guard 记账（Drop 会无条件再记一次 + 幽灵出站）
        let guard = concat!("OutboundGuard::start", "(\"recording_replay\")");
        assert!(
            !text.contains(guard),
            "recording_replay 不得再叠 OutboundGuard（Drop 双计 + 未出网记 error）"
        );
        // ③ 合成双向：把一处 send 后记录换成 Guard 形状，①②必须同时判否
        let broken = text.replacen(main_record, guard, 1);
        assert!(
            broken.matches(main_record).count() < n_main && broken.contains(guard),
            "合成：把 send 记录换成 Guard 后，主记录数必须减少且 Guard 出现（判据不得恒绿）"
        );
    }
}
