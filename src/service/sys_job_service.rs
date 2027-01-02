// stepby-axum/src/service/sys_job_service.rs
//! 定时任务 Service 层
//!
//! 职责：CRUD 业务逻辑 + 调度器委托（启停/执行）
//! 依赖：SysJobRepository + SysJobLogRepository + `Arc<JobScheduler>`
//! 约束：不依赖 axum / tower / tower-http

use std::sync::Arc;

use futures::future::FutureExt;
use garde::Validate;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set, TransactionTrait};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::i18n::pick_owned;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_job::{self, Column as JobColumn, Model as SysJobModel};
use crate::entity::sys_job_log::{Column as JobLogColumn, Model as SysJobLogModel};
use crate::repository::sys_job::SysJobRepository;
use crate::repository::sys_job_log::SysJobLogRepository;
use crate::scheduler::{JobReloadSummary, JobScheduler, SchedulerError};

/// 「写 DB → 同步进程内调度器」的串行闸（b337）。
///
/// 调度器是**进程内**对象，DB 是跨进程唯一事实源，两者的一致性只能靠「同序」保证：
/// 谁最后改 DB，谁就必须最后动调度器。原实现是「读旧态 → 写 DB → 按旧态分支动调度器」，
/// 两个并发写（编辑/启停/删除）的 DB 写序与调度器动作序可以相反，终态出现
/// 「界面显示运行、调度器里没有该任务」（任务自此不再触发，直到重启）或反向
/// 「界面显示暂停、调度器仍在跑」。CAS（`WHERE status=?`）只解决**单行状态机**的原子性，
/// 解决不了「DB 写 + 调度器动作」这个两阶段配对，所以两者都要。
///
/// 用**单把**而不是按 job_id 分片：任务表是管理面低频写（人工 CRUD），临界区只有
/// 一次事务 + 一次内存调用；分片锁在 `delete_jobs` 这类多键场景还要排序加锁才不会死锁，
/// 复杂度换不到实际吞吐。
///
/// b573：跨实例的 DB 写序另由共享写闸 `write_guard::job_write_key()` 串行化（锁序统一
/// 为进程内 `JOB_SCHED_GATE` 先、共享写闸后），防止跨实例并发编辑覆盖 / 双删重复审计 /
/// 同名唯一冲突退化；各实例进程内调度器仍靠启动装载与备份恢复 resync 收敛。
static JOB_SCHED_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// P3 修复: 定时任务枚举值白名单校验
/// misfire_policy: "1"=立即执行, "2"=执行一次, "3"=放弃执行（可选，默认 "3"）
/// concurrent: "0"=允许, "1"=禁止（可选，默认 "1"）
/// status: "0"=正常, "1"=暂停（可选）
fn validate_job_enum(
    misfire_policy: Option<&str>,
    concurrent: Option<&str>,
    status: Option<&str>,
) -> Result<(), ServiceError> {
    if let Some(m) = misfire_policy
        && m != "1"
        && m != "2"
        && m != "3"
    {
        return Err(ServiceError::bad_request(&pick_owned(
            format!("misfire_policy 必须为 1/2/3，当前值: {}", m),
            format!("misfire_policy must be 1/2/3, got: {}", m),
        )));
    }
    if let Some(c) = concurrent
        && c != "0"
        && c != "1"
    {
        return Err(ServiceError::bad_request(&pick_owned(
            format!("concurrent 必须为 0(允许) 或 1(禁止)，当前值: {}", c),
            format!("concurrent must be 0 (allow) or 1 (forbid), got: {}", c),
        )));
    }
    if let Some(s) = status
        && s != "0"
        && s != "1"
    {
        return Err(ServiceError::bad_request(&pick_owned(
            format!("status 必须为 0(正常) 或 1(暂停)，当前值: {}", s),
            format!("status must be 0 (normal) or 1 (paused), got: {}", s),
        )));
    }
    Ok(())
}

// ==================== DTO ====================

/// 任务查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub job_name: Option<String>,
    pub job_group: Option<String>,
    pub status: Option<String>,
    /// 创建时间区间起点（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 创建时间区间终点（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&JobQueryDto> for PageDomain {
    fn from(dto: &JobQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

/// 新增任务 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobAddDto {
    #[garde(length(chars, min = 1, max = 64))]
    pub job_name: String,
    #[garde(length(chars, max = 64))]
    pub job_group: String,
    #[garde(length(chars, min = 1, max = 500))]
    pub invoke_target: String,
    /// 校验上限与**列宽**对齐（64）：`m20260719_000001` 已对全部安装形态把该列收窄到 64，
    /// 若此处仍按 255 放行，65~255 字符的表达式会通过校验后落库报错（500）
    #[garde(length(chars, min = 1, max = crate::common::constants::CRON_EXPRESSION_MAX_LEN))]
    pub cron_expression: String,
    #[garde(skip)]
    pub misfire_policy: Option<String>,
    #[garde(skip)]
    pub concurrent: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 修改任务 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobEditDto {
    #[garde(skip)]
    pub job_id: i64,
    #[garde(length(chars, min = 1, max = 64))]
    pub job_name: String,
    #[garde(length(chars, max = 64))]
    pub job_group: String,
    #[garde(length(chars, min = 1, max = 500))]
    pub invoke_target: String,
    /// 校验上限与**列宽**对齐（64）——理由同 [`JobAddDto::cron_expression`]
    #[garde(length(chars, min = 1, max = crate::common::constants::CRON_EXPRESSION_MAX_LEN))]
    pub cron_expression: String,
    #[garde(skip)]
    pub misfire_policy: Option<String>,
    #[garde(skip)]
    pub concurrent: Option<String>,
    #[garde(skip)]
    pub status: Option<String>,
    #[garde(length(chars, max = 500))]
    pub remark: Option<String>,
}

/// 状态切换 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobStatusDto {
    #[garde(skip)]
    pub job_id: i64,
    #[garde(length(chars, min = 1, max = 1))]
    pub status: String,
}

/// 立即执行 DTO
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobRunDto {
    #[garde(skip)]
    pub job_id: i64,
    #[garde(length(chars, max = 64))]
    pub job_group: String,
}

/// 日志查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobLogQueryDto {
    #[serde(default = "default_page_num")]
    pub page_num: u64,
    #[serde(default = "default_page_size")]
    pub page_size: u64,
    /// 排序字段（前端表头 prop，camelCase/snake_case 均可；经列白名单映射后生效，
    /// 未命中白名单回退默认排序，绝不透传任意列）
    #[serde(default)]
    pub order_by_column: Option<String>,
    /// 排序方向 asc / ascending / desc / descending（缺省 desc）
    #[serde(default)]
    pub is_asc: Option<String>,
    pub job_name: Option<String>,
    pub job_group: Option<String>,
    pub status: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&JobLogQueryDto> for PageDomain {
    fn from(dto: &JobLogQueryDto) -> Self {
        // 动态排序透传：先 sanitize（格式白名单），列级白名单在 service 查询时解析
        let mut page = PageDomain {
            page_num: dto.page_num,
            page_size: dto.page_size,
            order_by_column: dto.order_by_column.clone(),
            is_asc: dto.is_asc.clone(),
        };
        page.sanitize_order_fields();
        page
    }
}

// ==================== VO ====================

/// 手动执行的结局 VO（b415）。
///
/// 存在理由：`POST /monitor/job/run` 过去只回「已受理」，任务失败（目标未注册、任务体报错、
/// 超时）时界面照样弹绿色「执行成功」——用户点一次什么也没验证到。现在把真实结局带回：
/// - `completed=false`：任务体在等待窗口内没跑完（仍以 `sys_job_log` 为准）
/// - 失败结局直接以 4xx + 原因返回（前端 request 层统一弹错，页面不得再报成功）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct JobRunReportVo {
    /// 任务是否已在等待窗口内跑完
    pub completed: bool,
    /// 与 `sys_job_log.job_message` 同源的说明（成功为任务返回消息 + 耗时）
    pub message: String,
}

/// 手动执行等待结局的窗口（秒）。
///
/// 取值依据：调度器任务体上限 `TASK_TIMEOUT_SECS = 60`，加 10s 给日志落库与锁释放收尾；
/// 必须**显著小于**路由层 120s 止损（b140），否则请求会先被路由超时掐断，
/// 用户看到 504 而任务其实跑完了——那是把"结局已知"又变回"结局未知"。
const MANUAL_RUN_WAIT_SECS: u64 = 70;

/// 任务响应 VO（在 SysJobModel 基础上增加 nextValidTime 计算字段）
#[derive(Debug, Clone, Serialize, TS, ToSchema)]
#[serde(rename_all = "camelCase")]
#[ts(export, rename_all = "camelCase")]
pub struct JobVo {
    #[serde(flatten)]
    #[ts(flatten)]
    pub job: SysJobModel,
    /// 下次执行时间（根据 cron_expression 计算，cron 非法时为 None）
    ///
    /// **时区语义与同行的 `createTime` / `updateTime` 不同**（b458）：
    /// - `createTime`/`updateTime` 来自 DB naive（UTC），经 `datetime::serialize_opt`
    ///   输出 `…T…Z`；
    /// - 本字段是 **`scheduler.timezone` 的墙钟串**（`2026-12-04 03:00:00`，无时区标记），
    ///   由 `format_tz_wallclock` 产出（b335 订正 croner 契约后引入）。
    ///
    /// 两种形态共存 ⇒ 前端 `parseTime` 会走**不同分支**（`T` 按 UTC 转本地；空格按本地
    /// 直接取用）。`scheduler.timezone != 浏览器时区` 时，本字段的显示必然偏移
    /// （实测 `Asia/Shanghai` 墙钟在 `UTC+0` 浏览器上差 8 小时）。
    ///
    /// 所以本字段**必须**与 `schedulerTimezone` 一起消费：前端据它决定按哪个时区解释，
    /// 而不是让 `parseTime` 猜。
    #[ts(optional)]
    pub next_valid_time: Option<String>,
    /// `nextValidTime` 所属时区（IANA 名，如 `Asia/Shanghai` / `UTC`）。
    ///
    /// 与 [`Self::next_valid_time`] **成对出现**：只有墙钟串而没有时区名，消费者只能
    /// 猜（猜测的结果在跨时区部署上必然错一边）。`nextValidTime` 为 `None` 时本字段
    /// 仍会下发——前端据此可以提示"当前调度时区"，不必再单独查配置。
    pub scheduler_timezone: String,
}

impl JobVo {
    /// 从 Model 构造，自动计算 nextValidTime（b321：时区与调度器同源）
    pub fn from_model(job: SysJobModel, tz: chrono_tz::Tz) -> Self {
        let next_valid_time = job
            .cron_expression
            .as_ref()
            .and_then(|cron| calc_next_valid_time(cron, tz));
        Self {
            job,
            next_valid_time,
            // b458：墙钟串必须自带"这是哪个时区的墙钟"，否则前端只能猜
            scheduler_timezone: tz.name().to_string(),
        }
    }
}

/// 解析 cron 表达式，返回下次执行时间的字符串
///
/// 使用 `croner::Cron::from_str` 解析（与 tokio-cron-scheduler 内部使用的 cron 解析库一致）
/// 成功时返回 `Some("YYYY-MM-DD HH:MM:SS")`
/// 失败时返回 None
///
/// b321：`tz` 与注册路径同源（`[scheduler].timezone`）——cron 字段按该时区墙钟解释。
/// b335（推翻 b309 的"find_next_occurrence 给 UTC 瞬间"前提）：croner 4.0.1 的
/// `CronDateTime::resolve_civil` 契约明确返回**入参时区墙钟**（源码用
/// `self.timezone().from_local_datetime(&naive)`）。因此 `find_next_occurrence` 返回的
/// `dt` 已是 `tz` 墙钟，直接格式化即可；旧实现二次 `with_timezone(&Local)` 会把展示
/// 拖到**进程本地时区**——容器默认 TZ=UTC 时，配 `Asia/Shanghai` 的 03:00 显示成前一天
/// 19:00，而调度器实际按 03:00 触发（"页面显示 19:00、实际 03:00 触发"，与 b321 注释
/// 声称的"展示与注册同源"直接矛盾）。
pub fn calc_next_valid_time(cron_str: &str, tz: chrono_tz::Tz) -> Option<String> {
    next_valid_time_with(cron_str, tz, chrono::Utc::now())
}

/// b335：纯函数化下次执行时间，`now` 由调用方注入以便固定 base 做时区可证伪测试。
/// `dt` 已是 `tz` 墙钟（见上文 croner 契约），直接格式化，**不再转 Local**。
pub fn next_valid_time_with(
    cron_str: &str,
    tz: chrono_tz::Tz,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<String> {
    // 与调度器装载同一解析入口（含 Quartz 归一 + `Seconds::Required`）：
    // 此前后者用默认 `Cron::from_str` 接受 5 字段，API 放行但调度器装载失败（b81 §10 N-23）。
    match crate::common::cron_compat::parse_cron(cron_str) {
        Ok(cron) => cron
            .find_next_occurrence(&now.with_timezone(&tz), false)
            .ok()
            // `find_next_occurrence` 返回 `DateTime<Tz>`（配置时区墙钟，b335 源码核实）
            // ⇒ 走 `format_tz_wallclock`（带类型名字，DB naive 传不进来的那支），
            // 不再就地 `.format()`：后者与「VO 显示 UTC 裸串」的守卫字形重合。
            .map(|dt| crate::common::datetime::format_tz_wallclock(&dt)),
        Err(_) => None,
    }
}

// ==================== Service ====================

/// 允许排序的任务列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖任务业务展示列（主键、名称、分组、调用目标、cron 表达式、状态、创建时间）；
/// `tenant_id` / `del_flag` / 操作审计列（create_by / update_by / update_time / remark）
/// 等内部列不开放动态排序。
const JOB_SORTABLE_COLUMNS: &[(&str, JobColumn)] = &[
    ("job_id", JobColumn::JobId),
    ("job_name", JobColumn::JobName),
    ("job_group", JobColumn::JobGroup),
    ("invoke_target", JobColumn::InvokeTarget),
    ("cron_expression", JobColumn::CronExpression),
    ("status", JobColumn::Status),
    ("create_time", JobColumn::CreateTime),
];

/// 允许排序的任务日志列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖日志业务展示列（主键、任务名、分组、调用目标、状态、创建时间）；
/// `tenant_id` 与大文本列（job_message / exception_info）不开放动态排序。
const JOB_LOG_SORTABLE_COLUMNS: &[(&str, JobLogColumn)] = &[
    ("job_log_id", JobLogColumn::JobLogId),
    ("job_name", JobLogColumn::JobName),
    ("job_group", JobLogColumn::JobGroup),
    ("invoke_target", JobLogColumn::InvokeTarget),
    ("status", JobLogColumn::Status),
    ("create_time", JobLogColumn::CreateTime),
];

/// 定时任务 Service
///
/// 持有 Repository + Scheduler 引用，CRUD 操作同步调度器
pub struct SysJobService {
    job_repo: SysJobRepository,
    job_log_repo: SysJobLogRepository,
    scheduler: Arc<JobScheduler>,
    /// 共享态存储（b573：跨实例任务管理写闸 `job_write_key`）
    store: Arc<dyn crate::shared_store::SharedStore>,
}

impl SysJobService {
    pub fn new(
        db: DatabaseConnection,
        scheduler: Arc<JobScheduler>,
        store: Arc<dyn crate::shared_store::SharedStore>,
    ) -> Self {
        Self {
            job_repo: SysJobRepository::new(db.clone()),
            job_log_repo: SysJobLogRepository::new(db),
            scheduler,
            store,
        }
    }

    /// 获取数据库连接引用（用于事务）
    fn db(&self) -> &DatabaseConnection {
        self.job_repo.base().db()
    }

    /// **invoke_target 档位闸**（b144，多租户铁律的直接落点）。
    ///
    /// 为什么创建/编辑也要判（执行侧已有同一道闸）：只判执行侧会留下一类"任务能建、
    /// 每次执行都失败"的行——失败写在 `sys_job_log` 里，管理员看到的是调度器报错，
    /// 而不是"这条目标本来就不该由租户任务触发"。早拒给出可执行的纠正信息。
    ///
    /// 判据本身住在 `scheduler::registry::tenant_may_invoke`（纯函数），两处共用，
    /// 不得在此重写一份档位表（两份实现必漂）。
    /// **invoke_target 存在性闸**（b415）：创建/编辑时就拒绝一个注册表里根本没有的目标。
    ///
    /// 立案：`execute_inner` 的文档写着"创建侧给早拒（不让任务建成一条永远失败的行）"，
    /// 但创建侧只判了**档位**（`guard_invoke_target`），没判**存在性**——
    /// `invoke_target=noSuchTask.run` 能建成功（200「新增成功」，列表里状态正常），
    /// 之后每一轮触发都在 `sys_job_log` 里失败，用户毫无察觉。
    /// 注册表是编译期静态注册的（启动时建表），"现在不存在"等价于"永远不存在"，
    /// 因此这里可以安全早拒；执行侧的 `invoke_target_not_found` 仍是最后防线
    /// （防"存量行指向后来被移除的目标"这种版本演进场景）。
    ///
    /// 顺序：先档位（403，不泄露目标是否存在）再存在性（400 点名）——与执行侧同序。
    fn guard_invoke_target_exists(invoke_target: &str) -> Result<(), ServiceError> {
        if crate::scheduler::registry::has(invoke_target) {
            return Ok(());
        }
        Err(ServiceError::bad_request(&crate::tr!(
            "error.job.invoke_target_not_found",
            target = invoke_target
        )))
    }

    fn guard_invoke_target(job_tid: i64, invoke_target: &str) -> Result<(), ServiceError> {
        if crate::scheduler::registry::tenant_may_invoke(job_tid, invoke_target) {
            return Ok(());
        }
        tracing::warn!(
            tenant_id = job_tid,
            target = invoke_target,
            "拒绝保存定时任务：invoke_target 属平台专属，租户任务不得触发"
        );
        Err(ServiceError::forbidden(&crate::tr!(
            "error.job.invoke_target_platform_only",
            target = invoke_target
        )))
    }

    /// 分页查询任务列表
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户任务；None（平台 0）不过滤。
    pub async fn get_job_page(
        &self,
        query: JobQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<JobVo>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<sys_job::Entity>(prop, JOB_SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let (rows, total) = self
            .job_repo
            .find_page_filtered(
                offset,
                limit,
                query.job_name.as_deref(),
                query.job_group.as_deref(),
                query.status.as_deref(),
                time_range.begin,
                time_range.end,
                tenant_scope,
                sort,
            )
            .await?;

        let tz = self.scheduler.timezone();
        let vos = rows.into_iter().map(|j| JobVo::from_model(j, tz)).collect();
        Ok((vos, total))
    }

    /// 查询任务详情（内部/无操作人上下文：不过滤，如 oper_log 变更前快照）
    ///
    /// 多租户：对外详情接口请使用 `get_job_by_id_scoped`（租户用户跨租户不可见）。
    pub async fn get_job_by_id(&self, job_id: i64) -> Result<JobVo, ServiceError> {
        let job = self
            .job_repo
            .find_active_by_id(job_id, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;
        Ok(JobVo::from_model(job, self.scheduler.timezone()))
    }

    /// 查询任务详情（多租户过滤）
    ///
    /// tenant_scope=Some(tid) 时跨租户任务视为不存在（404），避免越权读取详情。
    pub async fn get_job_by_id_scoped(
        &self,
        job_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<JobVo, ServiceError> {
        let job = self
            .job_repo
            .find_active_by_id(job_id, tenant_scope)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;
        Ok(JobVo::from_model(job, self.scheduler.timezone()))
    }

    /// 新增任务
    ///
    /// 1. 校验 DTO
    /// 2. 校验 cron 合法性
    /// 3. job_name + job_group 查重
    /// 4. INSERT
    /// 5. 若 status='0' 调用 scheduler.add_job
    pub async fn add_job(
        &self,
        dto: JobAddDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysJobModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // P3 修复: 枚举值白名单校验
        validate_job_enum(
            dto.misfire_policy.as_deref(),
            dto.concurrent.as_deref(),
            dto.status.as_deref(),
        )?;

        // cron 合法性校验（时区与调度器同源：字段语义 = [scheduler].timezone）
        if calc_next_valid_time(&dto.cron_expression, self.scheduler.timezone()).is_none() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.job.cron_invalid"
            )));
        }
        // b144：档位闸。新建行的归属租户就是操作者，故用 operator_tid；
        // 与执行侧（`scheduler::execute_inner`）共用 `registry::tenant_may_invoke` 一份判据。
        Self::guard_invoke_target(operator_tid, &dto.invoke_target)?;
        Self::guard_invoke_target_exists(&dto.invoke_target)?;

        // b337：查重（check-then-act）与「插入 → 注册调度器」同闸——两个并发同名新建
        // 原本都能通过查重；新行 id 虽然后生成，但插入提交后到 add_job 之间若被并发删除，
        // 仍会留下"已删任务还在调度器里"的错位。
        let _gate = JOB_SCHED_GATE.lock().await;
        // b573：进程内闸之后再抢跨实例共享写闸，锁序固定；覆盖查重 → 插入 → 调度器注册。
        let _job_guard = crate::common::write_guard::acquire_job_write(&self.store).await?;

        // 查重
        if let Some(_existing) = self
            .job_repo
            .find_by_name_and_group(&dto.job_name, &dto.job_group)
            .await?
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.job.name_exists"
            )));
        }

        let now = crate::common::datetime::now_naive();
        let status = dto.status.unwrap_or_else(|| "0".to_string());
        let model = sys_job::ActiveModel {
            // 多租户 Phase 2：定时任务归属操作者租户（平台管理员=0，租户管理员=其 tid）
            tenant_id: Set(operator_tid),
            job_name: Set(dto.job_name),
            job_group: Set(dto.job_group),
            invoke_target: Set(dto.invoke_target),
            cron_expression: Set(Some(dto.cron_expression)),
            misfire_policy: Set(Some(dto.misfire_policy.unwrap_or_else(|| "3".to_string()))),
            concurrent: Set(Some(dto.concurrent.unwrap_or_else(|| "1".to_string()))),
            status: Set(Some(status.clone())),
            create_by: Set(Some(operator.to_string())),
            create_time: Set(Some(now)),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            remark: Set(dto.remark),
            del_flag: Set(Some("0".to_string())),
            ..Default::default()
        };

        let job_repo = self.job_repo.clone();
        let job = self
            .db()
            .transaction::<_, SysJobModel, ServiceError>(|txn| {
                let job_repo = job_repo.clone();
                let model = model.clone();
                let operator = operator.to_string();
                Box::pin(async move {
                    let job = match job_repo.base().insert_conn(txn, model).await {
                        Ok(j) => j,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.job.name_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };
                    // 审计合规域：INSERT 变更留痕（同事务提交/回滚，失败令业务一并回滚）
                    crate::service::sys_audit_change_service::audit_insert(
                        txn,
                        "sys_job",
                        &job.job_id.to_string(),
                        &job,
                        None, // add_job 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(job)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("任务新增事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;

        // status='0' 时注册到调度器（容错：失败仅 warn，不阻断 DB 已提交的插入）
        // 与 edit_job/delete_jobs/change_status 保持一致：DB 为 source of truth，重启后调度器从 DB 恢复
        if status == "0"
            && let Err(e) = self.scheduler.add_job(&job).await
        {
            tracing::warn!(
                job_id = job.job_id,
                error = %e,
                "add_job: 调度器 add_job 失败，DB 已插入，重启后调度器从 DB 恢复"
            );
        }

        Ok(job)
    }

    /// 修改任务
    ///
    /// 1. 校验 DTO
    /// 2. 查询任务存在
    /// 3. 校验 cron 合法性
    /// 4. UPDATE
    /// 5. 若 status='0' 调用 scheduler.update_job（若 status='1' 且原 status='0' 调用 scheduler.remove_job）
    ///
    /// P1 修复: 调度器同步失败时仅记录 warn 不阻断，DB 为 source of truth，
    /// 重启后调度器从 DB 加载正确状态。与 delete_jobs/change_status 保持一致的容错策略。
    pub async fn edit_job(
        &self,
        dto: JobEditDto,
        operator: &str,
        operator_tid: i64,
    ) -> Result<SysJobModel, ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // P3 修复: 枚举值白名单校验
        validate_job_enum(
            dto.misfire_policy.as_deref(),
            dto.concurrent.as_deref(),
            dto.status.as_deref(),
        )?;

        // b337：整个「读旧态 → 写库 → 同步调度器」窗口持闸（见 JOB_SCHED_GATE 注释）
        let _gate = JOB_SCHED_GATE.lock().await;
        // b573：进程内闸之后再抢跨实例共享写闸，锁序固定；覆盖读旧态 → CAS → 调度器同步。
        let _job_guard = crate::common::write_guard::acquire_job_write(&self.store).await?;

        let existing = self
            .job_repo
            .find_active_by_id(dto.job_id, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        // 多租户越权防护：只能修改本租户任务（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // cron 合法性校验（时区与调度器同源：字段语义 = [scheduler].timezone）
        if calc_next_valid_time(&dto.cron_expression, self.scheduler.timezone()).is_none() {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.job.cron_invalid"
            )));
        }
        // b144：档位闸用**行的归属租户**（不是操作者）——编辑不迁移 tenant_id，
        // 执行侧判据取的是 `job.tenant_id`，两侧必须同一个主体口径，
        // 否则会出现"平台代管时允许改、租户自己执行时被拒"的错位（AGENTS 铁律：
        // 读侧与写侧共用同一租户谓词）。
        Self::guard_invoke_target(existing.tenant_id, &dto.invoke_target)?;
        Self::guard_invoke_target_exists(&dto.invoke_target)?;

        // b573：改名/改组时在闸内预检唯一性（排除自身）；事务内唯一索引冲突仍兜底映射。
        if (dto.job_name != existing.job_name || dto.job_group != existing.job_group)
            && let Some(other) = self
                .job_repo
                .find_by_name_and_group(&dto.job_name, &dto.job_group)
                .await?
            && other.job_id != existing.job_id
        {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.job.name_exists"
            )));
        }

        let old_status = existing.status.as_deref().unwrap_or("0").to_string();
        let new_status = dto.status.clone().unwrap_or_else(|| old_status.clone());
        let job_id = existing.job_id;
        let snapshot_update_time = existing.update_time;

        // 审计合规域：变更前快照（UPDATE 前取存量行）
        let before_snapshot =
            crate::common::audit_snapshot::snapshot_or_null(&existing, "edit_job");

        let now = crate::common::datetime::now_naive();
        // b573：显式 ActiveModel 只写可更新列并刷新 update_time；不改 tenant_id /
        // create_* / del_flag，避免旧快照覆盖并发删除结果。
        let model = sys_job::ActiveModel {
            job_name: Set(dto.job_name),
            job_group: Set(dto.job_group),
            invoke_target: Set(dto.invoke_target),
            cron_expression: Set(Some(dto.cron_expression)),
            // 部分更新语义（2026-09-26 缺陷修复）：未传时保持现值，
            // 而非回落默认 "3"/"1"（否则"只改 cron/名称"的 PUT 会重置错过策略与并发策略）
            misfire_policy: Set(dto
                .misfire_policy
                .or_else(|| existing.misfire_policy.clone())),
            concurrent: Set(dto.concurrent.or_else(|| existing.concurrent.clone())),
            status: Set(Some(new_status.clone())),
            update_by: Set(Some(operator.to_string())),
            update_time: Set(Some(now)),
            // b559：未传 remark 保持现值，显式空串才清空
            remark: Set(dto.remark.or_else(|| existing.remark.clone())),
            ..Default::default()
        };

        // DB 更新：update_time 快照 CAS + 行数校验 + 回读审计（同事务提交/回滚）。
        let job_repo = self.job_repo.clone();
        let job = self
            .db()
            .transaction::<_, SysJobModel, ServiceError>(|txn| {
                let job_repo = job_repo.clone();
                let model = model.clone();
                let before_snapshot = before_snapshot.clone();
                let operator = operator.to_string();
                Box::pin(async move {
                    let time_filter = match snapshot_update_time {
                        Some(t) => JobColumn::UpdateTime.eq(t),
                        None => JobColumn::UpdateTime.is_null(),
                    };
                    let changed = match sys_job::Entity::update_many()
                        .set(model)
                        .filter(JobColumn::JobId.eq(job_id))
                        .filter(time_filter)
                        .filter(crate::common::alive::del_flag_alive_condition(
                            JobColumn::DelFlag,
                        ))
                        .exec(txn)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) if crate::common::db_error::is_unique_violation(&e) => {
                            return Err(ServiceError::bad_request(&crate::tr!(
                                "error.job.name_exists"
                            )));
                        }
                        Err(e) => return Err(ServiceError::from(e)),
                    };
                    if changed.rows_affected != 1 {
                        let alive = job_repo.find_active_by_id_conn(txn, job_id).await?;
                        return Err(if alive.is_some() {
                            ServiceError::bad_request(&crate::tr!("error.job.conflict"))
                        } else {
                            ServiceError::not_found(&crate::tr!("error.task.not_found"))
                        });
                    }
                    let saved = job_repo
                        .find_active_by_id_conn(txn, job_id)
                        .await?
                        .ok_or_else(|| {
                            ServiceError::not_found(&crate::tr!("error.task.not_found"))
                        })?;
                    // 审计合规域：UPDATE 变更留痕（同事务提交/回滚）
                    crate::service::sys_audit_change_service::audit_update(
                        txn,
                        "sys_job",
                        &saved.job_id.to_string(),
                        &before_snapshot,
                        &saved,
                        None, // edit_job 签名仅携带操作人用户名，ID 由回查补齐
                        Some(operator.as_str()),
                    )
                    .await?;
                    Ok(saved)
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("任务编辑事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                        .with_source(db_err)
                }
            })?;

        // 同步调度器（容错：失败仅 warn，不阻断 DB 已提交的修改）
        // 与 delete_jobs/change_status 保持一致：DB 为 source of truth，重启后调度器从 DB 恢复
        if new_status == "0" {
            // 新状态为运行 → 更新调度器（remove + add）
            if let Err(e) = self.scheduler.update_job(&job).await {
                tracing::warn!(
                    job_id = job.job_id,
                    error = %e,
                    "edit_job: 调度器 update_job 失败，DB 已更新，重启后调度器从 DB 恢复"
                );
            }
        } else if old_status == "0" {
            // 旧状态为运行，新状态为暂停 → 移除调度器
            if let Err(e) = self.scheduler.remove_job(job.job_id).await {
                tracing::warn!(
                    job_id = job.job_id,
                    error = %e,
                    "edit_job: 调度器 remove_job 失败，DB 已更新为暂停，重启后生效"
                );
            }
        }

        Ok(job)
    }

    /// 批量删除任务
    ///
    /// 1. 遍历 job_ids
    /// 2. 查询任务存在
    /// 3. 事务内批量 soft_delete（P0-76：原子化，避免部分删除）
    /// 4. 事务提交后移除调度器中的任务（若 status='0'）
    ///
    /// REGRESS-003：软删除时重命名 job_name 为 `{original}_deleted_{job_id}`，
    /// 释放 uk_sys_job_name_group 唯一索引，避免无法重新创建同名任务。
    ///
    /// C-06：job_name 预查询移入事务内，使用同一 conn 查询并执行软删除，
    /// 消除"事务外预查询 → 事务内删除"的 TOCTOU 竞态窗口。
    pub async fn delete_jobs(
        &self,
        job_ids: Vec<i64>,
        operator: &str,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        if job_ids.is_empty() {
            return Ok(());
        }
        // b342：去重保序——`?ids=5,5` 是合法幂等入参，原形状会对同一任务软删两次并写两条
        // 审计（第二次 freed_key 基于已改名的行，读起来像"删了两个任务"）。
        let job_ids = crate::common::batch_ids::dedupe_preserving_order(&job_ids);
        let job_repo = self.job_repo.clone();
        let operator = operator.to_string();
        // b337：删除与启停/编辑共用一把闸。否则「删除先提交、启停的 add_job 后执行」
        // 会让一个已软删的任务留在调度器里持续触发（执行时按 id 捞不到行，只剩告警噪音）。
        let _gate = JOB_SCHED_GATE.lock().await;
        // b573：进程内闸之后再抢跨实例共享写闸，锁序固定；覆盖批量读取 → 软删 → 审计 → 移除调度器。
        let _job_guard = crate::common::write_guard::acquire_job_write(&self.store).await?;
        // 事务保证：预查询 + 批量软删除原子化（预查询移入事务内，消除 TOCTOU 竞态 C-06）
        // 事务返回需要从调度器移除的 job_id 列表（status='0' 的任务）
        let to_remove_from_scheduler: Vec<i64> = self
            .db()
            .transaction::<_, Vec<i64>, ServiceError>(|txn| {
                let job_ids_inner = job_ids.clone();
                let operator = operator.clone();
                let mut running_jobs: Vec<i64> = Vec::new();
                async move {
                    // b339：批删预查询从逐 id 点查收敛成一条 `IN (...)`（同 sys_post 批删）。
                    // 事务持锁时间不再随 id 数线性放大。
                    // b342：不再"静默跳过不存在的 id"——原语会让"勾 3 条、其中 1 条已被
                    // 别人删掉"返回成功而实际只删了 2 条（静默部分成功，与
                    // `delete_dict_types`/`delete_posts`/`delete_users` 的整体拒绝语义相反）。
                    // 入参已在函数入口去重保序，故一次 `get` 失败即"不存在/已删"。
                    let existing_by_id: std::collections::HashMap<i64, _> = job_repo
                        .find_active_by_ids_conn(txn, &job_ids_inner)
                        .await?
                        .into_iter()
                        .map(|m| (m.job_id, m))
                        .collect();
                    for job_id in &job_ids_inner {
                        // 预查询任务存在性及状态（事务内批量结果，消除 TOCTOU 竞态 C-06）
                        let Some(job) = existing_by_id.get(job_id) else {
                            return Err(ServiceError::not_found(&format!(
                                "{}: {}",
                                crate::tr!("error.common.not_found"),
                                job_id
                            )));
                        };
                        {
                            // 多租户越权防护：任一所选任务跨越操作者租户即整体拒绝（平台操作者放行）
                            if !crate::common::tenant::tenant_allowed(operator_tid, job.tenant_id) {
                                return Err(ServiceError::forbidden(&crate::tr!(
                                    "error.common.forbidden"
                                )));
                            }
                            let status = job.status.as_deref().unwrap_or("1");
                            if status == "0" {
                                running_jobs.push(*job_id);
                            }
                            let renamed = crate::common::soft_delete_key::freed_key(
                                &job.job_name,
                                *job_id,
                                64,
                            );
                            let deleted = job_repo
                                .soft_delete_with_rename_conn(txn, *job_id, renamed)
                                .await?;
                            // b573：实际影响行数不足即整批回滚（含审计），防并发双删
                            // 重复记账与改写删除时刻。
                            if deleted.rows_affected != 1 {
                                return Err(ServiceError::not_found(&format!(
                                    "{}: {}",
                                    crate::tr!("error.common.not_found"),
                                    job_id
                                )));
                            }
                            // 审计合规域：DELETE 变更留痕（同事务提交/回滚）
                            crate::service::sys_audit_change_service::audit_delete(
                                txn,
                                "sys_job",
                                &job_id.to_string(),
                                job,
                                None, // delete_jobs 签名仅携带操作人用户名，ID 由回查补齐
                                Some(operator.as_str()),
                            )
                            .await?;
                        }
                    }
                    Ok(running_jobs)
                }
                .boxed()
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(se) => se,
                sea_orm::TransactionError::Connection(db_err) => {
                    tracing::error!("任务删除事务连接错误: {}", db_err);
                    ServiceError::internal(&crate::tr!("error.common.tx_failed"))
                }
            })?;

        // 事务提交成功后，移除调度器中的任务
        // 若此处失败，任务已在 DB 中软删除，重启后不会加载，不影响一致性
        for job_id in &to_remove_from_scheduler {
            if let Err(e) = self.scheduler.remove_job(*job_id).await {
                tracing::warn!("调度器移除任务失败 job_id={}: {}", job_id, e);
            }
        }
        Ok(())
    }

    /// 切换任务状态
    ///
    /// 1→0: update_job（先加新再摘旧，摘除失败回滚；无旧注册时等价 add_job）
    /// 0→1: remove_job
    ///
    /// P1 修复: 调度器同步失败时仅记录 warn 不阻断，DB 为 source of truth，
    /// 重启后调度器从 DB 加载正确状态。与 delete_jobs 保持一致的容错策略。
    pub async fn change_status(
        &self,
        dto: JobStatusDto,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        crate::common::i18n::validate(&dto)?;
        // b144 A4：`status` 只有长度校验（`min=1,max=1`），任意单字节字符都能写库。
        // 调度器只识别 0↔1 两种转移，于是 `status="9"` 会落进一个**没有任何分支处理**的状态：
        // 启动装载按 `find_by_status("0")` 捞不到它（= 事实上停摆），而管理端按"非 1 即运行"
        // 渲染时又显示成运行——两边口径相反且都不报错。add/edit 早就走 `validate_job_enum`，
        // 这里是唯一漏网的写入口。
        validate_job_enum(None, None, Some(dto.status.as_str()))?;

        // b337：同 `edit_job`——读旧态必须在闸内，否则两个并发启停各自基于旧快照决定
        // 调度器动作，DB 写序与动作序可能相反（见 JOB_SCHED_GATE 注释）
        let _gate = JOB_SCHED_GATE.lock().await;
        // b573：进程内闸之后再抢跨实例共享写闸，锁序固定；与编辑/删除互斥，防全字段
        // 编辑覆盖并发状态跃迁。
        let _job_guard = crate::common::write_guard::acquire_job_write(&self.store).await?;

        let existing = self
            .job_repo
            .find_active_by_id(dto.job_id, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        // 多租户越权防护：只能启停本租户任务（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, existing.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        let old_status = existing.status.as_deref().unwrap_or("1").to_string();

        // 幂等：已经是目标态 ⇒ 不写库、不动调度器（双击/重试不产生第二次副作用）
        if old_status == dto.status {
            return Ok(());
        }

        // b337：状态跃迁用**期望旧态**做 CAS（`WHERE job_id=? AND status=?`）。
        // 原实现是"读旧态 → 无条件写新态 → 按旧态分支动调度器"：两个并发启停各自
        // 基于同一旧快照（A 暂停 0→1、B 恢复 1→0），DB 写序与调度器动作序可以相反，
        // 终态出现"界面显示运行、调度器里没有该任务"（任务自此不再触发，直到重启）
        // 或"界面显示暂停、调度器仍在跑"。CAS 让**只有真正完成跃迁的那一次**拥有
        // 调度器动作权：落败方读到"已是目标态"就幂等返回，读到别的态则 409 让用户刷新。
        if !Self::cas_job_status(self.db(), dto.job_id, &old_status, &dto.status).await? {
            let now = self
                .job_repo
                .find_active_by_id(dto.job_id, None)
                .await?
                .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;
            if now.status.as_deref() == Some(dto.status.as_str()) {
                // 并发方已完成同一跃迁（并已同步调度器）⇒ 幂等成功
                return Ok(());
            }
            return Err(ServiceError::new(
                409,
                crate::tr!("error.job.status_conflict"),
            ));
        }

        // CAS 只写 status 列；调度器装载需要完整字段，重读一次（与写同库同连接池，
        // CAS 已提交 ⇒ 读到的就是本次跃迁后的行）
        let updated = self
            .job_repo
            .find_active_by_id(dto.job_id, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        // 同步调度器（容错：失败仅 warn，不阻断 DB 已提交的状态变更）
        // 与 delete_jobs 保持一致：DB 为 source of truth，重启后调度器从 DB 恢复
        if dto.status == "0" {
            // 暂停 → 运行（用跃迁后的完整行，确保 cron/并发策略等字段最新）
            // b587：经 update_job 替换注册（映射为空时等价 add_job）：若上一轮
            // 运行→暂停的 remove_job 失败，旧注册仍挂在调度器并保留在 running_jobs，
            // 直接 add_job 会覆盖记账留下孤儿旧注册（每轮双触发）；update_job 先加新
            // 再摘旧、摘除失败回滚，保证始终只有一条可见注册。
            if let Err(e) = self.scheduler.update_job(&updated).await {
                tracing::warn!(
                    job_id = dto.job_id,
                    error = %e,
                    "change_status: 调度器 update_job 失败，DB 已更新为运行，重启后生效"
                );
            }
        } else {
            // 运行 → 暂停
            if let Err(e) = self.scheduler.remove_job(dto.job_id).await {
                tracing::warn!(
                    job_id = dto.job_id,
                    error = %e,
                    "change_status: 调度器 remove_job 失败，DB 已更新为暂停，重启后生效"
                );
            }
        }

        Ok(())
    }

    /// 任务状态 CAS：仅当行仍是 `from` 且未删除时改成 `to`，返回是否真正完成跃迁。
    ///
    /// 用条件更新而不是 `write_guard`：这里要保护的是**单行字段的状态机**，
    /// 数据库本身就能提供原子性（`UPDATE … WHERE status=?`），三方言同形；
    /// 抢锁方案还要引 SharedStore 依赖且把"状态机"与"分布式锁"绑在一起，
    /// 锁过期/存储抖动会额外制造一类失败面（b129 的写闸用于"读-判断-写跨多表"）。
    pub(crate) async fn cas_job_status(
        db: &sea_orm::DatabaseConnection,
        job_id: i64,
        from: &str,
        to: &str,
    ) -> Result<bool, ServiceError> {
        use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
        let res = sys_job::Entity::update_many()
            .col_expr(
                JobColumn::Status,
                sea_orm::sea_query::Expr::value(to.to_string()),
            )
            .col_expr(
                JobColumn::UpdateTime,
                sea_orm::sea_query::Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(JobColumn::JobId.eq(job_id))
            .filter(JobColumn::Status.eq(from))
            // b475：sys_job.del_flag 可空（建表 .char().default("0") 无 NOT NULL）——
            // 裸 eq("0") 会让 NULL 存活任务的 CAS 恒落败（列值 NULL ≠ '0'），
            // 表现为"任务在列表里看得见却永远启停不了"。用共享 NULL-safe 谓词。
            .filter(crate::common::alive::del_flag_alive_condition(
                JobColumn::DelFlag,
            ))
            .exec(db)
            .await?;
        Ok(res.rows_affected == 1)
    }

    /// 手动执行一次
    ///
    /// 1. 校验 DTO
    /// 2. 查询任务存在
    /// 3. 验证 job_group 一致
    /// 4. scheduler.run_once
    pub async fn run_job_once(
        &self,
        dto: JobRunDto,
        operator_tid: i64,
    ) -> Result<JobRunReportVo, ServiceError> {
        crate::common::i18n::validate(&dto)?;

        let job = self
            .job_repo
            .find_active_by_id(dto.job_id, None)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        // 多租户越权防护：只能手动执行本租户任务（平台操作者放行）
        if !crate::common::tenant::tenant_allowed(operator_tid, job.tenant_id) {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }

        // 验证 job_group 一致
        if job.job_group != dto.job_group {
            return Err(ServiceError::bad_request(&crate::tr!(
                "error.job.group_mismatch"
            )));
        }

        // 受理结果必须如实回报：`concurrent='1'` 的任务正在跑时，调度器不会派发第二次，
        // 旧实现无论派发与否都回 200，前端弹「执行成功」而实际一次都没跑（㊺ 不可观测的成功）。
        let Some(report_rx) = self.scheduler.run_once_observed(&job).await? else {
            return Err(ServiceError::conflict(&crate::tr!("error.job.busy")));
        };

        // b415：连**执行结局**一起如实回报。任务体本身有 60s 上限（`TASK_TIMEOUT_SECS`），
        // 等待窗口取 70s（= 上限 + 落库/释放锁余量），仍远小于路由层 120s 止损；
        // 因此"任务没跑成"在绝大多数情况下能当场告诉用户，而不是塞进日志里等他自己翻。
        match tokio::time::timeout(
            std::time::Duration::from_secs(MANUAL_RUN_WAIT_SECS),
            report_rx,
        )
        .await
        {
            Ok(Ok(report)) if !report.failed => Ok(JobRunReportVo {
                completed: true,
                message: report.message,
            }),
            Ok(Ok(report)) => Err(ServiceError::bad_request(&crate::tr!(
                "error.job.run_failed",
                reason = report.message
            ))),
            // 发送端随 panic 一起 drop：任务执行被中断（panic 已被 execute_with_logging 拦住
            // 并落了 job_log，这里只负责把"中断"这个结局告知调用方）
            Ok(Err(_)) => Err(ServiceError::internal(&crate::tr!(
                "error.job.run_interrupted"
            ))),
            // 理论上不可达（任务体 60s 上限 < 70s 窗口）：超时按"仍在执行"如实回报，
            // 不假装成功，也不把已经派发出去的任务说成失败。
            Err(_) => Ok(JobRunReportVo {
                completed: false,
                message: crate::tr!(
                    "msg.scheduler.run_still_running",
                    secs = MANUAL_RUN_WAIT_SECS
                ),
            }),
        }
    }

    /// 分页查询任务日志
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户日志；None（平台 0）不过滤。
    pub async fn get_job_log_page(
        &self,
        query: JobLogQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysJobLogModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_job_log::Entity>(
                prop,
                JOB_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let (rows, total) = self
            .job_log_repo
            .find_page_filtered(
                offset,
                limit,
                query.job_name.as_deref(),
                query.job_group.as_deref(),
                query.status.as_deref(),
                // b431：区间两端口径统一走 parse_query_range（本地日→UTC、空白即不限、
                // 倒置 400），与列表/导出其余 24 处同源
                time_range.begin,
                time_range.end,
                tenant_scope,
                sort,
            )
            .await?;

        Ok((rows, total))
    }

    /// 批量删除任务日志
    ///
    /// 多租户越权防护：任一所选日志跨越操作者租户即整体拒绝（平台操作者放行）。
    pub async fn delete_job_logs(
        &self,
        ids: Vec<i64>,
        operator_tid: i64,
    ) -> Result<(), ServiceError> {
        let existing = self.job_log_repo.find_by_ids(&ids).await?;
        if existing
            .iter()
            .any(|l| !crate::common::tenant::tenant_allowed(operator_tid, l.tenant_id))
        {
            return Err(ServiceError::forbidden(&crate::tr!(
                "error.common.forbidden"
            )));
        }
        self.job_log_repo.delete_by_ids(ids).await?;
        Ok(())
    }

    /// 清空任务日志
    ///
    /// 多租户隔离：平台操作者清空全部，租户管理员仅清空本租户日志。
    pub async fn clean_job_logs(&self, operator_tid: i64) -> Result<(), ServiceError> {
        self.job_log_repo
            .clean_all(crate::common::tenant::tenant_scope(operator_tid))
            .await?;
        Ok(())
    }

    // ==================== G-09：定时任务运行统计报表 ====================

    /// 运行报表窗口默认天数
    pub const JOB_STATS_DEFAULT_DAYS: u32 = 7;
    /// 运行报表窗口上限天数（防一次性聚合过大窗口）
    pub const JOB_STATS_MAX_DAYS: u32 = 30;
    /// 报表数据源行数上界（防失控表拖垮接口；超过上界时仅聚合最近 200000 行并置
    /// truncated=true 提示缩小窗口/先清日志；恰好等于上界不算截断）
    const JOB_STATS_MAX_ROWS: u64 = 200_000;

    /// 定时任务运行统计报表（G-09：成功率趋势 / 耗时分布 / 失败 TOP 的数据源）
    ///
    /// 聚合口径：
    /// - 成功/失败按 `status`（"0"/"1"）；
    /// - 耗时聚合只用 `duration_ms` 非 NULL 行（G-09 新列；存量旧行为 NULL，跳过不造假）；
    /// - 按天分桶用**服务器本地日期**（与 `parse_query_date` 的"本地日"过滤口径对称，
    ///   UTC 存储时间经 `Local` 换算归桶）；
    /// - 失败 TOP 取失败次数前 10 的 job_name。
    ///
    /// 多租户：tenant_scope=Some(tid) 仅本租户；None（平台 0）不过滤。
    pub async fn get_job_log_stats(
        &self,
        days: Option<u32>,
        tenant_scope: Option<i64>,
    ) -> Result<JobLogStatsVo, ServiceError> {
        let days = days
            .unwrap_or(Self::JOB_STATS_DEFAULT_DAYS)
            .clamp(1, Self::JOB_STATS_MAX_DAYS);
        // 窗口起点 = 本地今天往前推 (days-1) 天的本地 00:00 对应 UTC 瞬间
        // （b346：today 走 `datetime::today_local` 单源，与全仓其它"今日/近 N 天"同一入口）
        let today_local = crate::common::datetime::today_local();
        let window_start_local = today_local
            .checked_sub_signed(chrono::Duration::days((days - 1) as i64))
            .ok_or_else(|| {
                ServiceError::bad_request(&crate::tr!("error.job.stats_window_overflow"))
            })?;
        // b241：窗口起点走 b239 的三态单一事实源（起点 Earliest）——此前 `.single()` 把
        // 午夜切换时区（如 America/Santiago）那一天的 00:00 折成解析失败 ⇒ 整个 stats 接口 400。
        // 传日期串复用 parse_local_date_to_utc_naive_with_bias（内部含空档逐分钟探测）。
        let begin_utc = crate::common::datetime::parse_local_date_to_utc_naive_with_bias(
            &window_start_local.format("%Y-%m-%d").to_string(),
            crate::common::datetime::LocalBias::Earliest,
        )
        .ok_or_else(|| ServiceError::bad_request(&crate::tr!("error.job.stats_window_parse")))?;

        // b708：多取 1 行用于**精确**判定截断（恰好等于上界不是截断），且仓储按
        // 最新优先返回——截断时保留最近 max_rows 条而不是最旧的一批。
        let mut rows = self
            .job_log_repo
            .find_window_for_stats(
                begin_utc,
                Self::JOB_STATS_MAX_ROWS.saturating_add(1),
                tenant_scope,
            )
            .await?;
        let truncated = cap_job_stats_rows(&mut rows, Self::JOB_STATS_MAX_ROWS);
        let mut vo = aggregate_job_stats(rows, days, today_local);
        vo.truncated = truncated;
        Ok(vo)
    }

    /// 导出任务列表（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅导出本租户任务；None（平台 0）不过滤。
    pub async fn export_jobs(
        &self,
        query: JobQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<JobVo>, ServiceError> {
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<sys_job::Entity>(prop, JOB_SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let (rows, _) = self
            .job_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.job_name.as_deref(),
                query.job_group.as_deref(),
                query.status.as_deref(),
                time_range.begin,
                time_range.end,
                tenant_scope,
                sort,
            )
            .await?;

        let tz = self.scheduler.timezone();
        let vos = rows.into_iter().map(|j| JobVo::from_model(j, tz)).collect();
        Ok(vos)
    }

    /// 导出任务日志列表（受 EXPORT_MAX_ROWS 限制，避免无上限查询导致 OOM）
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅导出本租户日志；None（平台 0）不过滤。
    pub async fn export_job_logs(
        &self,
        query: JobLogQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<SysJobLogModel>, ServiceError> {
        // 导出与页面列表同序：动态排序白名单解析口径一致
        let page = PageDomain::from(&query);
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_job_log::Entity>(
                prop,
                JOB_LOG_SORTABLE_COLUMNS,
            )
            .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });
        let range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let (rows, _) = self
            .job_log_repo
            .find_page_filtered(
                0,
                crate::common::page::EXPORT_MAX_ROWS,
                query.job_name.as_deref(),
                query.job_group.as_deref(),
                query.status.as_deref(),
                // b431：与列表同源（空白即不限、倒置 400），导出不得自成一套口径
                range.begin,
                range.end,
                tenant_scope,
                sort,
            )
            .await?;

        Ok(rows)
    }

    /// 获取调度器引用（用于启动初始化时 load_from_db）
    pub fn scheduler(&self) -> &Arc<JobScheduler> {
        &self.scheduler
    }

    /// 获取任务 Repository 引用（用于启动初始化时 load_from_db）
    pub fn job_repo(&self) -> &SysJobRepository {
        &self.job_repo
    }

    /// 备份恢复之后的调度器重同步（见 [`JobScheduler::reload_jobs`] 的三种错位）。
    ///
    /// 放在 service 侧而不是 handler 里拼 repo/scheduler：调度器与任务仓储的配对关系
    /// 是本模块的私有不变量（`SysJobService::new` 把它们绑在一起），让调用方各取一次
    /// 就可能出现"用 A 库的连接装载、摘掉的是 B 调度器"的形状。
    ///
    /// b477：必须与 add/edit/delete/change_status 共用 `JOB_SCHED_GATE`。此前这是唯一
    /// **不持闸**的调度器写入口：恢复链逐条 remove 旧注册期间，管理页的 `edit_job`
    /// （持闸）可能已经 add 了新 guid，随后 `load_from_db_with` 再 add 一次并覆盖记账，
    /// 调度器里留下一个无人记账的旧注册 ⇒ 同一任务双注册、双倍副作用，且"暂停"只摘掉
    /// 记账内的那一个。形状锁 `every_scheduler_mutating_entry_holds_the_gate` 已把本入口
    /// 纳入成员表（漏登记即红）。
    pub async fn resync_jobs_after_restore(&self) -> Result<JobReloadSummary, SchedulerError> {
        let _gate = JOB_SCHED_GATE.lock().await;
        // b573：与任务管理写共用共享写闸，锁序同上；存储不可用映射为调度器内部错误。
        let _job_guard = crate::common::write_guard::acquire_job_write(&self.store)
            .await
            .map_err(|e| SchedulerError::SchedulerInternal(e.message))?;
        self.scheduler.reload_jobs(&self.job_repo).await
    }
}

// ==================== G-09：运行统计报表 VO 与聚合 ====================

/// 运行报表单日聚合桶
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobStatsDailyVo {
    /// 日期（服务器本地时区 `YYYY-MM-DD`）
    pub date: String,
    /// 当日执行总数
    pub total: u64,
    /// 当日成功数（status="0"）
    pub success: u64,
    /// 当日失败数（status="1"）
    pub failed: u64,
    /// 当日成功率（百分数 0-100，1 位小数；total=0 时为 0.0）
    pub success_rate: f64,
    /// 当日平均耗时 ms（仅 duration_ms 非 NULL 行参与；无样本为 0）
    pub avg_ms: u64,
}

/// 运行报表失败 TOP 条目
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobFailureTopVo {
    pub job_name: String,
    pub failed_count: u64,
}

/// 运行报表总 VO（`GET /monitor/jobLog/stats`）
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct JobLogStatsVo {
    /// 统计窗口天数（1-30，调用方传参 clamp 后回显）
    pub window_days: u32,
    /// 窗口内日志总数
    pub total: u64,
    /// 窗口内成功总数
    pub success: u64,
    /// 窗口内失败总数
    pub failed: u64,
    /// 总成功率（百分数 0-100，1 位小数；total=0 时为 0.0）
    pub success_rate: f64,
    /// 平均耗时 ms（仅 duration_ms 非 NULL 行参与；无样本为 0）
    pub avg_ms: u64,
    /// 最大单次耗时 ms（仅 duration_ms 非 NULL 行；无样本为 0）
    pub max_ms: u64,
    /// 行数截断标记：窗口内行数**超过**行数上界（仅聚合最近 200000 行）时为 true
    /// （提示缩小窗口或先清理历史日志）
    pub truncated: bool,
    /// 按天序列（含空天补零，窗口完整连续）
    pub daily: Vec<JobStatsDailyVo>,
    /// 失败 TOP 10（按失败次数降序）
    pub top_failures: Vec<JobFailureTopVo>,
}

/// 纯函数：按上界截断报表数据源并返回是否真的超出上界（b708）。
///
/// 调用方多取 1 行用于精确判定：`len == max_rows` 表示恰好取完窗口内全部行，
/// 不是截断；`len > max_rows` 才截断到上界并返回 true。仓储已按最新优先排序，
/// 因此截断丢弃的是最早的行。
fn cap_job_stats_rows(rows: &mut Vec<SysJobLogModel>, max_rows: u64) -> bool {
    if rows.len() as u64 > max_rows {
        rows.truncate(max_rows as usize);
        true
    } else {
        false
    }
}

/// 纯函数：把窗口内调度日志行按本地日期分桶聚合（G-09）
///
/// 应用层聚合（非 SQL GROUP BY date(...)）：三方言日期函数分叉（SQLite date() /
/// MySQL DATE() / PostgreSQL date_trunc），应用层聚合零方言差异且本纯函数可直接单测；
/// 窗口完整性（空天补零）由 `days` + `today_local` 保证。
/// 耗时聚合只取 `duration_ms` 非 NULL 行（存量旧行为 NULL 跳过，不编造 0 拉低均值）；
/// 负值按脏数据防御性跳过。
fn aggregate_job_stats(
    rows: Vec<SysJobLogModel>,
    days: u32,
    today_local: chrono::NaiveDate,
) -> JobLogStatsVo {
    use std::collections::HashMap;

    /// 单日桶累加器
    struct Bucket {
        total: u64,
        success: u64,
        failed: u64,
        dur_ms_sum: u64,
        dur_samples: u64,
    }
    let mut daily_map: HashMap<chrono::NaiveDate, Bucket> = HashMap::new();
    let mut failure_map: HashMap<String, u64> = HashMap::new();

    let mut total = 0u64;
    let mut success = 0u64;
    let mut failed = 0u64;
    let mut dur_ms_sum = 0u64;
    let mut dur_samples = 0u64;
    let mut max_ms = 0u64;

    for row in rows {
        let is_success = row.status.as_deref() == Some("0");
        let is_failed = row.status.as_deref() == Some("1");
        total += 1;
        if is_success {
            success += 1;
        } else if is_failed {
            failed += 1;
        }
        // 本地日期归桶（UTC 存储时间 → 服务器本地日）；实现收在 `datetime::local_day_date`
        // 单源（b346：本文件此前自己写了一遍 `Local.from_utc_datetime`，与 dashboard /
        // 报表看板的日界口径各写各的，改一处不会连带另一处）。
        let local_date = row.create_time.map(crate::common::datetime::local_day_date);
        if let Some(d) = local_date {
            let bucket = daily_map.entry(d).or_insert(Bucket {
                total: 0,
                success: 0,
                failed: 0,
                dur_ms_sum: 0,
                dur_samples: 0,
            });
            bucket.total += 1;
            if is_success {
                bucket.success += 1;
            } else if is_failed {
                bucket.failed += 1;
            }
            if let Some(ms) = row.duration_ms.filter(|v| *v >= 0) {
                bucket.dur_ms_sum += ms as u64;
                bucket.dur_samples += 1;
            }
        }
        if is_failed {
            *failure_map.entry(row.job_name.clone()).or_insert(0) += 1;
        }
        if let Some(ms) = row.duration_ms.filter(|v| *v >= 0) {
            let ms = ms as u64;
            dur_ms_sum += ms;
            dur_samples += 1;
            if ms > max_ms {
                max_ms = ms;
            }
        }
    }

    // 按窗口生成完整日期序列（空天补零）
    let mut daily = Vec::with_capacity(days as usize);
    for i in (0..days).rev() {
        let date = today_local - chrono::Duration::days(i as i64);
        let (b_total, b_success, b_failed, b_sum, b_n) = match daily_map.get(&date) {
            Some(b) => (b.total, b.success, b.failed, b.dur_ms_sum, b.dur_samples),
            None => (0, 0, 0, 0, 0),
        };
        daily.push(JobStatsDailyVo {
            date: date.format("%Y-%m-%d").to_string(),
            total: b_total,
            success: b_success,
            failed: b_failed,
            success_rate: rate_percent(b_success, b_total),
            avg_ms: b_sum.checked_div(b_n).unwrap_or(0),
        });
    }

    // 失败 TOP 10（失败次数降序，次数并列按名称字典序稳定排序）
    let mut top: Vec<(String, u64)> = failure_map.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top.truncate(10);

    JobLogStatsVo {
        window_days: days,
        total,
        success,
        failed,
        success_rate: rate_percent(success, total),
        avg_ms: dur_ms_sum.checked_div(dur_samples).unwrap_or(0),
        max_ms,
        truncated: false,
        daily,
        top_failures: top
            .into_iter()
            .map(|(job_name, failed_count)| JobFailureTopVo {
                job_name,
                failed_count,
            })
            .collect(),
    }
}

/// 成功率（百分数 0-100，1 位小数；total=0 → 0.0）
fn rate_percent(success: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((success as f64 / total as f64) * 1000.0).round() / 10.0
}

#[cfg(test)]
mod job_stats_tests {
    use super::*;
    use crate::entity::sys_job_log;

    /// 构造一条调度日志（聚合测试数据源）
    fn log_row(
        job_name: &str,
        status: &str,
        duration_ms: Option<i64>,
        create_time: Option<chrono::NaiveDateTime>,
    ) -> sys_job_log::Model {
        sys_job_log::Model {
            tenant_id: 0,
            job_log_id: 0,
            job_name: job_name.to_string(),
            job_group: "DEFAULT".to_string(),
            invoke_target: "test.target".to_string(),
            job_message: None,
            status: Some(status.to_string()),
            exception_info: None,
            duration_ms,
            create_time,
        }
    }

    #[test]
    fn test_aggregate_basic_rates_and_duration() {
        let now_utc = chrono::Utc::now().naive_utc();
        let rows = vec![
            log_row("job_a", "0", Some(100), Some(now_utc)),
            log_row("job_a", "0", Some(200), Some(now_utc)),
            log_row("job_a", "1", Some(900), Some(now_utc)),
            log_row("job_b", "0", None, Some(now_utc)), // 无耗时样本：不参与 avg
        ];
        let today = chrono::Local::now().date_naive();
        let vo = aggregate_job_stats(rows, 3, today);
        assert_eq!(vo.total, 4);
        assert_eq!(vo.success, 3);
        assert_eq!(vo.failed, 1);
        assert_eq!(vo.success_rate, 75.0);
        // 耗时均值只取 3 个样本：(100+200+900)/3 = 400
        assert_eq!(vo.avg_ms, 400);
        assert_eq!(vo.max_ms, 900);
        // 失败 TOP：job_a 1 次
        assert_eq!(vo.top_failures.len(), 1);
        assert_eq!(vo.top_failures[0].job_name, "job_a");
        // 窗口完整：3 天序列且最后一天 = 今天（4 条全落今日）
        assert_eq!(vo.daily.len(), 3);
        assert_eq!(vo.daily[2].total, 4);
        assert_eq!(vo.daily[2].avg_ms, 400);
        // 空天补零
        assert_eq!(vo.daily[0].total, 0);
        assert_eq!(vo.daily[0].success_rate, 0.0);
    }

    #[test]
    fn test_aggregate_empty_window() {
        let today = chrono::Local::now().date_naive();
        let vo = aggregate_job_stats(Vec::new(), 1, today);
        assert_eq!(vo.total, 0);
        assert_eq!(vo.success_rate, 0.0);
        assert_eq!(vo.avg_ms, 0);
        assert_eq!(vo.max_ms, 0);
        assert_eq!(vo.daily.len(), 1);
        assert!(vo.top_failures.is_empty());
        assert!(!vo.truncated);
    }

    #[test]
    fn test_aggregate_skips_negative_duration() {
        let now_utc = chrono::Utc::now().naive_utc();
        let rows = vec![
            // 未知 status：计数但不入成功/失败；耗时统计独立于 status（成败皆有耗时语义）
            log_row("job_x", "9", Some(50), Some(now_utc)),
            // 负耗时（脏数据）：不参与耗时聚合
            log_row("job_x", "0", Some(-5), Some(now_utc)),
        ];
        let today = chrono::Local::now().date_naive();
        let vo = aggregate_job_stats(rows, 1, today);
        assert_eq!(vo.total, 2);
        assert_eq!(vo.success, 1);
        assert_eq!(vo.failed, 0);
        assert_eq!(
            vo.avg_ms, 50,
            "负耗时脏数据不得参与均值（有效样本仅 50ms 一条）"
        );
        assert_eq!(vo.max_ms, 50);
    }

    #[test]
    fn test_rate_percent_edge() {
        assert_eq!(rate_percent(0, 0), 0.0);
        assert_eq!(rate_percent(1, 3), 33.3);
        assert_eq!(rate_percent(2, 3), 66.7);
        assert_eq!(rate_percent(3, 3), 100.0);
    }

    /// b708：截断判定边界——恰等于上界不是截断（不再误报 truncated），
    /// 超出 1 行才截断并保留列表头部的**最新**行（仓储按最新优先返回）。
    #[test]
    fn test_cap_job_stats_rows_exact_boundary_and_truncation() {
        let now = chrono::Utc::now().naive_utc();
        let make = |name: &str| log_row(name, "0", Some(1), Some(now));

        let mut exact = vec![make("newest"), make("older")];
        assert!(!cap_job_stats_rows(&mut exact, 2), "恰等于上界不得误报截断");
        assert_eq!(exact.len(), 2);

        let mut over = vec![make("newest"), make("middle"), make("oldest")];
        assert!(cap_job_stats_rows(&mut over, 2), "超出上界必须报截断");
        assert_eq!(over.len(), 2);
        assert_eq!(over[0].job_name, "newest", "截断必须丢弃尾部较旧的行");
        assert_eq!(over[1].job_name, "middle");
    }
}

// ==================== 单元测试 ====================

#[cfg(test)]
mod tests {
    use super::*;

    /// b241 形状锁：stats 窗口起点必须走 b239 三态单一事实源（Earliest），
    /// 不得回退成 `and_local_timezone(Local).single()`（午夜 DST 切换时区整条接口 400）。
    #[test]
    fn job_stats_window_uses_three_state_helper() {
        let raw = include_str!("sys_job_service.rs");
        let at = raw.find("pub async fn get_job_log_stats(").unwrap();
        let end = raw[at..].find("\n    }").unwrap() + at;
        let body = &raw[at..end];
        assert!(
            body.contains("parse_local_date_to_utc_naive_with_bias"),
            "stats 窗口起点必须委托 parse_local_date_to_utc_naive_with_bias"
        );
        assert!(
            !body.contains("and_local_timezone"),
            "stats 窗口起点不得再用 and_local_timezone(Local).single()"
        );
    }

    #[test]
    fn test_calc_next_valid_time_valid() {
        // 标准 5 段 cron（cron crate 默认 5 段：分 时 日 月 周）
        let result = calc_next_valid_time("0 * * * * *", chrono_tz::UTC);
        // 验证有效 cron 表达式应返回 Some（避免 if let 静默通过 None）
        assert!(
            result.is_some(),
            "有效 cron 表达式 '0 * * * * *' 应返回 Some"
        );
        // 6 段 cron（含秒）或 5 段 cron，只要能解析就返回 Some
        if let Some(time) = result {
            assert!(time.contains(":"));
            // 时间格式应为 "YYYY-MM-DD HH:MM:SS"
            assert_eq!(
                time.len(),
                19,
                "时间格式应为 YYYY-MM-DD HH:MM:SS（19 字符）"
            );
        }
    }

    #[test]
    fn test_calc_next_valid_time_invalid() {
        let result = calc_next_valid_time("invalid cron expression", chrono_tz::UTC);
        assert!(result.is_none());
    }

    /// b335：cron 下次执行时间的展示必须是**配置时区墙钟**（与调度器 `find_next_occurrence`
    /// 语义同源），不得二次转进程 Local。固定 base + 配置 `America/New_York`（与本机
    /// Local=GMT+8 明确不同），当前实现若退回 `with_timezone(&Local)` 会显示 16:00 ⇒ 本测红。
    #[test]
    fn next_valid_time_is_configured_timezone_wall_clock_not_process_local() {
        use chrono::TimeZone;
        let now = chrono::Utc
            .with_ymd_and_hms(2026, 11, 25, 12, 0, 0)
            .unwrap();
        let ny = chrono_tz::America::New_York;
        // croner 返回入参时区墙钟：now 在 NY 是 07:00，下次 03:00 是次日 11-26 03:00 NY。
        assert_eq!(
            next_valid_time_with("0 0 3 * * *", ny, now).as_deref(),
            Some("2026-11-26 03:00:00"),
            "展示必须是 [scheduler].timezone 墙钟；若显示 16:00 说明二次转了进程 Local（TZ=UTC 部署会错）"
        );
        // 反证：同一 instant 转 GMT+8 是 16:00，与期望不同 ⇒ 断言不是恒真。
        let as_local_naive = now
            .with_timezone(&ny) // 07:00 NY
            .with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap());
        assert_ne!(as_local_naive.format("%H").to_string(), "03");
    }

    /// b335 形状锁：`next_valid_time_with` 不得再用 `with_timezone(&Local)`——
    /// croner 返回的是 tz 墙钟，二次转换会把展示拖到进程本地时区（容器 TZ=UTC 时错位 8h）。
    #[test]
    fn next_valid_time_never_converts_to_process_local() {
        let raw = include_str!("sys_job_service.rs");
        let at = raw.find("pub fn next_valid_time_with(").unwrap();
        let end = raw[at..].find("\n}").unwrap() + at;
        let body = &raw[at..end];
        assert!(
            !body.contains("with_timezone(&chrono::Local)"),
            "展示路径不得二次 with_timezone(&Local)：croner 已返回配置时区墙钟"
        );
    }

    /// b458：`JobVo` 必须**同时**下发 `schedulerTimezone` —— 墙钟串没有时区名时
    /// 消费者只能猜，而猜的结果在跨时区部署上必然错一边。
    ///
    /// 立的案（真机取证）：`/monitor/job/list` 返回
    /// `createTime: "2026-12-03T06:42:06Z"`（UTC 时刻）+ `nextValidTime: "2026-12-04 03:00:00"`
    /// （`[scheduler].timezone` 墙钟）——**同一行两种时区语义**。前端 `parseTime` 对
    /// 前者按 UTC 转本地、对后者按本地直接取用；`scheduler.timezone=Asia/Shanghai`
    /// 而浏览器在 `UTC+0` 时，后者显示 03:00 而真实本地时刻是前一天 19:00（差 8 小时，
    /// 且数字看起来完全正常）。
    ///
    /// 判据：`from_model` 产出的 VO 必须带**非空**且**等于入参 tz** 的时区名，
    /// 且 `nextValidTime` 为 `None` 时也要下发（前端据此提示"当前调度时区"）。
    #[test]
    fn job_vo_always_carries_scheduler_timezone_next_to_wallclock() {
        use chrono::TimeZone;
        // 造一个最小 model：只要 cron_expression，其余字段不影响本判据
        let mut job = crate::entity::sys_job::Model {
            job_id: 1,
            job_name: "b458".to_string(),
            job_group: "DEFAULT".to_string(),
            invoke_target: "noop".to_string(),
            cron_expression: Some("0 0 3 * * *".to_string()),
            misfire_policy: Some("1".to_string()),
            concurrent: Some("0".to_string()),
            status: Some("0".to_string()),
            remark: None,
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            tenant_id: 0,
            del_flag: Some("0".to_string()),
        };

        // ① 墙钟串 + 时区名必须成对出现（不同时区名都要正确回填）
        for (tz, expect_name) in [
            (chrono_tz::Asia::Shanghai, "Asia/Shanghai"),
            (chrono_tz::UTC, "UTC"),
            (chrono_tz::America::New_York, "America/New_York"),
        ] {
            let vo = JobVo::from_model(job.clone(), tz);
            assert_eq!(
                vo.scheduler_timezone, expect_name,
                "schedulerTimezone 必须等于调度器时区（消费者据此解释 nextValidTime）"
            );
            assert!(
                vo.next_valid_time.is_some(),
                "合法 cron 必须算出下次执行时间（{expect_name}）"
            );
        }

        // ② cron 非法 ⇒ nextValidTime 为 None，但时区名**仍要下发**
        //    （前端要能提示"当前调度时区"，不该因为算不出下次时间就丢掉这个信息）
        job.cron_expression = Some("not a cron".to_string());
        let vo = JobVo::from_model(job.clone(), chrono_tz::Asia::Shanghai);
        assert!(vo.next_valid_time.is_none(), "非法 cron 不得算出时间");
        assert_eq!(
            vo.scheduler_timezone, "Asia/Shanghai",
            "nextValidTime 为 None 时仍必须下发调度时区（否则前端无法标注/解释）"
        );

        // ③ cron 为空 ⇒ 同上
        job.cron_expression = None;
        let vo = JobVo::from_model(job, chrono_tz::UTC);
        assert!(vo.next_valid_time.is_none());
        assert_eq!(vo.scheduler_timezone, "UTC", "无 cron 时也要下发时区名");

        // ④ 反向控制组：序列化后的 JSON 必须真的带这个键（字段被 #[serde(skip)] 掉
        //    或改名时会静默丢失，而 Rust 侧类型检查完全看不出来）
        let json = serde_json::to_value(JobVo::from_model(
            crate::entity::sys_job::Model {
                job_id: 2,
                job_name: "b458".to_string(),
                job_group: "DEFAULT".to_string(),
                invoke_target: "noop".to_string(),
                cron_expression: Some("0 0 3 * * *".to_string()),
                misfire_policy: Some("1".to_string()),
                concurrent: Some("0".to_string()),
                status: Some("0".to_string()),
                remark: None,
                create_by: None,
                create_time: None,
                update_by: None,
                update_time: None,
                tenant_id: 0,
                del_flag: Some("0".to_string()),
            },
            chrono_tz::Asia::Shanghai,
        ))
        .expect("VO 必须可序列化");
        assert_eq!(
            json.get("schedulerTimezone").and_then(|v| v.as_str()),
            Some("Asia/Shanghai"),
            "JSON 必须发出 schedulerTimezone（camelCase）：{json}"
        );
        // 同一 JSON 里 createTime 的形态是 UTC+Z（与 nextValidTime 的墙钟形态不同），
        // 两者并存正是"必须带时区名"的理由。
        let _ = chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0);
    }

    #[test]
    fn test_calc_next_valid_time_matches_scheduler_contract() {
        // 种子 crons（Quartz 风格）在 API 侧也必须算得出下次时间，否则"启用任务"会先被
        // 本 service 的 `calc_next_valid_time(...).is_none()` 分支拒绝，与调度器能力不一致。
        assert!(calc_next_valid_time("0/10 * * * * ?", chrono_tz::UTC).is_some());
        assert!(calc_next_valid_time("0 0 3 * * ?", chrono_tz::UTC).is_some());
        // 5 字段在调度器装载侧必失败，API 侧不得再放行（口径单一事实源）。
        assert!(calc_next_valid_time("0 3 * * *", chrono_tz::UTC).is_none());
    }

    #[test]
    fn test_job_vo_from_model() {
        let job = SysJobModel {
            tenant_id: 0,
            job_id: 1,
            job_name: "test".to_string(),
            job_group: "DEFAULT".to_string(),
            invoke_target: "demoTask.demoNoParams".to_string(),
            cron_expression: Some("0 * * * * *".to_string()),
            misfire_policy: Some("3".to_string()),
            concurrent: Some("1".to_string()),
            status: Some("0".to_string()),
            create_by: None,
            create_time: None,
            update_by: None,
            update_time: None,
            remark: None,
            del_flag: Some("0".to_string()),
        };

        let vo = JobVo::from_model(job, chrono_tz::UTC);
        assert_eq!(vo.job.job_id, 1);
        // 验证 from_model 正确传递 job 各字段
        assert_eq!(vo.job.job_name, "test");
        assert_eq!(vo.job.invoke_target, "demoTask.demoNoParams");
        assert_eq!(vo.job.cron_expression, Some("0 * * * * *".to_string()));
        assert_eq!(vo.job.status, Some("0".to_string()));
        // next_valid_time 可能是 Some 或 None（取决于 cron 是否可解析）
        // 但 from_model 不应改变 job 原始字段
    }

    /// b337：状态 CAS 的真库语义——只有"期望旧态"匹配才跃迁；陈旧快照必须落败，
    /// 已删除行不得被命中；同一跃迁重复执行第二次也落败（幂等判据由此成立）。
    #[tokio::test]
    async fn cas_job_status_only_wins_from_expected_state() {
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        for (id, status) in [(9101i64, "0"), (9102i64, "1")] {
            let sql = format!(
                "INSERT INTO sys_job (tenant_id, job_id, job_name, job_group, invoke_target, \
                 cron_expression, misfire_policy, concurrent, status, create_by, create_time, \
                 update_by, update_time, remark, del_flag) VALUES (0, {id}, 'b337-job-{id}', \
                 'DEFAULT', 'demoTask.demoNoParams', '0 0 3 * * *', '3', '1', '{status}', 'seed', \
                 '2026-11-26 00:00:00', 'seed', '2026-11-26 00:00:00', '', '0')"
            );
            db.execute_unprepared(&sql).await.expect("插入任务行");
        }

        // 期望态不符（陈旧快照）⇒ 不写
        assert!(
            !SysJobService::cas_job_status(&db, 9101, "1", "0")
                .await
                .expect("cas"),
            "旧态为 0 时以 from=1 发起必须落败"
        );
        // 期望态相符 ⇒ 跃迁成功
        assert!(
            SysJobService::cas_job_status(&db, 9101, "0", "1")
                .await
                .expect("cas"),
            "旧态匹配时 CAS 必须成功"
        );
        // 同一跃迁再来一次 ⇒ 落败（并发双方只有一方拿到调度器动作权）
        assert!(
            !SysJobService::cas_job_status(&db, 9101, "0", "1")
                .await
                .expect("cas"),
            "同一 from→to 第二次必须落败（幂等由调用方的重读判据兜住）"
        );
        // 已删除行不得被 CAS 命中
        db.execute_unprepared("UPDATE sys_job SET del_flag='2' WHERE job_id=9102")
            .await
            .expect("软删");
        assert!(
            !SysJobService::cas_job_status(&db, 9102, "1", "0")
                .await
                .expect("cas"),
            "已软删的行不得被状态 CAS 改回"
        );

        let row = db
            .query_one_raw(sea_orm::Statement::from_string(
                db.get_database_backend(),
                "SELECT status FROM sys_job WHERE job_id = 9101".to_string(),
            ))
            .await
            .expect("回查")
            .expect("行存在");
        assert_eq!(
            row.try_get::<String>("", "status").unwrap(),
            "1",
            "终态必须是 CAS 成功写下的值"
        );
    }

    /// b337 形状锁：`change_status` 必须"同态幂等短路 → CAS → 仅胜者动调度器"，
    /// 且冲突以 409 暴露（不得静默成功把并发吞掉）。
    #[test]
    fn change_status_uses_cas_before_touching_scheduler() {
        let src = include_str!("sys_job_service.rs");
        let at = src
            .find("pub async fn change_status(")
            .expect("change_status");
        let end = src[at..].find("\n    /// 手动执行一次").expect("函数尾") + at;
        let body = &src[at..end];
        assert!(
            body.contains("if old_status == dto.status"),
            "已是目标态必须幂等短路（重复点击不得产生第二次调度器动作）"
        );
        let cas_at = body.find("Self::cas_job_status(").expect("CAS 调用");
        let upd_at = body.find("self.scheduler.update_job(").expect("update_job");
        let rm_at = body.find("self.scheduler.remove_job(").expect("remove_job");
        assert!(
            cas_at < upd_at && cas_at < rm_at,
            "CAS 必须排在调度器动作之前（只有胜者拥有动作权）"
        );
        assert!(
            !body.contains("self.scheduler.add_job("),
            "启停注册必须走 update_job（直接 add_job 会在旧 remove 失败时覆盖记账留下双注册）"
        );
        assert!(
            body.contains("409") && body.contains("error.job.status_conflict"),
            "并发冲突必须 409 + 明确文案，不得静默成功"
        );
        assert!(
            !body.contains("self.job_repo.update(model)"),
            "不得退回无条件 UPDATE（那正是并发启停失配的成因）"
        );
    }

    /// b337 形状锁：**每一个**会动调度器的写入口都必须先持 `JOB_SCHED_GATE`，
    /// 且持闸早于任何 DB 读写（否则读到的是闸外快照，闸就白加了）。
    ///
    /// 五入口同族（add / edit / delete / change_status / resync_jobs_after_restore）——
    /// 只包住其中一个是 b203 的假绿形状：判据看着绿，漏掉的那条路径照样能把 DB 与调度器
    /// 写成相反终态。b477 补的正是第五个：备份恢复后的整体重同步此前不持闸，
    /// 与管理页 edit_job 交错时会在调度器里留下无人记账的旧注册（双注册、双倍副作用）。
    #[test]
    fn every_job_write_holds_the_scheduler_gate_before_db_access() {
        let src = include_str!("sys_job_service.rs");

        fn body_of<'a>(src: &'a str, sig: &str) -> &'a str {
            let at = src
                .find(sig)
                .unwrap_or_else(|| panic!("找不到入口 {sig}（改名后必须同步更新形状锁）"));
            let rest = &src[at..];
            let end = rest[2..]
                .find("\n    /// ")
                .map(|i| i + 2)
                .unwrap_or(rest.len());
            &rest[..end]
        }

        fn violations(src: &str) -> Vec<String> {
            let mut out = Vec::new();
            for sig in [
                "pub async fn add_job(",
                "pub async fn edit_job(",
                "pub async fn delete_jobs(",
                "pub async fn change_status(",
                "pub async fn resync_jobs_after_restore(",
            ] {
                let body = body_of(src, sig);
                let Some(gate) = body.find("JOB_SCHED_GATE.lock().await") else {
                    out.push(format!("{sig} 完全没持调度器闸"));
                    continue;
                };
                for call in [
                    "self.scheduler.add_job(",
                    "self.scheduler.remove_job(",
                    "self.scheduler.update_job(",
                    "self.scheduler.reload_jobs(",
                ] {
                    if let Some(idx) = body.find(call)
                        && gate > idx
                    {
                        out.push(format!("{sig} 先动调度器（{call}）后持闸"));
                    }
                }
                for db_op in ["find_active_by_id(", "transaction::<"] {
                    if let Some(idx) = body.find(db_op)
                        && gate > idx
                    {
                        out.push(format!("{sig} 的 {db_op} 排在持闸之前"));
                    }
                }
            }
            out
        }

        let real = violations(src);
        assert!(real.is_empty(), "调度器闸接线缺陷：{real:?}");

        // 变异自检：把闸拆掉后判据必须变红（否则这把锁只是装饰）
        let mutated = src.replace("let _gate = JOB_SCHED_GATE.lock().await;", "");
        assert_ne!(mutated, src, "变异未生效：闸语句文本已变，须同步更新形状锁");
        assert!(
            !violations(&mutated).is_empty(),
            "变异：拆掉调度器闸后判据仍绿 ⇒ 锁失效"
        );
    }

    /// b415：手动执行的结局必须回到调用方，且**创建侧就拒绝不存在的调用目标**。
    ///
    /// 两处形状各自可证伪：
    /// ① `run_job_once` 必须 `run_once_observed` + 等通道；只有 `run_once`（只知派发）
    ///    ⇒ 又回到"任务失败但界面报成功"。失败分支必须走 `bad_request`（前端弹错并带原因），
    ///    不得静默折叠成 `Ok`。
    /// ② 创建/编辑都必须过 `guard_invoke_target_exists`（3 处出现：定义 1 + add 1 + edit 1），
    ///    少一处就会有一半入口能存下"永远失败的任务行"（b415 实测：创建侧确实漏了）。
    #[test]
    fn manual_run_reports_outcome_and_create_rejects_unknown_target() {
        // 采集面用 `prod_scan`（自动剥掉 `#[cfg(test)]` 段）：本判据的字面量本身就含
        // `Self::guard_invoke_target_exists(`，直接数 `include_str!` 会把**本行自己**数进去
        // ——「判据自吞」这个坑在本仓已经踩过（b368），这里用生产码采集面从结构上避开。
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_job_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let src = prod.as_str();

        let body = crate::common::prod_scan::fn_body(src, "pub async fn run_job_once(")
            .expect("run_job_once 必须存在");
        assert!(
            body.contains("run_once_observed("),
            "必须用 run_once_observed 取结局通道（run_once 只知派发）"
        );
        assert!(
            body.contains("report_rx") && body.contains("timeout("),
            "必须带超时地等待结局通道（否则长任务会拖到路由层 124/504）"
        );
        assert!(
            body.contains("error.job.run_failed"),
            "失败结局必须以 4xx + 原因返回，不得静默 Ok"
        );
        assert!(
            body.contains("error.job.busy"),
            "闸被占用时仍要如实回报 Busy（㊺ 那条判据不能丢）"
        );

        // 计数口径：**只数调用点**（`Self::` 前缀）。判据字面本身含 `guard_invoke_target_exists(`，
        // 直接数字符串会把本行自己也数进去（4 处）；而且定义与注释都不该被算作接线点。
        assert_eq!(
            src.matches("Self::guard_invoke_target_exists(").count(),
            2,
            "add 与 edit 必须各接一次存在性闸（少一处那个入口就能存下永远失败的行）"
        );
        assert!(
            src.contains("fn guard_invoke_target_exists("),
            "存在性闸本体必须存在（防两处调用指向已删除的函数）"
        );
    }
}

/// b573：任务管理写并发/唯一冲突/CAS/软删幂等回归与形状锁。
#[cfg(test)]
mod b573_tests {
    use super::*;
    use crate::config::Settings;
    use crate::entity::sys_audit_change::{Column as AuditCol, Entity as AuditEntity};
    use crate::entity::sys_job::{Column as JobCol, Entity as JobEntity};
    use crate::service::IpLocationService;
    use crate::shared_store::{LocalStore, SharedStore};
    use crate::utils::ip_location::IpLocator;
    use sea_orm::sea_query::Expr;
    use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter};
    use std::sync::Arc;

    fn load_settings() -> Settings {
        unsafe {
            std::env::set_var(
                "JWT_SECRET",
                "a-very-long-jwt-secret-key-for-testing-32+chars",
            );
        }
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
        let path = format!("{}/config/config.toml", dir);
        Settings::from_file(&path).expect("加载 config/config.toml 失败")
    }

    async fn build_job_service(
        db: DatabaseConnection,
    ) -> (SysJobService, Arc<dyn SharedStore>, Arc<JobScheduler>) {
        let settings = Arc::new(load_settings());
        let ip_locator = Arc::new(IpLocator::new_with_xdb(
            &settings.ip_location.mmdb_path,
            &settings.ip_location.xdb_path,
            settings.ip_location.xdb_enabled,
        ));
        let store: Arc<dyn SharedStore> = Arc::new(LocalStore::new(db.clone()));
        let ip_location_service = IpLocationService::new(
            db.clone(),
            store.clone(),
            settings.clone(),
            ip_locator.clone(),
        );
        let scheduler = Arc::new(
            JobScheduler::new(db.clone(), store.clone(), ip_location_service, settings)
                .await
                .expect("调度器初始化"),
        );
        let svc = SysJobService::new(db, scheduler.clone(), store.clone());
        (svc, store, scheduler)
    }

    fn add_dto(name: &str) -> JobAddDto {
        JobAddDto {
            job_name: name.into(),
            job_group: "DEFAULT".into(),
            invoke_target: "b573Job.regression".into(),
            cron_expression: "0 0 3 * * *".into(),
            misfire_policy: Some("2".into()),
            concurrent: Some("0".into()),
            status: Some("1".into()),
            remark: Some("keep-me".into()),
        }
    }

    #[tokio::test]
    async fn b573_job_writes_unique_cas_delete_and_audit_on_migrated_db() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let (svc, _store, scheduler) = build_job_service(db.clone()).await;

        crate::scheduler::registry::register_task(
            "b573Job.regression",
            Arc::new(|| Box::pin(async { Ok("ok".to_string()) })),
        );

        let added = svc
            .add_job(add_dto("b573-job-a"), "tester", 0)
            .await
            .expect("新增任务");
        let id_a = added.job_id;
        assert!(added.create_time.is_some(), "新增必须写入 create_time");
        assert!(added.update_time.is_some(), "新增必须写入 update_time");
        assert_eq!(added.create_by.as_deref(), Some("tester"));
        assert_eq!(added.update_by.as_deref(), Some("tester"));

        let dup = svc
            .add_job(add_dto("b573-job-a"), "tester", 0)
            .await
            .expect_err("同名同组必须 400");
        assert_eq!(dup.code, 400, "重复新增应为业务 400 而非 500");

        let added_b = svc
            .add_job(add_dto("b573-job-b"), "tester", 0)
            .await
            .expect("新增第二个任务");
        let id_b = added_b.job_id;

        let old_time =
            chrono::NaiveDateTime::parse_from_str("2020-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
                .unwrap();
        JobEntity::update_many()
            .col_expr(JobCol::UpdateTime, Expr::value(Some(old_time)))
            .filter(JobCol::JobId.eq(id_a))
            .exec(&db)
            .await
            .unwrap();

        let edited = svc
            .edit_job(
                JobEditDto {
                    job_id: id_a,
                    job_name: "b573-job-a2".into(),
                    job_group: "DEFAULT".into(),
                    invoke_target: "b573Job.regression".into(),
                    cron_expression: "0 0 4 * * *".into(),
                    misfire_policy: None,
                    concurrent: None,
                    status: None,
                    remark: None,
                },
                "editor",
                0,
            )
            .await
            .expect("CAS 编辑成功");
        assert_eq!(edited.job_name, "b573-job-a2");
        assert_eq!(
            edited.create_by.as_deref(),
            Some("tester"),
            "create_by 不应被覆盖"
        );
        assert_eq!(
            edited.misfire_policy.as_deref(),
            Some("2"),
            "未传策略应保留"
        );
        assert_eq!(edited.concurrent.as_deref(), Some("0"), "未传并发应保留");
        assert_eq!(edited.status.as_deref(), Some("1"), "未传状态应保留");
        assert_eq!(edited.remark.as_deref(), Some("keep-me"), "未传备注应保留");
        let edited_time = edited.update_time.expect("update_time 应存在");
        assert!(edited_time > old_time, "编辑必须推进 update_time");

        let audit_count = |action: &'static str, pk: i64| {
            let db = db.clone();
            async move {
                AuditEntity::find()
                    .filter(AuditCol::TableName.eq("sys_job"))
                    .filter(AuditCol::RowPk.eq(pk.to_string()))
                    .filter(AuditCol::Action.eq(action))
                    .count(&db)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(audit_count("INSERT", id_a).await, 1);
        assert_eq!(audit_count("UPDATE", id_a).await, 1);

        // 改名撞同组已有任务：400 且原行不变、审计不增
        let clash = svc
            .edit_job(
                JobEditDto {
                    job_id: id_a,
                    job_name: "b573-job-b".into(),
                    job_group: "DEFAULT".into(),
                    invoke_target: "b573Job.regression".into(),
                    cron_expression: "0 0 5 * * *".into(),
                    misfire_policy: None,
                    concurrent: None,
                    status: None,
                    remark: None,
                },
                "editor",
                0,
            )
            .await
            .expect_err("改名撞唯一键必须 400");
        assert_eq!(clash.code, 400);
        let after_clash = JobEntity::find_by_id(id_a)
            .one(&db)
            .await
            .unwrap()
            .expect("任务仍在");
        assert_eq!(after_clash.job_name, "b573-job-a2");
        assert_eq!(
            after_clash.update_time,
            Some(edited_time),
            "撞码不得改写原行"
        );
        assert_eq!(audit_count("UPDATE", id_a).await, 1, "撞码不得新增审计");

        // 重复 id 批量删除去重：只记一条 DELETE 审计
        svc.delete_jobs(vec![id_a, id_a], "deleter", 0)
            .await
            .expect("批量删除应去重成功");
        let deleted_row = JobEntity::find_by_id(id_a)
            .one(&db)
            .await
            .unwrap()
            .expect("软删行仍在");
        assert_eq!(deleted_row.del_flag.as_deref(), Some("2"));
        assert!(deleted_row.job_name.contains("_deleted_"));
        assert_eq!(audit_count("DELETE", id_a).await, 1);

        let again = svc
            .delete_jobs(vec![id_a], "deleter", 0)
            .await
            .expect_err("重复删除应 404");
        assert_eq!(again.code, 404);
        assert_eq!(audit_count("DELETE", id_a).await, 1, "重复删不得重复记账");
        let second_row = JobEntity::find_by_id(id_a).one(&db).await.unwrap().unwrap();
        assert_eq!(
            second_row.update_time, deleted_row.update_time,
            "重复删不得改写删除时刻"
        );

        let edit_deleted = svc
            .edit_job(
                JobEditDto {
                    job_id: id_a,
                    job_name: "b573-job-a3".into(),
                    job_group: "DEFAULT".into(),
                    invoke_target: "b573Job.regression".into(),
                    cron_expression: "0 0 6 * * *".into(),
                    misfire_policy: None,
                    concurrent: None,
                    status: None,
                    remark: None,
                },
                "editor",
                0,
            )
            .await
            .expect_err("编辑已删任务应 404");
        assert_eq!(edit_deleted.code, 404);

        // 仓储软删 SQL 自身带存活过滤：对已软删行更新 0 行
        let repo = SysJobRepository::new(db.clone());
        let affected = repo
            .soft_delete_with_rename_conn(&db, id_a, "x_deleted_1".into())
            .await
            .unwrap()
            .rows_affected;
        assert_eq!(affected, 0, "仓储软删 SQL 必须过滤存活行");

        // 第二个任务仍存活（验证批删只命中目标 id）
        let row_b = JobEntity::find_by_id(id_b).one(&db).await.unwrap().unwrap();
        assert_eq!(row_b.del_flag.as_deref(), Some("0"));

        let _ = scheduler.shutdown().await;
    }

    #[test]
    fn job_writes_share_guard_cas_unique_and_delete_rows_contract() {
        let prod = crate::common::prod_scan::prod_file(
            "src/service/sys_job_service.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        let prod = prod.as_str();
        let guard = "acquire_job_write(&self.store)";
        for fname in [
            "add_job",
            "edit_job",
            "delete_jobs",
            "change_status",
            "resync_jobs_after_restore",
        ] {
            let body = crate::common::prod_scan::fn_body(prod, &format!("pub async fn {fname}("))
                .unwrap_or_else(|| panic!("缺函数 {fname}"));
            let local = body
                .find("JOB_SCHED_GATE.lock().await")
                .unwrap_or_else(|| panic!("{fname} 缺本地调度器闸"));
            let shared = body
                .find(guard)
                .unwrap_or_else(|| panic!("{fname} 缺共享任务写闸"));
            assert!(local < shared, "{fname} 锁序必须本地闸先于共享闸");
            assert!(
                !body.contains("update_conn(txn"),
                "{fname} 不得回退整行 update_conn"
            );
        }
        let add = crate::common::prod_scan::fn_body(prod, "pub async fn add_job(").unwrap();
        assert!(add.find(guard).unwrap() < add.find("find_by_name_and_group(").unwrap());
        assert!(add.contains("is_unique_violation"));
        assert!(add.contains("error.job.name_exists"));
        assert!(add.contains("create_time: Set(Some(now))"));
        assert!(add.contains("update_time: Set(Some(now))"));

        let edit = crate::common::prod_scan::fn_body(prod, "pub async fn edit_job(").unwrap();
        assert!(edit.find(guard).unwrap() < edit.find("find_active_by_id(").unwrap());
        assert!(edit.contains("sys_job::Entity::update_many()"));
        assert!(edit.contains("JobColumn::UpdateTime.eq("));
        assert!(edit.contains("changed.rows_affected != 1"));
        assert!(edit.contains("error.job.conflict"));
        assert!(edit.contains("error.job.name_exists"));
        assert!(edit.contains("error.task.not_found"));

        let delete = crate::common::prod_scan::fn_body(prod, "pub async fn delete_jobs(").unwrap();
        assert!(delete.contains("if job_ids.is_empty()"));
        assert!(delete.contains("deleted.rows_affected != 1"));

        let resync =
            crate::common::prod_scan::fn_body(prod, "pub async fn resync_jobs_after_restore(")
                .unwrap();
        assert!(resync.contains("SchedulerError::SchedulerInternal(e.message)"));

        let repo = crate::common::prod_scan::prod_file(
            "src/repository/sys_job.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        for sig in [
            "pub async fn soft_delete(",
            "pub async fn soft_delete_conn<",
            "pub async fn soft_delete_with_rename_conn<",
        ] {
            let start = repo.find(sig).unwrap_or_else(|| panic!("缺仓储函数 {sig}"));
            let rest = &repo[start..];
            let end = rest.find("\n    }\n").unwrap_or(rest.len());
            let text = &rest[..end];
            assert!(
                text.contains("del_flag_alive_condition"),
                "{sig} 缺存活过滤"
            );
        }
        assert!(repo.contains("pub async fn find_active_by_id_conn<"));

        let zh = include_str!("../../locales/zh-CN.yml");
        let en = include_str!("../../locales/en-US.yml");
        assert!(zh.contains("conflict: 任务已被其他操作修改或删除"));
        assert!(en.contains("conflict: The job was modified or deleted"));
    }

    /// b595：JobQueryDto 的 beginTime/endTime 必须同时作用于列表与导出（同一
    /// parse_query_range 口径），非法/倒置区间返回 400。
    #[tokio::test]
    async fn job_page_and_export_apply_create_time_range() {
        use sea_orm::ConnectionTrait;

        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("迁移后的临时库");
        db.execute_unprepared(
            "INSERT INTO sys_job (tenant_id, job_id, job_name, job_group, invoke_target, \
             cron_expression, misfire_policy, concurrent, status, create_by, create_time, \
             update_by, update_time, remark, del_flag) VALUES \
             (0, 9411, 'b595-old-job', 'DEFAULT', 'b595Job.demo', '0 0 3 * * *', '3', '1', '0', \
              'seed', '2019-06-01 00:00:00', 'seed', '2019-06-01 00:00:00', '', '0'), \
             (0, 9412, 'b595-new-job', 'DEFAULT', 'b595Job.demo', '0 0 3 * * *', '3', '1', '0', \
              'seed', '2026-06-01 12:00:00', 'seed', '2026-06-01 12:00:00', '', '0')",
        )
        .await
        .expect("插入任务时间区间测试行");
        let (svc, _store, _scheduler) = build_job_service(db).await;
        let query = || JobQueryDto {
            page_num: 1,
            page_size: 10,
            order_by_column: None,
            is_asc: None,
            job_name: Some("b595".to_string()),
            job_group: None,
            status: None,
            begin_time: Some("2026-01-01".to_string()),
            end_time: Some("2026-12-31".to_string()),
        };

        let (rows, total) = svc
            .get_job_page(query(), None)
            .await
            .expect("时间筛选任务列表应成功");
        assert_eq!(total, 1, "仅 2026 年创建的任务命中");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].job.job_id, 9412);

        let exported = svc
            .export_jobs(query(), None)
            .await
            .expect("时间筛选任务导出应成功");
        assert_eq!(exported.len(), 1, "导出必须与列表同口径");
        assert_eq!(exported[0].job.job_id, 9412);

        let mut bad = query();
        bad.begin_time = Some("2026-12-31".to_string());
        bad.end_time = Some("2026-01-01".to_string());
        let err = svc
            .get_job_page(bad, None)
            .await
            .expect_err("倒置区间必须 400");
        assert_eq!(err.code, 400, "倒置时间区间返回 400");
    }
}
