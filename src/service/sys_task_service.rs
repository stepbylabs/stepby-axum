//! 任务进度中心 Service 层
//!
//! 职责：
//! - 创建任务（pending）
//! - 更新任务进度（progress / current / total）
//! - 完成任务（success / failed）
//! - 任务分页查询 / 详情 / 批量删除
//! - 通过 WS 广播 taskProgress 事件，前端浮层组件实时显示

use std::sync::Arc;

use garde::Validate;
use sea_orm::{DatabaseConnection, Set};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use crate::common::error::ServiceError;
use crate::common::page::{PageDomain, default_page_num, default_page_size};
use crate::common::sort::{self, SortOrder};
use crate::entity::sys_task::{
    ActiveModel as SysTaskActiveModel, Column as TaskColumn, Model as SysTaskModel,
};
use crate::repository::sys_task::SysTaskRepository;
use crate::state::AppState;

// ==================== DTO ====================

/// 任务分页查询 DTO
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaskQueryDto {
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
    pub task_type: Option<String>,
    pub status: Option<String>,
    pub operator: Option<String>,
    /// 批量按任务 ID 过滤（逗号分隔，最多 [`crate::utils::MAX_ID_LIST_LEN`] 项）。
    ///
    /// 供前端进度浮层在 WS 断线重连/挂载对账时，按本地在途任务精确回查终态；
    /// 仍走租户过滤与分页白名单，不改变任务可见性边界。
    #[serde(default)]
    pub task_ids: Option<String>,
    /// 开始时间（兼容前端 addDateRange 嵌套格式 `params[beginTime]`）
    #[serde(alias = "params[beginTime]", default)]
    pub begin_time: Option<String>,
    /// 结束时间（兼容前端 addDateRange 嵌套格式 `params[endTime]`）
    #[serde(alias = "params[endTime]", default)]
    pub end_time: Option<String>,
}

impl From<&TaskQueryDto> for PageDomain {
    fn from(dto: &TaskQueryDto) -> Self {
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

/// 任务创建 DTO
///
/// P1：补齐 garde 校验（此前 task_type/task_name 无长度上限、total 无范围），
/// 任意字符串可直接入库。
#[derive(Debug, Deserialize, Validate, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TaskCreateDto {
    /// 任务类型（export/import/backup/other）
    #[garde(length(chars, min = 1, max = 20))]
    pub task_type: String,
    /// 任务名称
    #[garde(length(chars, min = 1, max = 200))]
    pub task_name: String,
    /// 任务总量（默认 0）
    #[serde(default)]
    #[garde(range(min = 0, max = 1_000_000_000))]
    pub total: i64,
    /// 操作人 user_id（P0-2：taskProgress 定向推送目标；None 表示系统任务，不推送 WS）
    #[serde(default)]
    #[garde(skip)]
    pub operator_id: Option<i64>,
}

// ==================== 辅助函数 ====================

// ==================== Service 实现 ====================

/// 允许排序的任务列白名单（数据库列名 snake_case；前端 prop 经 camel_to_snake 归一后匹配）。
///
/// 覆盖任务进度业务展示列（主键、类型、名称、状态、进度、总量、当前完成数、操作人、时间）；
/// `tenant_id` / `operator_id` 等内部列与大文本列（result_msg）不开放动态排序。
const TASK_SORTABLE_COLUMNS: &[(&str, TaskColumn)] = &[
    ("task_id", TaskColumn::TaskId),
    ("task_type", TaskColumn::TaskType),
    ("task_name", TaskColumn::TaskName),
    ("status", TaskColumn::Status),
    ("progress", TaskColumn::Progress),
    ("total", TaskColumn::Total),
    ("current", TaskColumn::Current),
    ("operator", TaskColumn::Operator),
    ("create_time", TaskColumn::CreateTime),
    ("update_time", TaskColumn::UpdateTime),
];

/// 任务取消终态（b640）。与 `success`/`failed` 同属终态，不进 `OPEN_STATUSES`。
pub const TASK_STATUS_CANCELLED: &str = "cancelled";

/// 允许的任务类型白名单。
///
/// 为什么收成白名单（b148）：`task_type` 是前端筛选与标签映射的**唯一键**。开放任意字符串
/// 的后果不是"更灵活"，而是"能入库但解释不了"——列表里既筛不出来（筛选项是有限集），
/// 也说不清是什么任务。改造前实体注释写的是 `export/import/backup/other`，而真实取值是
/// `operlog_export` 与 `replay`，**注释与代码完全对不上**，照着注释写新代码必然造出第三种写法。
///
/// 新增类型要同时改三处：本常量、前端 `task.form.taskType*` 的筛选项、实体注释。
pub const TASK_TYPES: &[&str] = &[
    "operlog_export",
    "replay",
    "async_export",
    "async_import",
    "other",
];

/// 由**域内回收器**负责孤儿收敛的任务类型（b418）。
///
/// 通用回收器（[`SysTaskService::reconcile_stale_open_tasks`]）不碰这些类型：它们有自己的
/// 陈旧线与副作用顺序（replay 的回收要同时释放录制通道，`op_recording_replay::reclaim_stale_run`），
/// 两套阈值各说各话会出现"任务已 failed 而运行仍 running"的分裂态。
///
/// **新增任务类型时必须在这里或通用面之一表态**——由
/// `tests::every_task_type_declares_an_orphan_policy` 钉住，防止再出现 b418 立案时
/// 那种"注释说各自链路负责、实际上没有任何链路"的假声明。
pub const DOMAIN_SETTLED_TASK_TYPES: &[&str] = &["replay"];

/// 孤儿未终态行的**陈旧线**（秒）。
///
/// 取值 = 30 分钟，与 `scripts/db_state_audit.py` 的"非终态滞留超 30 分钟"判据同源：
/// 同一件事（这行还有没有活的执行者）只允许一个口径，否则清理器刚收完、审计器又报 WARN。
///
/// 为什么不是更短：导出类任务在**请求内**同步收尾（读库 + 构建 xlsx，50k 行上限），
/// 合法耗时是秒到分钟级；30 分钟已远超任何合法路径，且远大于 Excel 构建的
/// `spawn_blocking` 排队时间。宁可在极慢机器上少收一轮（下一轮还会再来），也不能把
/// 另一副本正在跑的任务误判成孤儿。
pub const STALE_TASK_AFTER_SECS: u64 = 1800;

/// 周期回收的间隔（秒）：与回放孤儿回收同档（5 分钟）。
///
/// 为什么不是"只在启动时扫一次"：进程可能连续运行数周，期间的 panic（例如导出构建里
/// 的 `unwrap`）同样会让行停在 `running`——只在下次启动才收敛的话，界面会长期显示一条
/// 永不结束的假进度，任务页还会为它每 5 秒轮询一次。
pub const STALE_TASK_RECLAIM_INTERVAL_SECS: u64 = 300;

/// 回收器在后台任务族里的标签（`bg:<label>` 结局族）。
pub const STALE_TASK_RECLAIM_LABEL: &str = "sysTaskStaleReclaim";

/// 关系由编译期钳住：扫描周期必须小于陈旧线，否则孤儿跨线后仍要等一整个周期。
const _: () = assert!(STALE_TASK_RECLAIM_INTERVAL_SECS < STALE_TASK_AFTER_SECS);

/// 收敛时写入 `result_msg` 的结论文案（用户可见，必须说清"不是任务失败，是结局无人认领"）。
pub const STALE_TASK_RESULT_MSG: &str =
    "任务执行方已消失（进程重启/中断），结局无法确认，已由系统判定为失败；请重新发起";

/// 任务进度 Service
pub struct SysTaskService {
    task_repo: SysTaskRepository,
}

impl SysTaskService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            task_repo: SysTaskRepository::new(db),
        }
    }

    /// 创建任务（pending 状态）
    ///
    /// 创建后立即 WS 广播 taskProgress 事件，前端浮层组件显示进度条
    pub async fn create_task(
        &self,
        dto: TaskCreateDto,
        operator: &str,
        operator_tid: i64,
        state: &AppState,
    ) -> Result<SysTaskModel, ServiceError> {
        // P1：参数校验（task_type/task_name 长度、total 范围）
        crate::common::i18n::validate(&dto)?;
        // b148：类型必须是白名单里的一种，否则这条任务在任务中心既筛不出也解释不了
        if !TASK_TYPES.contains(&dto.task_type.as_str()) {
            return Err(ServiceError::bad_request(&format!(
                "{}: {}（{}）",
                crate::common::i18n::pick("不支持的任务类型", "Unsupported task type"),
                dto.task_type,
                TASK_TYPES.join(" / ")
            )));
        }
        let now = crate::common::datetime::now_naive();
        let am = SysTaskActiveModel {
            // 多租户 Phase 2：任务单据归属提交人/归属人租户
            tenant_id: Set(operator_tid),
            task_type: Set(dto.task_type),
            task_name: Set(dto.task_name),
            status: Set("pending".to_string()),
            progress: Set(0),
            total: Set(dto.total),
            current: Set(0),
            result_msg: Set(None),
            operator: Set(Some(operator.to_string())),
            operator_id: Set(dto.operator_id),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        };
        let model = self.task_repo.insert(am).await?;

        // P0-2 越权广播修复：taskProgress 定向推送给任务创建者（operator_id），
        // 不再全局广播避免跨用户信息泄漏；operator_id 为 None（系统任务）时不推送 WS。
        Self::push_task_progress(state, &model);
        Ok(model)
    }

    /// 更新任务进度（progress / current / total）
    ///
    /// progress 自动根据 current/total 计算（若 total > 0）
    ///
    /// b144 A5：**终态是终点**。改造前这里是"读整行 → 无条件写 `status=running`"，
    /// 于是归档任务的迟到回调/双执行者会把已经 `success`/`failed` 的行倒着改回
    /// `running`：管理端进度条从"已完成"重新走起来，而实际工作早已结束（既不是重试也
    /// 不是新任务）。判断放在 `WHERE status IN (pending, running)` 里，与写成为同一个
    /// 原子决定（AGENTS A.1 第三条——不需要额外一把锁）。
    pub async fn update_progress(
        &self,
        task_id: i64,
        current: i64,
        total: Option<i64>,
        state: &AppState,
    ) -> Result<SysTaskModel, ServiceError> {
        let existing = self
            .task_repo
            .find_by_id(task_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        let total = total.unwrap_or(existing.total).max(0);
        // b148：完成数不得越界。上报 `current > total` 时界面会出现"120 / 100"，而进度又被
        // 钳到 100——两个数互相矛盾，看的人分不清是"跑多了"还是"总量填错了"。负数同理：
        // 进度条会反向。这里按总量收敛并留一条 WARN，让越界这件事**有痕迹**而不是被抹平。
        let current = current.max(0);
        let current = if total > 0 && current > total {
            tracing::warn!(
                task_id = task_id,
                current = current,
                total = total,
                "任务进度上报超出总量：按总量收敛（调用方应修上报口径）"
            );
            total
        } else {
            current
        };
        let progress = if total > 0 {
            (((current as f64 / total as f64) * 100.0).round() as i32).clamp(0, 100)
        } else {
            existing.progress.clamp(0, 100)
        };
        let now = crate::common::datetime::now_naive();

        let written = self
            .task_repo
            .advance_progress_if_open(task_id, progress, current, total, now)
            .await?;
        match written {
            Some(model) => {
                // P0-2：定向推送给任务创建者
                Self::push_task_progress(state, &model);
                Ok(model)
            }
            // 没有行被写 ⇒ 该行已不在未结束态（或刚好被并发落终态）。**不推送**——
            // 推送会把前端浮层里已收起的进度条重新点亮。
            None => {
                let row =
                    self.task_repo.find_by_id(task_id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.task.not_found"))
                    })?;
                tracing::warn!(
                    task_id = task_id,
                    status = %row.status,
                    "任务进度更新被忽略：该行已处于终态（迟到的回调不得把已结束的任务改回 running）"
                );
                Ok(row)
            }
        }
    }

    /// 取消仍在排队（`pending`）的任务（b640）：原子 CAS `pending → cancelled`。
    ///
    /// 与 worker 的 `update_progress`（`pending → running`）互斥：`Ok(None)` 表示任务
    /// 已进入 running 或其它终态，调用方须重读现状决定 409/幂等返回。
    pub async fn cancel_pending_task(
        &self,
        task_id: i64,
        reason: String,
        state: &AppState,
    ) -> Result<Option<SysTaskModel>, ServiceError> {
        let now = crate::common::datetime::now_naive();
        let written = self
            .task_repo
            .cancel_if_pending(task_id, &reason, now)
            .await?;
        if let Some(model) = &written {
            Self::push_task_progress(state, model);
        }
        Ok(written)
    }

    /// 完成任务（success）
    ///
    /// b144 A5：同 `update_progress`——终态之间不得互相覆盖。重复完成（幂等）返回现状
    /// 且不重复推送；已失败的行**不能**被一条迟到的成功回调改成成功（那是把真实故障
    /// 洗成"这轮跑好了"，比进度条倒走更坏）。
    pub async fn complete_task(
        &self,
        task_id: i64,
        result_msg: Option<String>,
        state: &AppState,
    ) -> Result<SysTaskModel, ServiceError> {
        let existing = self
            .task_repo
            .find_by_id(task_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        let final_current = existing.total;
        let now = crate::common::datetime::now_naive();
        let written = self
            .task_repo
            .settle_if_open(task_id, "success", 100, final_current, result_msg, now)
            .await?;
        match written {
            Some(model) => {
                Self::push_task_progress(state, &model);
                Ok(model)
            }
            None => {
                let row =
                    self.task_repo.find_by_id(task_id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.task.not_found"))
                    })?;
                match row.status.as_str() {
                    // 幂等：同一任务被重复标记完成（重试、双执行者）⇒ 现状即答案
                    "success" => {
                        tracing::debug!(task_id = task_id, "任务已完成，重复 complete 幂等返回");
                    }
                    other => {
                        tracing::warn!(
                            task_id = task_id,
                            status = %other,
                            "任务 complete 被忽略：该行已落终态且不是 success（迟到的成功回调不得改写失败结论）"
                        );
                    }
                }
                Ok(row)
            }
        }
    }

    /// 标记任务失败
    ///
    /// b144 A5：同上——已成功的行不得被一条迟到的失败回调改成失败（那会把已完成的事实
    /// 抹掉，而归档文件其实已经产出）。
    pub async fn fail_task(
        &self,
        task_id: i64,
        error_msg: String,
        state: &AppState,
    ) -> Result<SysTaskModel, ServiceError> {
        let existing = self
            .task_repo
            .find_by_id(task_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;

        let now = crate::common::datetime::now_naive();
        // 进度与当前值保持原样（失败不代表"什么都没做完"，进度是事实）
        let written = self
            .task_repo
            .settle_if_open(
                task_id,
                "failed",
                existing.progress,
                existing.current,
                Some(error_msg),
                now,
            )
            .await?;
        match written {
            Some(model) => {
                Self::push_task_progress(state, &model);
                Ok(model)
            }
            None => {
                let row =
                    self.task_repo.find_by_id(task_id).await?.ok_or_else(|| {
                        ServiceError::not_found(&crate::tr!("error.task.not_found"))
                    })?;
                match row.status.as_str() {
                    "failed" => {
                        tracing::debug!(task_id = task_id, "任务已失败，重复 fail 幂等返回");
                    }
                    "cancelled" => {
                        // b640：取消后 worker 迟到的失败回调（中止/清理阶段）正常现象，
                        // 不得把 cancelled 覆盖成 failed，也不值得告警刷屏。
                        tracing::debug!(task_id = task_id, "任务已取消，忽略迟到的 fail 回调");
                    }
                    other => {
                        tracing::warn!(
                            task_id = task_id,
                            status = %other,
                            "任务 fail 被忽略：该行已落终态且不是 failed（已成功的事实不被抹掉）"
                        );
                    }
                }
                Ok(row)
            }
        }
    }

    /// 定向推送 taskProgress 到任务创建者（P0-2 越权广播修复）
    ///
    /// operator_id 为 None（系统任务/历史数据无归属用户）时不推送 WS，
    /// 任务进度仍可通过任务中心分页查询获取，不产生跨用户信息泄漏。
    fn push_task_progress(state: &AppState, model: &SysTaskModel) {
        if let Some(operator_id) = model.operator_id {
            state.broadcast_to_user(
                operator_id,
                "taskProgress",
                serde_json::json!({
                    "taskId": model.task_id,
                    "taskType": model.task_type,
                    "taskName": model.task_name,
                    "status": model.status,
                    "progress": model.progress,
                    "total": model.total,
                    "current": model.current,
                    "resultMsg": model.result_msg
                }),
            );
        }
    }

    /// 分页查询任务
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户任务；None（平台 0）不过滤。
    pub async fn get_task_page(
        &self,
        query: TaskQueryDto,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<SysTaskModel>, u64), ServiceError> {
        let page = PageDomain::from(&query);
        let offset = page.offset();
        let limit = page.limit();
        // 动态排序：白名单命中才生效，未命中/缺省由 repository 回退默认排序
        let sort = page.order_by_column.as_deref().and_then(|prop| {
            sort::resolve_column::<crate::entity::sys_task::Entity>(prop, TASK_SORTABLE_COLUMNS)
                .map(|col| SortOrder::new(col, sort::parse_direction(page.is_asc.as_deref())))
        });

        let __time_range = crate::common::datetime::parse_query_range(
            query.begin_time.as_deref(),
            query.end_time.as_deref(),
        )?;
        let begin = __time_range.begin;
        let end = __time_range.end;

        // 按 ID 批量回查：畸形/超长列表在解析阶段直接 400，不允许静默丢弃或放大成 SQL 参数。
        let task_ids = match query.task_ids.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(
                crate::utils::parse_id_list::<i64>(raw)
                    .map_err(|e| ServiceError::bad_request(&e.to_string()))?,
            ),
            _ => None,
        };

        let (rows, total) = self
            .task_repo
            .find_page_filtered(
                offset,
                limit,
                query.task_type.as_deref(),
                query.status.as_deref(),
                query.operator.as_deref(),
                task_ids.as_deref(),
                begin,
                end,
                tenant_scope,
                sort,
            )
            .await?;
        Ok((rows, total))
    }

    /// 查询任务详情
    ///
    /// 多租户：tenant_scope=Some(tid) 时跨租户任务视为不存在（404）。
    pub async fn get_task_by_id(
        &self,
        task_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<SysTaskModel, ServiceError> {
        let model = self
            .task_repo
            .find_by_id(task_id)
            .await?
            .ok_or_else(|| ServiceError::not_found(&crate::tr!("error.task.not_found")))?;
        if let Some(t) = tenant_scope
            && model.tenant_id != t
        {
            return Err(ServiceError::not_found(&crate::tr!("error.task.not_found")));
        }
        Ok(model)
    }

    /// 批量删除任务
    ///
    /// 多租户越权防护：任一所选任务跨越操作者租户即整体拒绝（平台操作者放行）。
    ///
    /// b476：与 `delete_jobs` / `delete_users` / `delete_posts` / `delete_dict_types` 同口径 ——
    /// 入参先去重保序，再要求**所有 id 都存在**（缺一即整体 400）。原实现只对"查到的行"
    /// 校验租户、缺失 id 直接放行物理删除且不去重：勾 3 条（其中 1 条已被他人删掉）返回成功
    /// 而实际只删 2 条，属"静默部分成功"，与其它批量删除的整体拒绝语义相反。
    pub async fn delete_tasks(&self, ids: Vec<i64>, operator_tid: i64) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Ok(());
        }
        // 去重保序：`?ids=5,5` 是合法幂等入参，原形状会对同一任务删两次（第二次 0 行但仍算成功）。
        let ids = crate::common::batch_ids::dedupe_preserving_order(&ids);
        // b71 N+1 治理：原循环逐个 find_by_id 仅做租户校验（N 次查询），收敛为一次 is_in 批查。
        let tasks = self.task_repo.find_by_ids(ids.clone()).await?;
        // 缺失 id（不存在/已被删）⇒ 整体拒绝：不得"删了能删的，剩下的静默跳过"。
        if tasks.len() != ids.len() {
            let found: std::collections::HashSet<i64> = tasks.iter().map(|t| t.task_id).collect();
            let missing: Vec<i64> = ids
                .iter()
                .copied()
                .filter(|id| !found.contains(id))
                .collect();
            return Err(ServiceError::bad_request(&format!(
                "{}: {:?}",
                crate::common::i18n::pick(
                    "有任务不存在或已被删除，请刷新后重试",
                    "Some tasks no longer exist or were deleted; please refresh and retry"
                ),
                missing
            )));
        }
        for task in &tasks {
            if !crate::common::tenant::tenant_allowed(operator_tid, task.tenant_id) {
                return Err(ServiceError::forbidden(&crate::tr!(
                    "error.common.forbidden"
                )));
            }
        }
        // b148：未结束的任务不得删除。删掉之后，后台执行者的下一次进度/终态回调会拿到 404
        // （一次真实工作变成一条"任务不存在"的告警），而界面上它已经"处理完了"——既看不到
        // 进度也看不到失败原因。等它落了终态再删，删掉的才是**事实**。
        if let Some(open) = tasks
            .iter()
            .find(|t| matches!(t.status.as_str(), "pending" | "running"))
        {
            return Err(ServiceError::bad_request(&format!(
                "{}: #{}（{}）",
                crate::common::i18n::pick(
                    "任务尚未结束，请等它结束再删除",
                    "Task has not finished yet; delete it after it settles"
                ),
                open.task_id,
                open.status
            )));
        }
        self.task_repo.delete_by_ids(ids).await?;
        Ok(())
    }

    /// 收敛**孤儿未终态行**（b418）：创建方已消失的 `pending`/`running` 一律落 `failed`。
    ///
    /// ## 立的面
    ///
    /// 本表写入契约是"创建方负责落终态"。进程在创建与收尾之间被杀（发布重启 / OOM /
    /// panic 打断 handler）后，**没有第二个执行者**知道这行还开着，于是：
    /// ① 任务中心永久显示"进行中"，任务页为它每 5 秒轮询一次（`hasRunningTask`）；
    /// ② `delete_finished_older_than` 只删终态 ⇒ 行既不会收口也永不被清理；
    /// ③ 管理端连"删除"都点不动（[`Self::delete_tasks`] 拒绝删未结束任务）。
    ///
    /// b407 的清理注释称"其它任务类型由各自链路负责"，回码实测只有 replay 域真有回收器，
    /// `operlog_export` 没有——那句话是假声明。本方法 + [`Self::spawn_stale_task_reclaimer`]
    /// + 启动期兜底把它变成事实，`DOMAIN_SETTLED_TASK_TYPES` 显式声明由域内负责的类型。
    ///
    /// ## 判据（可证伪）
    ///
    /// 陈旧线与写判定在**同一条 UPDATE** 里（`status IN (pending,running) AND create_time < 线`），
    /// 与创建方的 `settle_if_open` 并发时只有一方赢；单元测试
    /// `repository::sys_task::tests::settle_stale_open_tasks_only_touches_orphans`
    /// 逐类造行（陈旧 open / 新鲜 open / 陈旧终态 / 陈旧 replay / create_time 为 NULL）。
    pub async fn reconcile_stale_open_tasks(&self) -> Result<u64, ServiceError> {
        let now = crate::common::datetime::now_naive();
        let stale_before =
            now - chrono::Duration::seconds(STALE_TASK_AFTER_SECS.min(i64::MAX as u64) as i64);
        let settled = self
            .task_repo
            .settle_stale_open_tasks(
                stale_before,
                DOMAIN_SETTLED_TASK_TYPES,
                STALE_TASK_RESULT_MSG,
                now,
            )
            .await?;
        if settled > 0 {
            tracing::warn!(
                settled,
                stale_after_secs = STALE_TASK_AFTER_SECS,
                "孤儿任务行收敛：超时未收口的 pending/running 已判为 failed\
                 （创建方进程已消失，结局无法确认）"
            );
        }
        Ok(settled)
    }

    /// 启动孤儿任务行的**周期**回收器（b418）：首轮立即执行，此后每
    /// [`STALE_TASK_RECLAIM_INTERVAL_SECS`] 一轮。
    ///
    /// 超时 + panic 隔离 + 失败留痕 + `bg:sysTaskStaleReclaim` 指标齐备（`run_tracked`）。
    /// 周期取启动只读常量，不引入热改配置（改了就分裂成"部分实例在扫、部分不在"）。
    pub fn spawn_stale_task_reclaimer(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(
                STALE_TASK_RECLAIM_INTERVAL_SECS,
            ));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let round_state = state.clone();
                let metrics = Some(state.observability.metrics.clone());
                crate::common::background::run_tracked(
                    STALE_TASK_RECLAIM_LABEL,
                    crate::common::background::LIGHT_DB_BUDGET,
                    metrics,
                    async move {
                        match round_state.task_service.reconcile_stale_open_tasks().await {
                            Ok(0) => tracing::debug!("孤儿任务行周期回收：本轮无陈旧行"),
                            Ok(_) => {}
                            Err(e) => {
                                tracing::warn!(
                                    error = %e.message,
                                    "孤儿任务行周期回收失败（下一轮重试）"
                                )
                            }
                        }
                    },
                )
                .await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b418：每个任务类型都必须有**孤儿归属**——要么由域内回收器负责，要么被通用收敛覆盖。
    ///
    /// 立的案：b407 的清理注释声称"其它任务类型若有孤儿 running 由各自链路负责"，
    /// 而回码实测只有 replay 有回收器，`operlog_export` 是请求内同步收尾、没有任何链路。
    /// 注释里的"各自负责"没有任何判据，于是新增任务类型时也没人需要表态。
    ///
    /// 判据（双向）：
    /// 1. `DOMAIN_SETTLED_TASK_TYPES` 的每一项必须真的在 `TASK_TYPES` 里（防悬空豁免）；
    /// 2. 通用收敛**必须按该常量排除**，不得在 SQL 里硬编码类型名（否则改常量不生效）；
    /// 3. 通用收敛覆盖的类型必须非空（全是域内类型 ⇒ 本回收器空转，等价于没做）。
    #[test]
    fn every_task_type_declares_an_orphan_policy() {
        for t in DOMAIN_SETTLED_TASK_TYPES {
            assert!(
                TASK_TYPES.contains(t),
                "DOMAIN_SETTLED_TASK_TYPES 里的 `{t}` 不在 TASK_TYPES 中（悬空豁免：改名的类型仍在豁免，\
                 实际孤儿无人收敛）"
            );
        }
        let generic: Vec<&str> = TASK_TYPES
            .iter()
            .copied()
            .filter(|t| !DOMAIN_SETTLED_TASK_TYPES.contains(t))
            .collect();
        assert!(
            !generic.is_empty(),
            "所有任务类型都挂在域内回收器上 ⇒ 通用收敛器空转，operlog_export 这类请求内任务又回到无人收敛"
        );
        // 单一事实源：收敛入口必须把常量交给仓储做排除；仓储不得硬编码类型名
        let svc = include_str!("sys_task_service.rs");
        let prod = svc
            .split("#[cfg(test)]")
            .next()
            .expect("测试模块边界必须存在");
        let sweep = prod
            .find("pub async fn reconcile_stale_open_tasks(")
            .expect("收敛入口必须存在");
        let tail = &prod[sweep..];
        let body_end = tail
            .find("\n    /// 启动孤儿任务行的")
            .expect("两个方法之间的边界注释必须存在");
        assert!(
            tail[..body_end].contains("DOMAIN_SETTLED_TASK_TYPES"),
            "收敛入口没有把 DOMAIN_SETTLED_TASK_TYPES 传给仓储 ⇒ 域内类型的阈值会被通用线覆盖"
        );
        let repo = include_str!("../repository/sys_task.rs");
        let repo_prod = repo
            .split("#[cfg(test)]")
            .next()
            .expect("仓储测试模块边界必须存在");
        let fn_at = repo_prod
            .find("pub async fn settle_stale_open_tasks(")
            .expect("仓储收敛方法必须存在");
        let repo_tail = &repo_prod[fn_at..];
        let repo_body_end = repo_tail
            .find("\n    /// 保留期清理")
            .unwrap_or(repo_tail.len());
        let repo_body = &repo_tail[..repo_body_end];
        assert!(
            !repo_body.contains("\"replay\""),
            "仓储里硬编码了任务类型名 ⇒ 改 DOMAIN_SETTLED_TASK_TYPES 不生效（豁免面会漂移）"
        );
        assert!(
            repo_body.contains("is_not_in("),
            "排除类型必须落进 SQL 谓词（只注释不排除 = 域内回收器的阈值被通用线覆盖）"
        );
    }

    /// 陈旧线必须与观测判据（`db_state_audit` 的 30 分钟）同源，且周期小于陈旧线。
    /// 这两个数字写错的方向都很隐蔽：线太短 ⇒ 误杀另一副本的在跑任务；周期 ≥ 线 ⇒ 孤儿跨线后
    /// 还要再等一整个周期才被收敛（循环里看着像"已经收敛过了"）。
    #[test]
    fn stale_line_matches_the_audit_horizon() {
        // 与观测判据**同源**：读真实的审计脚本，而不是把 30 分钟再抄一份常量——
        // 抄一份就等于没有判据（b414 的"注释声称对齐 = 没有判据"同一课）。
        let script = std::fs::read_to_string("../scripts/db_state_audit.py")
            .expect("db_state_audit.py 必须可读：本判据与它的非终态窗口同源");
        let minutes: u64 = script
            .lines()
            .find(|l| l.contains("horizon = now_naive_utc()"))
            .and_then(|l| l.split("dt.timedelta(minutes=").nth(1))
            .and_then(|t| t.trim_end_matches(')').trim().parse::<u64>().ok())
            .expect("审计脚本的非终态窗口必须形如 dt.timedelta(minutes=N)");
        assert_eq!(
            STALE_TASK_AFTER_SECS,
            minutes * 60,
            "任务陈旧线必须等于 db_state_audit.py 的非终态窗口（同一件事只允许一个口径）"
        );
        // 编译期已由 `const _: () = assert!(...)` 钉住"周期 < 陈旧线"；这里再验文案
        // 是否给出下一步（把常量先落到局部变量，避免 clippy 把它折成常量断言）。
        let msg = STALE_TASK_RESULT_MSG.to_string();
        assert!(
            msg.contains("重新发起"),
            "结论文案必须告诉用户下一步（不是任务失败，是结局无人认领）"
        );
    }
}
