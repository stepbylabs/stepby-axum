// stepby-axum/src/repository/sys_flow_task.rs
//! sys_flow_task 数据访问层（审批待办）
//!
//! 继承 BaseRepository 通用 CRUD，扩展：
//! - 待办列表（assignee + status，跨 biz_type 聚合）
//! - 条件更新（`WHERE status='pending'`，并发安全 + 幂等，V4-E1/E3）
//! - 节点聚合判定（会签/或签）
//! - 超时扫描（pending + due_at 过期）

use chrono::NaiveDateTime;
use sea_orm::*;
use sea_query::Expr;

use crate::entity::sys_flow_task::{ActiveModel, Column, Entity as SysFlowTask, Model};
use crate::repository::base::BaseRepository;

/// 审批待办 Repository
#[derive(Clone)]
pub struct SysFlowTaskRepository {
    base: BaseRepository<SysFlowTask>,
}

impl SysFlowTaskRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysFlowTask> {
        &self.base
    }

    /// 我的待办（assignee + status 过滤；跨 biz_type 聚合，title 已冗余）
    ///
    /// 多租户（b270）：`tenant_scope = Some(tid)` → 仅本租户任务；`None`（平台）→ 不限。
    /// **只按 assignee 过滤是不够的**：`sys_flow_task` 的租户是**单据归属租户**，
    /// 而脏数据（历史跨租改派、或直接改库）可以让一条他租任务挂在本用户名下。
    /// 待办是"用户能看到什么单据"的入口，必须与 `task_detail`/审批动作同一租户谓词。
    pub async fn find_todo_page(
        &self,
        assignee_id: i64,
        tenant_scope: Option<i64>,
        offset: u64,
        limit: u64,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysFlowTask::find()
            .filter(Column::AssigneeId.eq(assignee_id))
            .filter(Column::Status.eq("pending"));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            // b283 稳定分页：同一事务批量创建的多条审批任务 create_time 完全相同
            // （`now` 只取一次）⇒ 仅按 create_time 排序时顺序由数据库决定，翻页会
            // 重复/漏掉待办。主键兜底保证全序唯一。
            .order_by_desc(Column::CreateTime)
            .order_by_desc(Column::TaskId)
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 当前用户待办数量（红点）——租户口径与 [`Self::find_todo_page`] 必须一致，
    /// 否则红点显示的数是列表里永远看不到的那几条。
    pub async fn count_pending(
        &self,
        assignee_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut query = SysFlowTask::find()
            .filter(Column::AssigneeId.eq(assignee_id))
            .filter(Column::Status.eq("pending"));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.count(self.base.db()).await
    }

    /// 某审批人的全部 pending 待办（离岗自动转办入口，W-4；不分页，量级受待办规模约束）
    pub async fn find_pending_by_assignee(&self, assignee_id: i64) -> Result<Vec<Model>, DbErr> {
        SysFlowTask::find()
            .filter(Column::AssigneeId.eq(assignee_id))
            .filter(Column::Status.eq("pending"))
            .order_by_asc(Column::TaskId)
            .all(self.base.db())
            .await
    }

    /// 某单据某轮的全部任务行（会签/或签聚合判定 + 时间线）
    ///
    /// **纵深防御（W-2 建议②）**：`(biz_type, biz_id, round_no)` 在
    /// `uk_flow_task_tenant_biz (tenant_id, biz_type, biz_id, …)` 下**不跨租户唯一**，
    /// 若不带租户收敛，聚合判定可能把他租户同号行的 `approved` 计入本租户节点
    /// ⇒ **误判节点已完成**（正确性缺陷，非仅可见面）。调用方传**被推进 task 的
    /// `tenant_id`**（`Some(tid)`）：同轮的 task 行由引擎写入同一租户，故为精确匹配。
    pub async fn find_by_biz_round(
        &self,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        self.find_by_biz_round_conn(self.base.db(), biz_type, biz_id, round_no, tenant_scope)
            .await
    }

    /// 同单同轮全部任务行（指定连接版，b284）
    ///
    /// 审批动作的 task 状态更新与节点聚合现在同一事务：聚合**必须**读事务连接，
    /// 否则读不到本事务内刚写入的 approved 行，节点永远判不完成。
    pub async fn find_by_biz_round_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysFlowTask::find()
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::RoundNo.eq(round_no));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.order_by_asc(Column::NodeSeq).all(conn).await
    }

    /// 按 ID 查询
    pub async fn find_by_id(&self, task_id: i64) -> Result<Option<Model>, DbErr> {
        SysFlowTask::find_by_id(task_id).one(self.base.db()).await
    }

    /// 某单据当前轮的任一 pending 任务（发起人撤回入口：docId → taskId）
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户任务；`None`（平台）→ 全量。
    pub async fn find_first_pending_by_biz(
        &self,
        biz_type: &str,
        biz_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        let mut query = SysFlowTask::find()
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::Status.eq("pending"));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.order_by_asc(Column::TaskId).one(self.base.db()).await
    }

    /// 批版存在性探测：给定业务类型下，**哪些** `biz_id` 至少还有一条 pending 待办。
    ///
    /// b71 N+1 治理：一致性巡检 A 原先对每个 pending 单据单独
    /// [`Self::find_first_pending_by_biz`]（limit 个单据 = limit 次往返）。语义等价：
    /// 同一 `biz_id` 命中即入集，不要求"首条"（原实现只判存在性，取首条仅为省行）。
    pub async fn find_pending_biz_ids(
        &self,
        biz_type: &str,
        biz_ids: &[i64],
    ) -> Result<std::collections::HashSet<i64>, DbErr> {
        if biz_ids.is_empty() {
            return Ok(std::collections::HashSet::new());
        }
        Ok(SysFlowTask::find()
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.is_in(biz_ids))
            .filter(Column::Status.eq("pending"))
            .select_only()
            .column(Column::BizId)
            .into_tuple::<i64>()
            .all(self.base.db())
            .await?
            .into_iter()
            .collect())
    }

    /// 条件更新（并发安全 + 幂等）：仅当行仍为 pending 时生效，返回影响行数
    pub async fn update_status_if_pending(
        &self,
        task_id: i64,
        new_status: &str,
        comment: Option<&str>,
    ) -> Result<u64, DbErr> {
        self.update_status_if_pending_conn(self.base.db(), task_id, new_status, comment)
            .await
    }

    /// 条件更新（指定连接版，b284）：与流水/节点推进/单据投影同事务，
    /// 避免"任务已 approved、单据仍 pending"的半应用。谓词与
    /// [`Self::update_status_if_pending`] 共用本实现。
    pub async fn update_status_if_pending_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        task_id: i64,
        new_status: &str,
        comment: Option<&str>,
    ) -> Result<u64, DbErr> {
        let mut upd = SysFlowTask::update_many()
            .col_expr(Column::Status, Expr::value(new_status))
            .col_expr(
                Column::ActedAt,
                Expr::value(crate::common::datetime::now_naive()),
            );
        if let Some(c) = comment {
            upd = upd.col_expr(Column::Comment, Expr::value(c));
        }
        let res = upd
            .filter(Column::TaskId.eq(task_id))
            .filter(Column::Status.eq("pending"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 转办：pending 行改 assignee（同轮同节点新审批人已存在时由唯一索引兜底）
    pub async fn transfer_if_pending(
        &self,
        task_id: i64,
        new_assignee_id: i64,
    ) -> Result<u64, DbErr> {
        self.transfer_if_pending_conn(self.base.db(), task_id, new_assignee_id)
            .await
    }

    /// 转办（指定连接版）：b102 起供服务层在**同一事务**内与流水写入一起提交，
    /// 避免"改派成功、审计缺失"的半应用。谓词与 [`Self::transfer_if_pending`] 共用本实现。
    pub async fn transfer_if_pending_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        task_id: i64,
        new_assignee_id: i64,
    ) -> Result<u64, DbErr> {
        let res = SysFlowTask::update_many()
            .col_expr(Column::AssigneeId, Expr::value(new_assignee_id))
            .col_expr(Column::Status, Expr::value("pending"))
            // 换持有人即重置提醒状态：首次提醒语义针对**当前持有人**，
            // 不重置会让转办后的新持有人永远收不到首次提醒（W-7）。
            .col_expr(
                Column::LastRemindedAt,
                Expr::value(Option::<NaiveDateTime>::None),
            )
            .filter(Column::TaskId.eq(task_id))
            .filter(Column::Status.eq("pending"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 同轮同节点是否已存在指定审批人的任务行（加签防重，W-3）
    ///
    /// 多租户（b270）：`(biz_type, biz_id, round_no, node_seq)` 在
    /// `uk_flow_task_tenant_biz` 下**不跨租户唯一**，不收敛会把"他租同号单据里已有该审批人"
    /// 判成本节点重复，从而把一个合法的加签请求拒掉（假冲突）。
    pub async fn exists_node_assignee(
        &self,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        assignee_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<bool, DbErr> {
        self.exists_node_assignee_conn(
            self.base.db(),
            biz_type,
            biz_id,
            round_no,
            node_seq,
            assignee_id,
            tenant_scope,
        )
        .await
    }

    /// 同轮同节点是否已存在指定审批人（指定连接版，b284）
    ///
    /// 离岗批量转办在同一事务内先判重再改派：撞唯一索引会让**整批**回滚
    /// （PostgreSQL 下事务更会进入 aborted），冲突行必须显式走减签收敛。
    pub async fn exists_node_assignee_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        assignee_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<bool, DbErr> {
        let mut query = SysFlowTask::find()
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::RoundNo.eq(round_no))
            .filter(Column::NodeSeq.eq(node_seq))
            .filter(Column::AssigneeId.eq(assignee_id));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        Ok(query.count(conn).await? > 0)
    }

    /// 将同轮同节点的全部 pending 行升级为会签（加签语义：节点由单审转会签，须全部通过）
    ///
    /// 多租户（b270）：`tenant_scope` 与调用方任务的 `tenant_id` 同源；缺了它会把
    /// **他租同号单据**的待办也改成会签（跨租户篡改审批口径），且本租户节点判定会被
    /// 他租行污染。加签/减签是显式人工动作，必须精确到本租户。
    pub async fn mark_node_countersign(
        &self,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        self.mark_node_countersign_conn(
            self.base.db(),
            biz_type,
            biz_id,
            round_no,
            node_seq,
            tenant_scope,
        )
        .await
    }

    /// 升级会签（指定连接版）：加签与「升级待办 + 追加会签行 + 流水」同事务提交，
    /// 谓词与 [`Self::mark_node_countersign`] 共用本实现（两条路径不得各写一份）。
    pub async fn mark_node_countersign_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut upd = SysFlowTask::update_many()
            .col_expr(Column::TaskType, Expr::value("countersign"))
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::RoundNo.eq(round_no))
            .filter(Column::NodeSeq.eq(node_seq))
            .filter(Column::Status.eq("pending"));
        if let Some(tid) = tenant_scope {
            upd = upd.filter(Column::TenantId.eq(tid));
        }
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 批量取消同单据的 pending 行（撤回 / 驳回终止；V4-E4 task 行状态机）
    ///
    /// 多租户（b270）：`(biz_type, biz_id, round_no)` 不跨租户唯一（见
    /// [`Self::find_by_biz_round`] 的索引说明），不收敛会把**他租同号单据**的待办一起取消
    /// ⇒ 对方单据永久卡死。调用方一律传本任务行的 `tenant_id`。
    pub async fn cancel_pending_by_biz(
        &self,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        self.cancel_pending_by_biz_conn(self.base.db(), biz_type, biz_id, round_no, tenant_scope)
            .await
    }

    /// 批量取消（指定连接版）：b102 起供服务层在**同一事务**内与流水写入一起提交。
    /// 谓词与 [`Self::cancel_pending_by_biz`] 共用本实现（两条路径不得各写一份）。
    pub async fn cancel_pending_by_biz_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut upd = SysFlowTask::update_many()
            .col_expr(Column::Status, Expr::value("cancelled"))
            .col_expr(
                Column::ActedAt,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::RoundNo.eq(round_no))
            .filter(Column::Status.eq("pending"));
        if let Some(tid) = tenant_scope {
            upd = upd.filter(Column::TenantId.eq(tid));
        }
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 取消同轮同节点的 pending 行（G-02 M2：or_sign 任一通过 / weighted 达标后，
    /// 兄弟待办随节点完成收敛）。当前行已 approved（非 pending），条件更新天然排除自身。
    pub async fn cancel_pending_by_node(
        &self,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        self.cancel_pending_by_node_conn(
            self.base.db(),
            biz_type,
            biz_id,
            round_no,
            node_seq,
            tenant_scope,
        )
        .await
    }

    /// 取消同轮同节点 pending 行（指定连接版，b284）：或签/权重达标后的兄弟行收敛
    /// 必须与本次审批同事务，否则"本行已通过、兄弟行仍 pending"会让节点卡死。
    pub async fn cancel_pending_by_node_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        biz_type: &str,
        biz_id: i64,
        round_no: i32,
        node_seq: i32,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut upd = SysFlowTask::update_many()
            .col_expr(Column::Status, Expr::value("cancelled"))
            .col_expr(
                Column::ActedAt,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.eq(biz_id))
            .filter(Column::RoundNo.eq(round_no))
            .filter(Column::NodeSeq.eq(node_seq))
            .filter(Column::Status.eq("pending"));
        if let Some(t) = tenant_scope {
            upd = upd.filter(Column::TenantId.eq(t));
        }
        let res = upd.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 委派（G-02 M2）：pending 行换受托人并记录转出人（`delegate_from`），
    /// 语义与转办同型——处理后回不到转出人；换持有人重置首次提醒（对齐 W-7）。
    pub async fn delegate_if_pending(
        &self,
        task_id: i64,
        new_assignee_id: i64,
        delegate_from: i64,
    ) -> Result<u64, DbErr> {
        self.delegate_if_pending_conn(self.base.db(), task_id, new_assignee_id, delegate_from)
            .await
    }

    /// 委派（指定连接版，b284）：改派与流水同事务（与 [`Self::transfer_if_pending_conn`]
    /// 同口径）——原实现两步独立提交，流水失败会留下"受托人已改、审批凭证缺失"。
    pub async fn delegate_if_pending_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        task_id: i64,
        new_assignee_id: i64,
        delegate_from: i64,
    ) -> Result<u64, DbErr> {
        let res = SysFlowTask::update_many()
            .col_expr(Column::AssigneeId, Expr::value(new_assignee_id))
            .col_expr(Column::DelegateFrom, Expr::value(delegate_from))
            .col_expr(
                Column::LastRemindedAt,
                Expr::value(Option::<NaiveDateTime>::None),
            )
            .filter(Column::TaskId.eq(task_id))
            .filter(Column::Status.eq("pending"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 减签·未投票：pending 行置 cancelled（G-02 M2，节点判定已兼容 cancelled 行）
    pub async fn cancel_row_if_pending(&self, task_id: i64) -> Result<u64, DbErr> {
        self.cancel_row_if_pending_conn(self.base.db(), task_id)
            .await
    }

    /// 减签·未投票（指定连接版，b284）：减签行状态、流水与节点重聚合同事务
    pub async fn cancel_row_if_pending_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        task_id: i64,
    ) -> Result<u64, DbErr> {
        let res = SysFlowTask::update_many()
            .col_expr(Column::Status, Expr::value("cancelled"))
            .col_expr(
                Column::ActedAt,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::TaskId.eq(task_id))
            .filter(Column::Status.eq("pending"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 减签·已投票：approved 行置 discarded（投票事实保留在流水，行不再参与聚合——
    /// countersign 判定"无 pending 且有 approved"天然排除 discarded，G-02 M2）
    pub async fn discard_row_if_approved(&self, task_id: i64) -> Result<u64, DbErr> {
        self.discard_row_if_approved_conn(self.base.db(), task_id)
            .await
    }

    /// 减签·已投票（指定连接版，b284）：同 [`Self::cancel_row_if_pending_conn`]
    pub async fn discard_row_if_approved_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        task_id: i64,
    ) -> Result<u64, DbErr> {
        let res = SysFlowTask::update_many()
            .col_expr(Column::Status, Expr::value("discarded"))
            .filter(Column::TaskId.eq(task_id))
            .filter(Column::Status.eq("approved"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 超时扫描候选：pending、due_at 已过、且**本轮可能产生动作**（分页限量，V2-P1-6）
    ///
    /// b477：原实现只筛 `status='pending' AND due_at<now`，把"已提醒过、未到升级周期"的行
    /// 也送进候选集——它们在服务层只走 `skipped` 分支却**仍占满 limit 名额**。当
    /// `pending 且超期` 的行超过 `scan_batch_limit`（默认 200）时，新超时（due_at 更晚）的
    /// 待办永远排不进前 200，首次提醒**永不发出**，而计数里只有 `skipped` 变多、看不出异常。
    ///
    /// 过滤条件改成"确实需要动作"：
    /// - `last_reminded_at IS NULL` ⇒ 首次提醒待办；
    /// - 或 `last_reminded_at <= escalate_cutoff` ⇒ 已进入升级周期（`None` = 关闭升级，
    ///   此时只取未提醒行——注意不能把"关闭升级"写成 `now - 0 天`，那会让所有已提醒行
    ///   重新挤进候选集，比原缺陷更糟）。
    pub async fn find_timeout_candidates(
        &self,
        now: NaiveDateTime,
        escalate_cutoff: Option<NaiveDateTime>,
        limit: u64,
        active_tenant_ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        let mut cond = Condition::any().add(Column::LastRemindedAt.is_null());
        if let Some(cutoff) = escalate_cutoff {
            cond = cond.add(Column::LastRemindedAt.lte(cutoff));
        }
        SysFlowTask::find()
            .filter(Column::Status.eq("pending"))
            .filter(Column::DueAt.is_not_null())
            .filter(Column::DueAt.lt(now))
            .filter(cond)
            // b656：只扫描 Active 租户的待办，非 Active 租户不产生提醒/升级外发，也不占满批次配额。
            .filter(Column::TenantId.is_in(active_tenant_ids.to_vec()))
            .order_by_asc(Column::DueAt)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 全部 pending 任务（一致性巡检用，W-9；限量避免大库全扫）
    pub async fn find_pending_page(&self, offset: u64, limit: u64) -> Result<Vec<Model>, DbErr> {
        SysFlowTask::find()
            .filter(Column::Status.eq("pending"))
            .order_by_asc(Column::TaskId)
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 更新最近提醒时间
    pub async fn touch_reminded(&self, task_id: i64, now: NaiveDateTime) -> Result<(), DbErr> {
        let am = ActiveModel {
            task_id: Set(task_id),
            last_reminded_at: Set(Some(now)),
            ..Default::default()
        };
        self.base.update(am).await?;
        Ok(())
    }

    /// 按 `(biz_type, biz_id)` 批量取单据标题（`title` 为开轮时的冗余快照）
    ///
    /// 「已办」视图对**非内置示例**业务类型无单据表可联查（W-19：引擎不感知单据表结构），
    /// 故回退到 task 行快照，避免已办列表中标题恒为空。
    ///
    /// **必须带租户收敛**：唯一索引为 `uk_flow_task_tenant_biz (tenant_id, biz_type, biz_id, …)`，
    /// 即 `(biz_type, biz_id)` **不跨租户唯一**——若按 biz_id 无租户查询，
    /// 同一 `(biz_type, biz_id)` 在他租户存在时会取到他租户的标题（跨租户泄漏）。
    /// 调用方传**该流水行自身的 `tenant_id`**（`Some(tid)`），与 task 行开轮时写入的租户一致。
    pub async fn find_titles_by_biz(
        &self,
        biz_type: &str,
        biz_ids: Vec<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<std::collections::HashMap<i64, String>, DbErr> {
        if biz_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let mut query = SysFlowTask::find()
            .filter(Column::BizType.eq(biz_type))
            .filter(Column::BizId.is_in(biz_ids));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        Ok(query
            .all(self.base.db())
            .await?
            .into_iter()
            .filter_map(|m| m.title.map(|t| (m.biz_id, t)))
            .collect())
    }
}
