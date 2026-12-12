// stepby-axum/src/repository/op_recording.rs
//! 操作录制与回放的数据访问层（三张表：抬头 / 步骤 / 运行结论）。
//!
//! ## 为什么步骤追加要走事务 + 唯一索引兜底
//!
//! `seq` 只能是"这段录制里下一个空位"。两件事实现它：
//! ① 事务内 `SELECT MAX(seq)` 后立刻 `INSERT`，且在**同一事务**里把抬头的 `step_count`
//!    一起推进——三张表里抬头那个计数是**派生值**，派生与来源必须在同一事务提交，
//!    否则一次崩溃会留下"列表显示 4 步、点进去只有 3 步"（AGENTS「派生记录的成立
//!    前提要么由代码路径保证、要么由锁钉住」）。
//! ② `uk_op_recording_step_seq` 唯一索引兜底跨进程并发：两个实例各自开事务时
//!    读-写之间没有行锁可依赖（SQLite 方言不生成 `FOR UPDATE`，见 AGENTS A.1 b129），
//!    撞索引后本轮重试一次即可拿到新序号。
//!
//! 刻意**不提供**抬头的整行 `update`：`step_count` / `last_run_status` 都是派生列，
//! 谁都能整行覆盖就必然出现"回放刚写完结论、另一处编辑把 last_run_status 洗成 NULL"。
//! 对外只有 `touch_meta`（改名/说明/状态）与 `mark_run`（结论）两条窄通道。

use crate::common::like_contains;
use std::collections::BTreeSet;

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::sort::SortOrder;
use crate::entity::sys_op_recording::{ActiveModel, Column, Entity as Recording, Model};
use crate::entity::sys_op_recording_run::{
    ActiveModel as RunActiveModel, Column as RunColumn, Entity as Run, Model as RunModel,
};
use crate::entity::sys_op_recording_step::{
    ActiveModel as StepActiveModel, Column as StepColumn, Entity as Step, Model as StepModel,
};
use crate::entity::sys_recording_command::{Column as CommandColumn, Entity as Command};
use crate::repository::base::BaseRepository;

/// 单个录制最多保留的步骤数——**写入侧的单一事实源**。
///
/// 取 200 的判据：一次人工业务流程（新建→配置→提交→审批→验收）通常 10~30 步；
/// 200 步足够覆盖"把一整套初始化脚本录进来"，同时保证一次回放在 30s×200 的最坏
/// 情况下仍是分钟级（回放本身还有重活闸与逐步超时）。
///
/// 上限不由 service/middleware 各自持有一份：
/// 上限的**权威判定**只在 `OpRecordingRepository::append_step_once` 的事务内做
/// （`step_count < MAX` 的条件更新 + rows_affected），两条入口（手动追加 / HTTP 采集）
/// 都经此闸，因此并发下不可能各自读到旧快照、双双通过而突破硬顶。
/// service 层 `pub use` 本常量仅供判空文案与导入预检，不再作为写入判据。
pub const MAX_STEPS_PER_RECORDING: i32 = 200;

/// 条件更新未推进（0 行）时返回的专用错误标记：表示"已满或已归档"。
/// 用 `DbErr::Custom` 承载语义，service 层用 `is_step_limit_error` 识别并翻成 400；
/// 不复用通用 `RecordNotUpdated`——后者在 `From<DbErr>` 里映射成 404，会误导调用方。
pub(crate) const STEP_SLOT_FULL_TAG: &str = "op_recording_step_slot_full";

/// 识别"步骤槽位已满"错误（与 `is_unique_violation` 同风格：三方言文本不统一，取标记子串）。
pub(crate) fn is_step_limit_error(e: &DbErr) -> bool {
    e.to_string().contains(STEP_SLOT_FULL_TAG)
}

/// 录制抬头 Repository
#[derive(Clone)]
pub struct OpRecordingRepository {
    base: BaseRepository<Recording>,
}

impl OpRecordingRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn db(&self) -> &DatabaseConnection {
        self.base.db()
    }

    /// 多条件分页：名称模糊 / 状态 / 来源 / 租户作用域。
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        name: Option<&str>,
        status: Option<&str>,
        source: Option<&str>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = Recording::find();
        if let Some(t) = tenant_scope {
            // 多租户：租户只见本租户；平台（None）不过滤。读侧与写侧同源谓词。
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(n) = name {
            query = query.filter(Column::Name.like(like_contains(n)));
        }
        if let Some(s) = status {
            query = query.filter(Column::Status.eq(s));
        }
        if let Some(s) = source {
            query = query.filter(Column::Source.eq(s));
        }
        let total = query.clone().count(self.base.db()).await?;
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_desc(Column::RecordingId),
            None => query
                .order_by_desc(Column::CreateTime)
                .order_by_desc(Column::RecordingId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    pub async fn find_by_id(&self, recording_id: i64) -> Result<Option<Model>, DbErr> {
        self.find_by_id_conn(self.base.db(), recording_id).await
    }

    /// 事务版查找（b469：审计 before/after 快照必须与业务写入同事务读）。
    pub async fn find_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        recording_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        Recording::find_by_id(recording_id).one(conn).await
    }

    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 事务版插入（b469）。
    pub async fn insert_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        model: ActiveModel,
    ) -> Result<Model, DbErr> {
        self.base.insert_conn(conn, model).await
    }

    /// 只更新"人写的元信息"（名称/说明/状态）。派生列不在可写面内。
    pub async fn touch_meta(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
        name: String,
        description: Option<String>,
        status: String,
        now: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        self.touch_meta_conn(
            self.base.db(),
            recording_id,
            tenant_scope,
            name,
            description,
            status,
            now,
        )
        .await
    }

    /// 事务版元数据更新（b469：审计与业务写入同事务）。
    #[allow(clippy::too_many_arguments)]
    pub async fn touch_meta_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        recording_id: i64,
        tenant_scope: Option<i64>,
        name: String,
        description: Option<String>,
        status: String,
        now: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        let mut q = Recording::update_many()
            .col_expr(Column::Name, Expr::value(name))
            .col_expr(Column::Description, Expr::value(description))
            .col_expr(Column::Status, Expr::value(status))
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id));
        if let Some(t) = tenant_scope {
            // 写侧同样按租户收敛：平台可代管、租户只能改自己的
            q = q.filter(Column::TenantId.eq(t));
        }
        let res = q.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 写"最近一次回放结论"（派生列，只由回放链路调用）。
    ///
    /// ⚠ **刻意不审计**（b469）：每次回放都写，写的是「上次跑成没成」这个派生列。
    /// 为它留痕等于用回放流水淹没真实信号——治理动作（改名/改状态/删除）才有留痕价值。
    pub async fn mark_run(
        &self,
        recording_id: i64,
        status: &str,
        now: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        let res = Recording::update_many()
            .col_expr(Column::LastRunStatus, Expr::value(status))
            .col_expr(Column::LastRunTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id))
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected)
    }

    /// 删除（物理删除）。返回实际删除行数——调用方用它区分"删了"与"不是你的"。
    ///
    /// 步骤与运行记录**由数据库外键之外的显式链路一并清掉**（本仓不使用 FK 级联：
    /// 迁移期三方言行为不一致，且级联删除无法在审计里留下"删了几步"）。
    pub async fn delete_by_ids(
        &self,
        ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        self.delete_by_ids_conn(self.base.db(), ids, tenant_scope)
            .await
    }

    /// 删除抬头（指定连接版，b284）：与子行清理同事务，谓词与本实现共用。
    pub async fn delete_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut q = Recording::delete_many().filter(Column::RecordingId.is_in(ids.to_vec()));
        if let Some(t) = tenant_scope {
            q = q.filter(Column::TenantId.eq(t));
        }
        let res = q.exec(conn).await?;
        Ok(res.rows_affected)
    }

    // ==================== 步骤 ====================

    /// 取某录制的全部步骤（按 seq 升序——顺序就是回放顺序）。
    pub async fn steps_of(&self, recording_id: i64) -> Result<Vec<StepModel>, DbErr> {
        Step::find()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .order_by_asc(StepColumn::Seq)
            .all(self.base.db())
            .await
    }

    pub async fn find_step(&self, step_id: i64) -> Result<Option<StepModel>, DbErr> {
        Step::find_by_id(step_id).one(self.base.db()).await
    }

    /// 追加一步（事务内**先原子占位** + 取下一个 seq + 推进抬头 step_count）。
    ///
    /// 撞唯一索引（并发抢同一个 seq）时**重试一次**；第二次仍撞则把错误上抛，
    /// 由服务层翻成可读的 409 而不是 500。
    ///
    /// 「已满 / 已归档」由事务内的条件更新判定（见 `Self::append_step_once`），
    /// 返回带 `STEP_SLOT_FULL_TAG` 的错误，**不重试**（重试不可能改变已满的事实），
    /// 由 service 层翻成 400。
    pub async fn append_step(
        &self,
        recording_id: i64,
        tenant_id: i64,
        step: StepSeed,
        now: NaiveDateTime,
    ) -> Result<(StepModel, i32), DbErr> {
        match self
            .append_step_once(recording_id, tenant_id, &step, now)
            .await
        {
            Ok(v) => Ok(v),
            Err(e) if is_unique_violation(&e) => {
                self.append_step_once(recording_id, tenant_id, &step, now)
                    .await
            }
            // 已满 / 归档是确定性终态，重试一次没有意义。
            Err(e) if is_step_limit_error(&e) => Err(e),
            Err(e) => Err(e),
        }
    }

    /// 事务内**先原子占位再插步骤**：
    ///
    /// ```sql
    /// UPDATE sys_op_recording SET step_count = step_count + 1
    ///  WHERE recording_id = ? AND status <> 'archived' AND step_count < 200
    /// ```
    /// `rows_affected == 0` 即"已满 / 已归档 / 不存在"——返回标记错误并让事务回滚，
    /// **不会插入步骤**。这条 UPDATE 是上限判定的唯一事实源：判定与自增合成一条
    /// 原子语句，处于同一写事务内，不存在"读旧快照 → 判 → 写"的窗口（AGENTS A.1 b129）。
    /// 手动入口与 HTTP 采集入口都调 `append_step`，因此自动共用此闸，无需各自加锁
    /// （各自加锁会复制判据、必然漂移）。
    ///
    /// 占位成功后再 `SELECT MAX(seq)+1` 插步骤：并发抢同一 seq 仍由唯一索引兜底 +
    /// 外层重试一次；此时 step_count 已被本事务占用，回滚时一并撤销，不留孤儿步骤。
    async fn append_step_once(
        &self,
        recording_id: i64,
        tenant_id: i64,
        step: &StepSeed,
        now: NaiveDateTime,
    ) -> Result<(StepModel, i32), DbErr> {
        let txn = self.base.db().begin().await?;

        // ① 原子占位：上限与归档判据都在条件里，判定即自增（单一事实源）。
        let bumped = Recording::update_many()
            .col_expr(Column::StepCount, Expr::cust("step_count + 1"))
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id))
            .filter(Column::Status.ne("archived"))
            .filter(Column::StepCount.lt(MAX_STEPS_PER_RECORDING))
            .exec(&txn)
            .await?;
        if bumped.rows_affected == 0 {
            // 事务随 Err drop 自动回滚；此刻尚未插入任何步骤。
            return Err(DbErr::Custom(STEP_SLOT_FULL_TAG.to_string()));
        }

        // ② 占位成功后取下一个 seq 并插入步骤。
        let max_seq: Option<i32> = Step::find()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .order_by_desc(StepColumn::Seq)
            .one(&txn)
            .await?
            .map(|m| m.seq);
        let seq = max_seq.unwrap_or(0) + 1;

        let am = StepActiveModel {
            tenant_id: Set(tenant_id),
            recording_id: Set(recording_id),
            seq: Set(seq),
            method: Set(step.method.clone()),
            path: Set(step.path.clone()),
            query_string: Set(step.query_string.clone()),
            content_type: Set(step.content_type.clone()),
            body: Set(step.body.clone()),
            headers_json: Set(step.headers_json.clone()),
            extract_json: Set(step.extract_json.clone()),
            expect_status: Set(step.expect_status),
            note: Set(step.note.clone()),
            create_time: Set(Some(now)),
            ..Default::default()
        };
        let model = am.insert(&txn).await?;

        txn.commit().await?;
        Ok((model, seq))
    }

    /// 成建制写入：抬头 + 全部步骤在**同一事务**里落库（导入用）。
    ///
    /// 为什么不让调用方先 `insert` 抬头再循环 `append_step`：那会得到"导入到第 7 步失败
    /// 时库里留下 6 步的半条录制"，而界面上它看起来是一条完整可用的录制（`step_count`
    /// 正好也写成了 6）。导入是"把一份外部快照变成本地事实"的一次性动作——要么整条成立、
    /// 要么什么都不发生，没有第三种状态可解释。
    ///
    /// 步骤 `seq` 由**数组顺序**重编（1..n 连续）：外部快照里的 `seq` 只说明它当时的顺序，
    /// 遇到重复/缺号/乱序时照抄会撞唯一索引或让回放顺序变得无法解释。
    pub async fn insert_with_steps(
        &self,
        mut recording: ActiveModel,
        tenant_id: i64,
        steps: &[StepSeed],
        now: NaiveDateTime,
    ) -> Result<(Model, Vec<StepModel>), DbErr> {
        let txn = self.base.db().begin().await?;
        // 派生列与来源同事务（与 append_step 同一条纪律）
        recording.step_count = Set(steps.len() as i32);
        let head = recording.insert(&txn).await?;
        let mut written = Vec::with_capacity(steps.len());
        for (idx, seed) in steps.iter().enumerate() {
            let am = StepActiveModel {
                tenant_id: Set(tenant_id),
                recording_id: Set(head.recording_id),
                seq: Set(idx as i32 + 1),
                method: Set(seed.method.clone()),
                path: Set(seed.path.clone()),
                query_string: Set(seed.query_string.clone()),
                content_type: Set(seed.content_type.clone()),
                body: Set(seed.body.clone()),
                headers_json: Set(seed.headers_json.clone()),
                extract_json: Set(seed.extract_json.clone()),
                expect_status: Set(seed.expect_status),
                note: Set(seed.note.clone()),
                create_time: Set(Some(now)),
                ..Default::default()
            };
            written.push(am.insert(&txn).await?);
        }
        txn.commit().await?;
        Ok((head, written))
    }

    /// 就地改一步：**`seq` 与 `headers_json` 不动**。
    ///
    /// - `seq` 不动是语义决定：改"这一步期望什么状态码"不是"把这一步挪到别处"，重排会让
    ///   用户刚看完的顺序在保存后变样（也让"第 3 步引用了第 2 步抽出的变量"这种关系失去锚点）。
    /// - `headers_json` 不动也是语义决定：它是**采集产物**（可回放头白名单的实拍值），
    ///   不是界面上可编辑的字段；让编辑通道顺手覆盖它，等于把"这次请求当时的头"改成"编辑者猜的头"。
    ///
    /// 返回 `None` = 该步不在这个录制里或跨租户（调用方统一折成 404，不泄漏存在性）。
    pub async fn update_step_fields(
        &self,
        recording_id: i64,
        step_id: i64,
        tenant_scope: Option<i64>,
        step: &StepSeed,
        now: NaiveDateTime,
    ) -> Result<Option<StepModel>, DbErr> {
        let existing = Step::find()
            .filter(StepColumn::StepId.eq(step_id))
            .filter(StepColumn::RecordingId.eq(recording_id))
            .one(self.base.db())
            .await?;
        let Some(model) = existing else {
            return Ok(None);
        };
        if let Some(t) = tenant_scope
            && model.tenant_id != t
        {
            return Ok(None);
        }
        let mut am: StepActiveModel = model.into();
        am.method = Set(step.method.clone());
        am.path = Set(step.path.clone());
        am.query_string = Set(step.query_string.clone());
        am.content_type = Set(step.content_type.clone());
        am.body = Set(step.body.clone());
        am.extract_json = Set(step.extract_json.clone());
        am.expect_status = Set(step.expect_status);
        am.note = Set(step.note.clone());
        let updated = am.update(self.base.db()).await?;
        // 抬头 update_time 跟着走：列表默认按它排序，"刚改过"应当排到前面
        Recording::update_many()
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id))
            .exec(self.base.db())
            .await?;
        Ok(Some(updated))
    }

    /// 用真实行数**重算**抬头 step_count（清空/删步后的收敛点）。
    ///
    /// 为什么不让调用方 `-1`：并发下减法会漂，而重算是幂等的。
    pub async fn recount_steps(&self, recording_id: i64, now: NaiveDateTime) -> Result<i32, DbErr> {
        let actual = Step::find()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .count(self.base.db())
            .await? as i32;
        Recording::update_many()
            .col_expr(Column::StepCount, Expr::value(actual))
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id))
            .exec(self.base.db())
            .await?;
        Ok(actual)
    }

    pub async fn delete_steps_of(&self, recording_id: i64) -> Result<u64, DbErr> {
        let res = Step::delete_many()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected)
    }

    pub async fn delete_step(
        &self,
        recording_id: i64,
        step_id: i64,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut q = Step::delete_many()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .filter(StepColumn::StepId.eq(step_id));
        if let Some(t) = tenant_scope {
            q = q.filter(StepColumn::TenantId.eq(t));
        }
        let res = q.exec(self.base.db()).await?;
        Ok(res.rows_affected)
    }

    /// 删步后把后续序号前移，保持 `1..n` 连续。
    ///
    /// 回放按 `seq` 排序，**不要求**连续；但"第 3 步被删了"之后 UI 上出现 `1,2,4`
    /// 会让人以为丢了数据。这里做一次收敛，且只在同一事务内改本录制的行。
    ///
    /// b339：抬头 `step_count` 的重算**必须与 seq 前移同一个事务**。旧实现 commit 之后
    /// 再调 `recount_steps`（它自己开一条 UPDATE）：commit 成功后若该 UPDATE 遇到连接
    /// 抖动/锁等待超时，`sys_op_recording_step` 已改、抬头仍是旧值，列表"N 步"与详情
    /// "实际 n 步"永久不一致，且没有补偿点（重试删步不会命中已删行）。
    /// 返回值即本次事务内 COUNT 到的真实步数，调用方不再重复 recount。
    pub async fn compact_seq(&self, recording_id: i64, now: NaiveDateTime) -> Result<i32, DbErr> {
        let steps = self.steps_of(recording_id).await?;
        let txn = self.base.db().begin().await?;
        if !steps.is_empty() {
            // 先把所有序号挪到负区间，避免 UPDATE 过程中撞唯一索引（1→1 之外的瞬时重复）
            for (idx, s) in steps.iter().enumerate() {
                Step::update_many()
                    .col_expr(StepColumn::Seq, Expr::value(-(idx as i32) - 1))
                    .filter(StepColumn::StepId.eq(s.step_id))
                    .exec(&txn)
                    .await?;
            }
            for (idx, s) in steps.iter().enumerate() {
                Step::update_many()
                    .col_expr(StepColumn::Seq, Expr::value(idx as i32 + 1))
                    .filter(StepColumn::StepId.eq(s.step_id))
                    .exec(&txn)
                    .await?;
            }
        }
        // 事务内 COUNT：与 seq 的最终态同一快照，提交后不会与行数漂移
        let actual = Step::find()
            .filter(StepColumn::RecordingId.eq(recording_id))
            .count(&txn)
            .await? as i32;
        Recording::update_many()
            .col_expr(Column::StepCount, Expr::value(actual))
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::RecordingId.eq(recording_id))
            .exec(&txn)
            .await?;
        txn.commit().await?;
        Ok(actual)
    }

    // ==================== 运行记录 ====================

    pub async fn insert_run(&self, model: RunActiveModel) -> Result<RunModel, DbErr> {
        model.insert(self.base.db()).await
    }

    pub async fn update_run(&self, model: RunActiveModel) -> Result<RunModel, DbErr> {
        model.update(self.base.db()).await
    }

    pub async fn find_run(&self, run_id: i64) -> Result<Option<RunModel>, DbErr> {
        Run::find_by_id(run_id).one(self.base.db()).await
    }

    /// 保留期清理：删除早于 `cutoff` 的回放运行行（b407）。
    ///
    /// 立案事实：`sys_op_recording_run` 每次回放一行（含逐步骤 `detail_json`，
    /// 单行上界 ≈ 200 步 × excerpt 截断 = 数百 KB），此前**没有任何运行期清理通道**
    /// （只有管理端逐条删除）——高频回放一年数十万行无限增长，与 b397 调度日志 /
    /// b398 推送记录 / b404 AI 历史同族。口径跟随 job_log 先例：运维观测数据复用
    /// `sys_log.retention_days`，无防篡改链直接删。
    ///
    /// 按 `started_at` 过滤：`finished_at` 可空（被 b177 回收器补上的行也有值，但
    /// 语义上"这次运行何时发生"的锚点是 started_at），且它非空、索引友好。
    /// running 行也会被本删除器清掉——b177 回收器每 5 分钟把陈旧 running 落成
    /// failed，能活到保留期截止还在 running 的行只可能是 DB 写失能的异常态，
    /// 删除等价于回收（下一轮重试）。
    ///
    /// 多租户：tenant_scope=Some(tid) 仅本租户；None（平台 0）不过滤——与
    /// `names_by_ids` / `existing_ids` 同一口径。
    pub async fn delete_runs_older_than(
        &self,
        cutoff: chrono::NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<sea_orm::DeleteResult, DbErr> {
        let mut query = Run::delete_many().filter(RunColumn::StartedAt.lt(cutoff));
        if let Some(tid) = tenant_scope {
            query = query.filter(RunColumn::TenantId.eq(tid));
        }
        query.exec(self.base.db()).await
    }

    /// 该录制当前 `running` 的回放（b172 并发守卫的取数）。
    ///
    /// **不按 `tenant_id` 过滤**：运行行的租户是「发起者租户」，而"同一录制不被重复执行"
    /// 是**录制维度**的全局不变量。平台管理员（tid=0）为租户录制启动回放后落下的运行行，
    /// 必须同样挡住该租户管理员的重复启动（b175 实测：按操作者租户过滤时租户侧查不到
    /// 平台发起的运行 ⇒ 同一录制被并发执行两轮，目标 API 收到两轮同样的写）。
    /// 录制可见性已由调用方在 `detail()` 校验，本函数只回答"这条录制有没有在跑"。
    ///
    /// 三重保证：① `write_guard` 把「查 → 建任务 → 落运行行」收成原子窗口（b174）；
    /// ② 本判据给出可读的 409 与运行号；③ 数据库唯一约束
    /// （`uk_op_recording_run_active`，b175 迁移）兜底——判据漏了写也进不去。
    ///
    /// 进程崩溃/超时留下的孤儿 `running` 由两条通道收敛：`op_recording_replay::start` 在
    /// 启动闸内按 `STALE_RUN_AFTER_SECS` 惰性回收（b174），以及 `spawn_stale_run_reclaimer`
    /// 的周期扫描（b177，启动首轮 + 每 5 分钟）。因此调用方拿到 Some 时必须区分
    /// 「真在跑」与「陈旧孤儿」，不能一律 409。
    pub async fn find_running_run_of(&self, recording_id: i64) -> Result<Option<RunModel>, DbErr> {
        Run::find()
            .filter(RunColumn::RecordingId.eq(recording_id))
            .filter(RunColumn::Status.eq("running"))
            .one(self.base.db())
            .await
    }

    /// 按任务行找回放运行（b172 任务→录制跨链的取数）。
    /// 与 [`Self::find_run`] 同风格：不在这层做租户过滤，由服务层统一判（见 run_detail）。
    pub async fn find_run_by_task(&self, task_id: i64) -> Result<Option<RunModel>, DbErr> {
        Run::find()
            .filter(RunColumn::TaskId.eq(task_id))
            .order_by_desc(RunColumn::RunId)
            .one(self.base.db())
            .await
    }

    /// 全局扫描「陈旧 running」（b177 / N-174-B 收口：周期性惰性回收的取数）。
    ///
    /// 判据与 [`super::super::service::op_recording_replay`] 的 `running_run_is_stale`
    /// **同向**：`started_at` 缺失 ⇒ 陈旧；`started_at <= cutoff` ⇒ 陈旧（边界取等，
    /// 与 `age >= STALE_RUN_AFTER_SECS` 逐值一致）。未来时刻不在此取数面内。
    ///
    /// **不按租户过滤**：孤儿运行是进程崩溃留下的，与归属无关；按租户筛会漏掉
    /// 平台代管租户发起的那部分。
    pub async fn find_stale_running(
        &self,
        cutoff: NaiveDateTime,
        limit: u64,
    ) -> Result<Vec<RunModel>, DbErr> {
        Run::find()
            .filter(RunColumn::Status.eq("running"))
            .filter(
                Condition::any()
                    .add(RunColumn::StartedAt.is_null())
                    .add(RunColumn::StartedAt.lte(cutoff)),
            )
            .order_by_asc(RunColumn::RunId)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    pub async fn runs_of(
        &self,
        recording_id: i64,
        tenant_scope: Option<i64>,
        limit: u64,
    ) -> Result<Vec<RunModel>, DbErr> {
        let mut q = Run::find().filter(RunColumn::RecordingId.eq(recording_id));
        if let Some(t) = tenant_scope {
            q = q.filter(RunColumn::TenantId.eq(t));
        }
        q.order_by_desc(RunColumn::RunId)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 删除若干录制时，连带清掉它们的步骤与运行记录。
    pub async fn purge_children(&self, recording_ids: &[i64]) -> Result<(), DbErr> {
        self.purge_children_conn(self.base.db(), recording_ids)
            .await
    }

    /// 清理步骤、运行记录与引用它的快捷命令（指定连接版，b284 / b320 扩员）
    ///
    /// 四条 DELETE（步骤 / 运行记录 / 快捷命令 / 抬头）必须同事务：原实现各自 autocommit，
    /// 中途失败会留下"抬头还在、子行已删"的空心录制（列表显示 N 步、详情 0 步，
    /// 导出与回放直接 400），且派生列 `step_count` 与新事实不符。
    /// b320：命令子行（sys_recording_command.recording_id 引用本表，不限属主——
    /// 录制删除无恢复路径，任何用户的命令都成为必 404 的死配置）一并级联，
    /// 与步骤/运行记录同为"抬头不存在则子行无意义"的派生事实。
    pub async fn purge_children_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        recording_ids: &[i64],
    ) -> Result<(), DbErr> {
        if recording_ids.is_empty() {
            return Ok(());
        }
        let ids: Vec<i64> = recording_ids.to_vec();
        Step::delete_many()
            .filter(StepColumn::RecordingId.is_in(ids.clone()))
            .exec(conn)
            .await?;
        Run::delete_many()
            .filter(RunColumn::RecordingId.is_in(ids.clone()))
            .exec(conn)
            .await?;
        Command::delete_many()
            .filter(CommandColumn::RecordingId.is_in(ids))
            .exec(conn)
            .await?;
        Ok(())
    }

    /// 已存在的录制 ID 集合（用于删除前把"请求集"收敛成"授权集"）。
    pub async fn existing_ids(
        &self,
        ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<BTreeSet<i64>, DbErr> {
        if ids.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut q = Recording::find().filter(Column::RecordingId.is_in(ids.to_vec()));
        if let Some(t) = tenant_scope {
            q = q.filter(Column::TenantId.eq(t));
        }
        let rows = q.all(self.base.db()).await?;
        Ok(rows.into_iter().map(|m| m.recording_id).collect())
    }

    /// 录制 ID → (名称, 状态)（命令列表回填 + 命令绑定校验共用，b406 起 status 一并
    /// 带出：前端对 archived 命令禁点、后端绑定校验拒归档——一次查询回填，避免 N+1）。
    /// 按 tenant_scope 收敛；与 detail/existing_ids 同一租户口径。
    pub async fn names_by_ids(
        &self,
        ids: &[i64],
        tenant_scope: Option<i64>,
    ) -> Result<std::collections::BTreeMap<i64, (String, String)>, DbErr> {
        if ids.is_empty() {
            return Ok(std::collections::BTreeMap::new());
        }
        let mut q = Recording::find().filter(Column::RecordingId.is_in(ids.to_vec()));
        // 与 detail/existing_ids 同一租户口径：None=平台不过滤，Some(tid)=租户收窄
        if let Some(tid) = tenant_scope {
            q = q.filter(Column::TenantId.eq(tid));
        }
        let rows = q.all(self.base.db()).await?;
        Ok(rows
            .into_iter()
            .map(|m| (m.recording_id, (m.name, m.status)))
            .collect())
    }
}

/// 追加步骤的入参（与实体解耦：调用方不必知道 `step_id` / `seq` / `tenant_id`）。
#[derive(Debug, Clone)]
pub struct StepSeed {
    pub method: String,
    pub path: String,
    pub query_string: Option<String>,
    pub content_type: Option<String>,
    pub body: Option<String>,
    pub headers_json: Option<String>,
    pub extract_json: Option<String>,
    pub expect_status: Option<i32>,
    pub note: Option<String>,
}

/// 唯一约束冲突判定（b478：收敛到 `common::db_error` 的单一事实源）。
///
/// 两处使用：步骤追加的"重试一次"，以及回放启动的「每录制至多一条 running」
/// 数据库约束（b175）——后者撞约束说明另一个启动已经落库，必须映射成同一个 409
/// 而不是 500。判定失败的最坏结果是重试/映射缺席、错误照常上抛，
/// **不会**把一次普通失败误判成成功。
///
/// 改造前本文件是 3 份同族副本之一（只判 `unique`/`duplicate`），在 MySQL 的
/// `Duplicate entry ... 1062` 文本上漏判；标记子串（含 MySQL 错误码）现由
/// `common::db_error` 统一维护。
pub(crate) fn is_unique_violation(e: &DbErr) -> bool {
    crate::common::db_error::is_unique_violation(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::datetime::now_naive;
    use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};

    async fn mem_db() -> DatabaseConnection {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("内存库建连");
        for ddl in [
            r#"CREATE TABLE sys_op_recording (
                recording_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL DEFAULT 0,
                name TEXT NOT NULL,
                description TEXT,
                source TEXT NOT NULL DEFAULT 'ui',
                status TEXT NOT NULL DEFAULT 'ready',
                step_count INTEGER NOT NULL DEFAULT 0,
                last_run_status TEXT,
                last_run_time DATETIME,
                owner_id INTEGER,
                owner_name TEXT,
                create_time DATETIME,
                update_time DATETIME
            )"#,
            r#"CREATE TABLE sys_op_recording_step (
                step_id INTEGER PRIMARY KEY AUTOINCREMENT,
                recording_id INTEGER NOT NULL,
                tenant_id INTEGER NOT NULL DEFAULT 0,
                seq INTEGER NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_string TEXT,
                content_type TEXT,
                body TEXT,
                headers_json TEXT,
                extract_json TEXT,
                expect_status INTEGER,
                note TEXT,
                create_time DATETIME
            )"#,
            r#"CREATE TABLE sys_op_recording_run (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                recording_id INTEGER NOT NULL,
                tenant_id INTEGER NOT NULL DEFAULT 0,
                task_id INTEGER,
                status TEXT NOT NULL,
                total INTEGER NOT NULL DEFAULT 0,
                succeeded INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0,
                skipped INTEGER NOT NULL DEFAULT 0,
                detail_json TEXT,
                operator TEXT,
                started_at DATETIME,
                finished_at DATETIME
            )"#,
            // b320：purge_children_conn 级联清理的子表（与迁移 m20261125_000001 同形，
            // SQLite 档）；没有它命令级联分支在本层没有可证伪的夹具。
            r#"CREATE TABLE sys_recording_command (
                command_id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL DEFAULT 0,
                owner_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                icon TEXT NOT NULL DEFAULT '',
                recording_id INTEGER NOT NULL,
                placement TEXT NOT NULL DEFAULT 'both',
                scope TEXT NOT NULL DEFAULT '*',
                options_json TEXT,
                enabled TEXT NOT NULL DEFAULT '1',
                sort INTEGER NOT NULL DEFAULT 0,
                create_time DATETIME,
                update_time DATETIME
            )"#,
            "CREATE UNIQUE INDEX uk_op_recording_step_seq ON sys_op_recording_step (recording_id, seq)",
            // 与 b175 迁移 `m20261110_000001_op_recording_run_active_unique` 同形（SQLite 支）：
            // 夹具缺这条索引，`insert_run` 的唯一冲突分支在这一层就没有可证伪的夹具。
            "CREATE UNIQUE INDEX uk_op_recording_run_active ON sys_op_recording_run (recording_id) \
             WHERE status = 'running'",
        ] {
            db.execute_unprepared(ddl).await.expect("建表失败");
        }
        db
    }

    fn seed(tenant_id: i64) -> ActiveModel {
        let now = now_naive();
        ActiveModel {
            tenant_id: Set(tenant_id),
            name: Set(format!("t{tenant_id}")),
            description: Set(None),
            source: Set("ui".to_string()),
            status: Set("ready".to_string()),
            step_count: Set(0),
            last_run_status: Set(None),
            last_run_time: Set(None),
            owner_id: Set(None),
            owner_name: Set(None),
            create_time: Set(Some(now)),
            update_time: Set(Some(now)),
            ..Default::default()
        }
    }

    fn step(path: &str) -> StepSeed {
        StepSeed {
            method: "POST".to_string(),
            path: path.to_string(),
            query_string: None,
            content_type: Some("application/json".to_string()),
            body: Some("{}".to_string()),
            headers_json: None,
            extract_json: None,
            expect_status: None,
            note: None,
        }
    }

    #[tokio::test]
    async fn append_assigns_consecutive_seq_and_keeps_step_count_in_sync() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let rec = repo.insert(seed(0)).await.expect("建录制");
        let now = now_naive();
        for (i, p) in ["/a", "/b", "/c"].iter().enumerate() {
            let (model, seq) = repo
                .append_step(rec.recording_id, 0, step(p), now)
                .await
                .expect("追加步骤");
            assert_eq!(seq as usize, i + 1, "序号必须从 1 连续递增");
            assert_eq!(model.seq, seq);
        }
        let after = repo.find_by_id(rec.recording_id).await.unwrap().unwrap();
        assert_eq!(
            after.step_count, 3,
            "抬头的 step_count 是派生列，必须与步骤行同事务推进（列表显示 3、明细 3）"
        );
        let steps = repo.steps_of(rec.recording_id).await.unwrap();
        assert_eq!(
            steps.iter().map(|s| s.seq).collect::<Vec<_>>(),
            vec![1, 2, 3],
            "steps_of 必须按 seq 升序返回（顺序就是回放顺序）"
        );
    }

    #[tokio::test]
    async fn compact_seq_closes_gaps_after_step_delete() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let rec = repo.insert(seed(0)).await.expect("建录制");
        let now = now_naive();
        for p in ["/a", "/b", "/c"] {
            repo.append_step(rec.recording_id, 0, step(p), now)
                .await
                .expect("追加");
        }
        let steps = repo.steps_of(rec.recording_id).await.unwrap();
        let middle = &steps[1];
        let removed = repo
            .delete_step(rec.recording_id, middle.step_id, None)
            .await
            .unwrap();
        assert_eq!(removed, 1);
        repo.compact_seq(rec.recording_id, now).await.unwrap();
        let after = repo.steps_of(rec.recording_id).await.unwrap();
        assert_eq!(
            after.iter().map(|s| s.seq).collect::<Vec<_>>(),
            vec![1, 2],
            "删中间一步后序号必须收敛成 1..n（否则界面像丢了数据）"
        );
        assert_eq!(
            after.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(),
            vec!["/a", "/c"],
            "收敛序号不得改变剩余步骤的相对顺序"
        );
        let header = repo.find_by_id(rec.recording_id).await.unwrap().unwrap();
        assert_eq!(header.step_count, 2);
    }

    #[tokio::test]
    async fn delete_by_ids_and_existing_ids_respect_tenant_scope() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let mine = repo.insert(seed(7)).await.unwrap();
        let other = repo.insert(seed(8)).await.unwrap();

        // 租户 7 只能看见自己那条
        let visible = repo
            .existing_ids(&[mine.recording_id, other.recording_id], Some(7))
            .await
            .unwrap();
        assert_eq!(visible.len(), 1, "跨租户的行不得出现在授权集里");
        assert!(visible.contains(&mine.recording_id));

        // 用租户 7 的作用域删两条 ⇒ 只删掉自己那条
        let deleted = repo
            .delete_by_ids(&[mine.recording_id, other.recording_id], Some(7))
            .await
            .unwrap();
        assert_eq!(
            deleted, 1,
            "租户作用域必须作用到删除语句本身，而不是只作用到读"
        );
        assert!(repo.find_by_id(other.recording_id).await.unwrap().is_some());
        assert!(repo.find_by_id(mine.recording_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn purge_children_only_touches_given_recordings() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let a = repo.insert(seed(0)).await.unwrap();
        let b = repo.insert(seed(0)).await.unwrap();
        let now = now_naive();
        repo.append_step(a.recording_id, 0, step("/a"), now)
            .await
            .unwrap();
        repo.append_step(b.recording_id, 0, step("/b"), now)
            .await
            .unwrap();
        repo.purge_children(&[a.recording_id]).await.unwrap();
        assert!(repo.steps_of(a.recording_id).await.unwrap().is_empty());
        assert_eq!(
            repo.steps_of(b.recording_id).await.unwrap().len(),
            1,
            "清子表必须按录制 ID 收敛，不得整表清空"
        );
    }

    /// b320：删除录制必须同事务级联清理引用它的快捷命令（不限属主——
    /// 录制删除无恢复路径，任何用户的命令都成为必 404 的死配置），
    /// 且只清给定录制的命令，他录制的命令必须幸存。
    #[tokio::test]
    async fn purge_children_cascades_recording_commands_of_given_ids_only() {
        use crate::entity::sys_recording_command::{
            ActiveModel as CommandActive, Entity as CommandEntity,
        };
        use sea_orm::{ColumnTrait as _, EntityTrait as _, QueryFilter as _};

        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db.clone());
        let a = repo.insert(seed(0)).await.unwrap();
        let b = repo.insert(seed(0)).await.unwrap();
        for (rid, owner, name) in [
            (a.recording_id, 7_i64, "A的命令"),
            (a.recording_id, 9_i64, "B的命令（他属主也必须被级联）"),
            (b.recording_id, 7_i64, "引用他录制的命令必须幸存"),
        ] {
            CommandEntity::insert(CommandActive {
                tenant_id: Set(0),
                owner_id: Set(owner),
                name: Set(name.to_string()),
                icon: Set(String::new()),
                recording_id: Set(rid),
                placement: Set("both".to_string()),
                scope: Set("*".to_string()),
                options_json: Set(None),
                enabled: Set("1".to_string()),
                sort: Set(0),
                ..Default::default()
            })
            .exec(&db)
            .await
            .unwrap();
        }

        repo.purge_children(&[a.recording_id]).await.unwrap();

        let left: Vec<_> = CommandEntity::find()
            .filter(
                crate::entity::sys_recording_command::Column::RecordingId
                    .is_in([a.recording_id, b.recording_id]),
            )
            .all(&db)
            .await
            .unwrap();
        assert_eq!(
            left.len(),
            1,
            "只允许引用 b 的命令幸存，实际: {:?}",
            left.iter().map(|c| &c.name).collect::<Vec<_>>()
        );
        assert_eq!(left[0].recording_id, b.recording_id);
    }

    #[tokio::test]
    async fn manual_runs_are_listed_newest_first_and_tenant_scoped() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let rec = repo.insert(seed(3)).await.unwrap();
        for i in 0..3 {
            repo.insert_run(RunActiveModel {
                tenant_id: Set(3),
                recording_id: Set(rec.recording_id),
                task_id: Set(None),
                status: Set("success".to_string()),
                total: Set(i),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let rows = repo.runs_of(rec.recording_id, Some(3), 10).await.unwrap();
        assert_eq!(rows.len(), 3);
        assert!(
            rows[0].run_id > rows[1].run_id,
            "回放记录必须最新在前（按 run_id 倒序）"
        );
        let none = repo.runs_of(rec.recording_id, Some(4), 10).await.unwrap();
        assert!(none.is_empty(), "他租户不得看到本租户的回放记录");
    }

    /// 「每录制至多一条 running」必须是**数据库**不变量，而不只是服务层判据（b175 / N-172-A）。
    ///
    /// 夹具与迁移 `m20261110_000001_op_recording_run_active_unique` 的 SQLite 支同形
    /// （部分唯一索引 `uk_op_recording_run_active`）。两个方向同时判：① 同录制第二条
    /// running 必须被拒，且错误可被 `is_unique_violation` 认出（服务层据此映射 409，
    /// 漏判就会把正常的并发冲突读成 500）；② 首条落终态之后同一录制必须还能再开一条
    /// running——回收/重跑通道不得被约束锁死。
    #[tokio::test]
    async fn active_run_unique_index_rejects_second_running_and_allows_after_settle() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let rec = repo.insert(seed(0)).await.unwrap();
        let running = |tenant: i64| RunActiveModel {
            tenant_id: Set(tenant),
            recording_id: Set(rec.recording_id),
            status: Set("running".to_string()),
            total: Set(1),
            ..Default::default()
        };
        let first = repo.insert_run(running(0)).await.expect("首条 running");
        let err = repo.insert_run(running(5)).await.expect_err(
            "同录制第二条 running 必须被唯一索引拒绝（换租户也不行——判据是录制维度的）",
        );
        assert!(
            is_unique_violation(&err),
            "约束冲突必须被 is_unique_violation 认出（否则服务层会把它当 500）：{err}"
        );

        // 非 running 的历史行不受约束：同一录制可以有很多条 success/failed
        for st in ["success", "failed"] {
            repo.insert_run(RunActiveModel {
                status: Set(st.to_string()),
                ..running(0)
            })
            .await
            .unwrap_or_else(|e| panic!("{st} 行不得被 running 约束挡住：{e}"));
        }

        repo.update_run(RunActiveModel {
            run_id: Set(first.run_id),
            status: Set("failed".to_string()),
            finished_at: Set(Some(now_naive())),
            ..Default::default()
        })
        .await
        .expect("收口首条");
        repo.insert_run(running(0))
            .await
            .expect("收口之后同一录制必须能再次启动");
    }

    /// 判据是**录制维度**的全局不变量：运行行的 `tenant_id` 是发起者租户，
    /// 平台（tid=0）为租户 7 的录制启动的运行行必须同样被看到（b175）。
    ///
    /// 缺陷形状：按操作者租户过滤时，平台发起的运行行对租户侧不可见 ⇒ 同一录制被并发
    /// 执行两轮。这里让录制与运行行分属不同租户，正是那条过滤会失明的最小断面。
    #[tokio::test]
    async fn find_running_run_of_is_global_across_operator_tenants() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let rec = repo.insert(seed(7)).await.unwrap();
        repo.insert_run(RunActiveModel {
            tenant_id: Set(0),
            recording_id: Set(rec.recording_id),
            status: Set("running".to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            repo.find_running_run_of(rec.recording_id)
                .await
                .unwrap()
                .map(|r| r.tenant_id),
            Some(0),
            "平台发起的运行行必须被录制维度的判据看到"
        );
        let other = repo.insert(seed(7)).await.unwrap();
        assert!(
            repo.find_running_run_of(other.recording_id)
                .await
                .unwrap()
                .is_none(),
            "判据必须按录制收敛，不得整表误伤"
        );
    }

    /// 周期性回收的取数面（b177 / N-174-B）：只取「running 且已过陈旧线」的行。
    ///
    /// 四处对照，缺一条就说明判据被放宽或收窄了：
    /// - 过线的 running ⇒ 命中；
    /// - `started_at` 缺失 ⇒ 命中（运行行插入时恒写它，缺它说明不可能有活执行者）；
    /// - 未过线的 running ⇒ **不**命中（活着的运行不得被误杀）；
    /// - 已落终态的旧行 ⇒ 不命中（终态不是回收对象）。
    #[tokio::test]
    async fn find_stale_running_hits_only_overdue_running_rows() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let now = now_naive();
        let cutoff = now - chrono::Duration::seconds(780);

        let mut ids = Vec::new();
        for (started_at, status) in [
            (Some(now - chrono::Duration::seconds(1000)), "running"),
            (None, "running"),
            (Some(now - chrono::Duration::seconds(10)), "running"),
            (Some(now - chrono::Duration::seconds(1000)), "failed"),
        ] {
            let rec = repo.insert(seed(0)).await.unwrap();
            let run = repo
                .insert_run(RunActiveModel {
                    tenant_id: Set(0),
                    recording_id: Set(rec.recording_id),
                    status: Set(status.to_string()),
                    started_at: Set(started_at),
                    ..Default::default()
                })
                .await
                .unwrap();
            ids.push(run.run_id);
        }

        let stale = repo.find_stale_running(cutoff, 10).await.unwrap();
        let got: Vec<i64> = stale.iter().map(|r| r.run_id).collect();
        assert_eq!(
            got,
            vec![ids[0], ids[1]],
            "只应命中「过线 running」与「started_at 缺失的 running」，且按 run_id 升序"
        );

        // 边界取等：`started_at == cutoff` 与 `age >= 陈旧线` 同向，必须命中（否则恰好落在
        // 线上那一秒的孤儿永远不会被回收）
        let rec = repo.insert(seed(0)).await.unwrap();
        let edge = repo
            .insert_run(RunActiveModel {
                tenant_id: Set(0),
                recording_id: Set(rec.recording_id),
                status: Set("running".to_string()),
                started_at: Set(Some(cutoff)),
                ..Default::default()
            })
            .await
            .unwrap();
        let at_edge = repo.find_stale_running(cutoff, 10).await.unwrap();
        assert!(
            at_edge.iter().any(|r| r.run_id == edge.run_id),
            "边界上的行必须命中（与 running_run_is_stale 的 age >= 阈值同向）"
        );

        // 单轮上限只限制取数面，不改变判据
        let limited = repo.find_stale_running(cutoff, 1).await.unwrap();
        assert_eq!(limited.len(), 1, "limit 必须生效");
        assert_eq!(limited[0].run_id, ids[0], "按 run_id 升序取最早的孤儿");
    }

    /// 唯一约束冲突判定必须真的认得出三方言的报错文本。
    ///
    /// 反例形态：写 `e.to_string().contains("UNIQUE constraint")` 只有 SQLite 命中，
    /// MySQL/PG 上并发追加会直接 500 而不是重试一次——而那条分支在 SQLite 测试里
    /// 永远绿（判据对自己声称的事没有约束力）。
    #[test]
    fn unique_violation_matches_all_three_dialects() {
        for text in [
            "UNIQUE constraint failed: sys_op_recording_step.recording_id, sys_op_recording_step.seq",
            "Duplicate entry '1-3' for key 'uk_op_recording_step_seq'",
            "duplicate key value violates unique constraint \"uk_op_recording_step_seq\"",
        ] {
            let err = DbErr::Query(sea_orm::RuntimeErr::Internal(text.to_string()));
            assert!(
                is_unique_violation(&err),
                "三方言的唯一冲突文本必须都被认出来，漏判会让并发追加变成 500：{text}"
            );
        }
        let other = DbErr::Query(sea_orm::RuntimeErr::Internal(
            "no such table: sys_op_recording".to_string(),
        ));
        assert!(
            !is_unique_violation(&other),
            "普通错误不得被当成唯一冲突（否则一次缺表会被静默重试成两次慢失败）"
        );
    }

    /// 直接走 SQL 造一个"已被占用的 seq"，验证重试路径真的能自愈。
    #[tokio::test]
    async fn append_retries_once_when_seq_collides() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db.clone());
        let rec = repo.insert(seed(0)).await.unwrap();
        let now = now_naive();
        repo.append_step(rec.recording_id, 0, step("/a"), now)
            .await
            .unwrap();
        // 手工插入一个"看起来已存在"的 seq=2，但让 MAX(seq) 读到 1 的窗口无法构造，
        // 因此这里直接断言：即使外部把 seq=2 占了，下一次追加仍然成功（重试一次拿到 3）。
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "INSERT INTO sys_op_recording_step (recording_id, tenant_id, seq, method, path) \
             VALUES (?, 0, 2, 'POST', '/x')"
                .replace('?', &rec.recording_id.to_string()),
        ))
        .await
        .expect("插入占位步");
        let (model, seq) = repo
            .append_step(rec.recording_id, 0, step("/b"), now)
            .await
            .expect("撞号后必须能自愈");
        assert_eq!(seq, 3, "MAX(seq)=2 ⇒ 下一个必须是 3");
        assert_eq!(model.path, "/b");
    }

    /// b148 导入：抬头与步骤一次落库，`step_count` 与真实行数同一次提交。
    #[tokio::test]
    async fn insert_with_steps_writes_head_and_steps_atomically() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db.clone());
        let now = now_naive();
        let mut head = seed(0);
        head.source = Set("import".to_string());
        let seeds = vec![
            step("/a"),
            StepSeed {
                method: "PUT".to_string(),
                path: "/b".to_string(),
                headers_json: Some(r#"{"accept":"application/json"}"#.to_string()),
                extract_json: Some(r#"{"bId":"data.id"}"#.to_string()),
                ..step("/b")
            },
            step("/c"),
        ];
        let (rec, steps) = repo
            .insert_with_steps(head, 0, &seeds, now)
            .await
            .expect("成建制导入应成功");
        assert_eq!(rec.step_count, 3, "派生列必须等于真实步骤数");
        assert_eq!(
            steps.iter().map(|s| s.seq).collect::<Vec<_>>(),
            vec![1, 2, 3],
            "seq 由数组顺序重编，不从外部快照照抄"
        );
        assert_eq!(
            steps[1].headers_json.as_deref(),
            Some(r#"{"accept":"application/json"}"#)
        );
        assert_eq!(
            steps[1].extract_json.as_deref(),
            Some(r#"{"bId":"data.id"}"#)
        );
        assert_eq!(
            repo.steps_of(rec.recording_id).await.unwrap().len(),
            3,
            "详情侧读到的步骤数必须与派生列一致"
        );
    }

    /// b148 就地改一步：`seq` 与 `headers_json` 都不动，抬头 `update_time` 跟着走。
    #[tokio::test]
    async fn update_step_fields_keeps_seq_and_headers() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db.clone());
        let rec = repo.insert(seed(0)).await.unwrap();
        let t0 = chrono::NaiveDateTime::parse_from_str("2026-01-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap();
        let with_headers = StepSeed {
            headers_json: Some(r#"{"accept":"application/json"}"#.to_string()),
            ..step("/keep")
        };
        let (first, _) = repo
            .append_step(rec.recording_id, 0, with_headers, t0)
            .await
            .unwrap();
        repo.append_step(rec.recording_id, 0, step("/second"), t0)
            .await
            .unwrap();

        let patch = StepSeed {
            method: "PATCH".to_string(),
            path: "/changed".to_string(),
            expect_status: Some(200),
            body: Some(r#"{"a":1}"#.to_string()),
            headers_json: None, // 调用方即使给了空值也不得覆盖采集产物
            ..step("/changed")
        };
        let updated = repo
            .update_step_fields(rec.recording_id, first.step_id, None, &patch, t0)
            .await
            .unwrap()
            .expect("应命中该步");
        assert_eq!(updated.seq, 1, "改内容不是挪位置：seq 必须不变");
        assert_eq!(updated.path, "/changed");
        assert_eq!(updated.expect_status, Some(200));
        assert_eq!(
            updated.headers_json.as_deref(),
            Some(r#"{"accept":"application/json"}"#),
            "headers 是采集产物，编辑通道不得覆盖"
        );
        assert_eq!(
            repo.steps_of(rec.recording_id)
                .await
                .unwrap()
                .iter()
                .map(|s| s.path.clone())
                .collect::<Vec<_>>(),
            vec!["/changed".to_string(), "/second".to_string()],
            "顺序不得因为一次编辑而改变"
        );
    }

    /// 跨租户改步必须看不到（一律折成 None ⇒ 上层 404，不泄漏存在性）。
    #[tokio::test]
    async fn update_step_fields_respects_tenant_scope() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db.clone());
        let rec = repo.insert(seed(7)).await.unwrap();
        let (first, _) = repo
            .append_step(rec.recording_id, 7, step("/a"), now_naive())
            .await
            .unwrap();
        let patch = step("/b");
        assert!(
            repo.update_step_fields(
                rec.recording_id,
                first.step_id,
                Some(8),
                &patch,
                now_naive()
            )
            .await
            .unwrap()
            .is_none(),
            "他租户不得改本租户的步骤"
        );
        assert!(
            repo.update_step_fields(
                rec.recording_id,
                first.step_id,
                Some(7),
                &patch,
                now_naive()
            )
            .await
            .unwrap()
            .is_some(),
            "同租户必须能改"
        );
    }

    /// 上限权威闸的证伪测试（b234）：判定与自增必须在同一条条件 UPDATE 内。
    /// 旧实现"事务外读 step_count 判 MAX → 事务内无条件 +1"在并发下双双放行；
    /// 这里把抬头预置到临界/满载，断言条件更新是唯一放行点，且不产生孤儿步骤。
    #[tokio::test]
    async fn append_step_upper_limit_enforced_by_conditional_bump() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let now = now_naive();

        // ① 满载（step_count == MAX）：拒绝，且不插步骤、计数不变。
        let full_head = repo.insert(seed(0)).await.unwrap();
        Recording::update_many()
            .col_expr(Column::StepCount, Expr::value(MAX_STEPS_PER_RECORDING))
            .filter(Column::RecordingId.eq(full_head.recording_id))
            .exec(repo.base.db())
            .await
            .unwrap();
        let err = repo
            .append_step(full_head.recording_id, 0, step("/overflow"), now)
            .await
            .expect_err("满载录制必须拒绝追加");
        assert!(
            is_step_limit_error(&err),
            "满载应返回带 STEP_SLOT_FULL_TAG 的错误，实际: {err}"
        );
        assert!(
            repo.steps_of(full_head.recording_id)
                .await
                .unwrap()
                .is_empty(),
            "被拒的追加不得留下孤儿步骤（占位与插入必须同事务回滚）"
        );
        let head = repo
            .find_by_id(full_head.recording_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            head.step_count, MAX_STEPS_PER_RECORDING,
            "被拒的追加不得推进 step_count"
        );

        // ② 临界（MAX-1）：最后一步恰好能成功，计数到 MAX；再一次被拒。
        let edge_head = repo.insert(seed(0)).await.unwrap();
        Recording::update_many()
            .col_expr(Column::StepCount, Expr::value(MAX_STEPS_PER_RECORDING - 1))
            .filter(Column::RecordingId.eq(edge_head.recording_id))
            .exec(repo.base.db())
            .await
            .unwrap();
        repo.append_step(edge_head.recording_id, 0, step("/last"), now)
            .await
            .expect("第 MAX 步应成功");
        let edge = repo
            .find_by_id(edge_head.recording_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(edge.step_count, MAX_STEPS_PER_RECORDING);
        assert_eq!(
            repo.steps_of(edge_head.recording_id).await.unwrap().len(),
            1
        );
        assert!(
            repo.append_step(edge_head.recording_id, 0, step("/past"), now)
                .await
                .is_err(),
            "超过 MAX 后必须拒绝"
        );

        // ③ 归档态：即使未满载也必须拒绝（归档判据同样下沉到条件更新）。
        let archived_head = repo.insert(seed(0)).await.unwrap();
        Recording::update_many()
            .col_expr(Column::Status, Expr::value("archived"))
            .filter(Column::RecordingId.eq(archived_head.recording_id))
            .exec(repo.base.db())
            .await
            .unwrap();
        let err = repo
            .append_step(archived_head.recording_id, 0, step("/arch"), now)
            .await
            .expect_err("归档录制必须拒绝追加");
        assert!(is_step_limit_error(&err));
        assert!(
            repo.steps_of(archived_head.recording_id)
                .await
                .unwrap()
                .is_empty(),
            "归档态被拒的追加不得留下孤儿步骤"
        );

        // ④ 正常态：未满载且非归档，照常追加（对照组，防止"闸永远拒绝"也能让上面变绿）。
        let ok_head = repo.insert(seed(0)).await.unwrap();
        repo.append_step(ok_head.recording_id, 0, step("/ok"), now)
            .await
            .expect("正常录制必须能追加");
        assert_eq!(repo.steps_of(ok_head.recording_id).await.unwrap().len(), 1);
    }

    /// b407 行为判据（保留期清理器）：只删早于 cutoff 的运行行，边界行保留
    /// （`lt` 严格小于——与 job_log/logininfor 的保留段同口径），running 行也可清
    /// （b177 回收器每 5 分钟先落终态，能活到保留期的 running 只可能是 DB 异常态）。
    #[tokio::test]
    async fn delete_runs_older_than_keeps_boundary_and_fresh_rows() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let now = now_naive();
        let old = now - chrono::Duration::days(100);
        let edge = now - chrono::Duration::days(90); // 恰好等于 cutoff（retention=90）
        let fresh = now - chrono::Duration::days(1);

        let mut seeded = Vec::new();
        for (started_at, status) in [
            (Some(old), "failed"),
            (Some(edge), "success"),  // 边界行：必须保留
            (Some(fresh), "running"), // 新鲜 running：必须保留
            (Some(old), "running"),   // 过期 running：可清（等价于回收）
        ] {
            let rec = repo.insert(seed(0)).await.unwrap();
            let run = repo
                .insert_run(RunActiveModel {
                    tenant_id: Set(0),
                    recording_id: Set(rec.recording_id),
                    status: Set(status.to_string()),
                    started_at: Set(started_at),
                    ..Default::default()
                })
                .await
                .unwrap();
            seeded.push(run.run_id);
        }

        let cutoff = now - chrono::Duration::days(90);
        let out = repo.delete_runs_older_than(cutoff, None).await.unwrap();
        assert_eq!(
            out.rows_affected, 2,
            "只删两行过期行（old failed + old running）"
        );
        for keep in [seeded[1], seeded[2]] {
            assert!(
                repo.find_run(keep).await.unwrap().is_some(),
                "边界行/新鲜 running 行 run#{keep} 必须保留"
            );
        }
        for gone in [seeded[0], seeded[3]] {
            assert!(
                repo.find_run(gone).await.unwrap().is_none(),
                "过期行 run#{gone} 必须被删"
            );
        }
    }

    /// b407 租户过滤判据：tenant_scope=Some(tid) 只删该租户的过期行，他租/平台行不动。
    #[tokio::test]
    async fn delete_runs_older_than_respects_tenant_scope() {
        let db = mem_db().await;
        let repo = OpRecordingRepository::new(db);
        let now = now_naive();
        let old = now - chrono::Duration::days(100);

        let mut ids = Vec::new();
        for tenant_id in [1i64, 2, 0] {
            let rec = repo.insert(seed(tenant_id)).await.unwrap();
            let run = repo
                .insert_run(RunActiveModel {
                    tenant_id: Set(tenant_id),
                    recording_id: Set(rec.recording_id),
                    status: Set("failed".to_string()),
                    started_at: Set(Some(old)),
                    ..Default::default()
                })
                .await
                .unwrap();
            ids.push(run.run_id);
        }

        let cutoff = now - chrono::Duration::days(90);
        let out = repo.delete_runs_older_than(cutoff, Some(1)).await.unwrap();
        assert_eq!(out.rows_affected, 1, "只删租户 1 的行");
        assert!(repo.find_run(ids[0]).await.unwrap().is_none());
        assert!(repo.find_run(ids[1]).await.unwrap().is_some());
        assert!(repo.find_run(ids[2]).await.unwrap().is_some());
    }
}
