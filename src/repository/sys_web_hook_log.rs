// stepby-axum/src/repository/sys_web_hook_log.rs
//! sys_web_hook_log 数据访问层（WebHook 推送记录表，物理删除）
//!
//! 继承 BaseRepository 通用 CRUD，扩展记录特有查询：
//! - 按 id 查询
//! - 分页查询（hook_id/event_type/status 过滤）
//! - 查询失败记录（供手动重试）
//! - 单条/批量物理删除、全量清空
//! - 按时间清理过期记录（审计保留期）

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_web_hook_log::{ActiveModel, Column, Entity as SysWebHookLog, Model};
use crate::repository::base::BaseRepository;

/// 投递结束回填参数（首次投递与自动重试共用）。
#[derive(Debug, Clone)]
pub struct LogCompletion {
    pub status: &'static str,
    pub status_code: Option<i32>,
    pub response: Option<String>,
    pub error_msg: Option<String>,
    pub cost_ms: i32,
    /// b658：本行已完成的重试序号（0=首次投递）
    pub retry_count: i32,
    /// b658：下次自动重试到期时间（None=成功/死信/测试/不再排队）
    pub next_retry_time: Option<NaiveDateTime>,
    /// b658：是否死信终态
    pub dead_letter: bool,
}

/// WebHook 推送记录 Repository
#[derive(Clone)]
pub struct SysWebHookLogRepository {
    base: BaseRepository<SysWebHookLog>,
}

impl SysWebHookLogRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysWebHookLog> {
        &self.base
    }

    /// 按 id 查询记录
    pub async fn find_by_id(&self, id: i64) -> Result<Option<Model>, DbErr> {
        SysWebHookLog::find_by_id(id).one(self.base.db()).await
    }

    /// 按 ID 列表查询记录（用于重试前校验）
    pub async fn find_by_ids(&self, ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysWebHookLog::find()
            .filter(Column::Id.is_in(ids.to_vec()))
            .all(self.base.db())
            .await
    }

    /// 查询失败记录（status='1'），供手动重试
    pub async fn find_failed_by_ids(&self, ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysWebHookLog::find()
            .filter(Column::Id.is_in(ids.to_vec()))
            .filter(Column::Status.eq("1"))
            .all(self.base.db())
            .await
    }

    /// b658：查询到期的自动重试行（仅 Active 租户范围内，避免停用租户积压饿死活租户）。
    ///
    /// 条件：`status='1' AND next_retry_time IS NOT NULL AND next_retry_time <= now`
    /// 且 `tenant_id IN active_tenant_ids`。`active_tenant_ids` 为空直接返回空。
    pub async fn find_due_retry(
        &self,
        now: NaiveDateTime,
        active_tenant_ids: &[i64],
        limit: u64,
    ) -> Result<Vec<Model>, DbErr> {
        if active_tenant_ids.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        SysWebHookLog::find()
            .filter(Column::Status.eq("1"))
            .filter(Column::NextRetryTime.is_not_null())
            .filter(Column::NextRetryTime.lte(now))
            .filter(Column::TenantId.is_in(active_tenant_ids.to_vec()))
            .order_by_asc(Column::NextRetryTime)
            .order_by_asc(Column::Id)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// b658：自动重试认领（CAS）。把到期行 `next_retry_time` 置为租约截止时间。
    ///
    /// 条件 `status='1' AND next_retry_time <= now` 保证同一到期槽只有一个认领者成功
    /// （即使调用方未持写闸，多副本也不会同时投递）；租约到期未回填则下一轮可重试
    /// （至少一次语义，与出站不可回滚事实一致）。
    pub async fn claim_due_retry(
        &self,
        id: i64,
        now: NaiveDateTime,
        lease_until: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        let res = SysWebHookLog::update_many()
            .col_expr(Column::NextRetryTime, Expr::value(Some(lease_until)))
            .filter(Column::Id.eq(id))
            .filter(Column::Status.eq("1"))
            .filter(Column::NextRetryTime.lte(now))
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected)
    }

    /// b658/b661：人工重试接管一条失败/死信行——清空 `next_retry_time` **并清除
    /// `dead_letter`**。否则人工重放后的父行仍显示"死信"，会被后续批量重放反复选中
    /// 导致同一事件向第三方重复投递；失败态由新建子行承接（保留原失败审计）。
    pub async fn mark_manual_takeover(&self, id: i64) -> Result<UpdateResult, DbErr> {
        SysWebHookLog::update_many()
            .col_expr(
                Column::NextRetryTime,
                Expr::value(Option::<NaiveDateTime>::None),
            )
            .col_expr(Column::DeadLetter, Expr::value(false))
            .filter(Column::Id.eq(id))
            .exec(self.base.db())
            .await
    }

    /// b658：停止某行的自动重试并标记死信（租户非 Active / 回调停用或已删除等不可投递场景）。
    ///
    /// 保留最后一次 HTTP 结果字段（status_code/response/cost_ms），只更新治理字段与错误说明。
    pub async fn stop_auto_retry_as_dead_letter(
        &self,
        id: i64,
        retry_count: i32,
        error_msg: Option<String>,
    ) -> Result<UpdateResult, DbErr> {
        let mut update = SysWebHookLog::update_many()
            .col_expr(
                Column::NextRetryTime,
                Expr::value(Option::<NaiveDateTime>::None),
            )
            .col_expr(Column::DeadLetter, Expr::value(true))
            .col_expr(Column::RetryCount, Expr::value(retry_count));
        if let Some(msg) = error_msg {
            update = update.col_expr(
                Column::ErrorMsg,
                Expr::value(Some(crate::common::text_limit::clamp_chars(
                    &msg,
                    crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
                ))),
            );
        }
        update.filter(Column::Id.eq(id)).exec(self.base.db()).await
    }

    /// 统计 `since` 之后某状态的投递条数（外部依赖探活的**被动**口径，AGENTS #5）。
    ///
    /// 只数不取行：`/health` 探针绝不允许把投递日志（含 payload）整批载入内存。
    /// 返回值仅供服务端内部换算成 UP/DEGRADED 布尔信号，**不**原样出现在响应体里
    /// （公开端点泄露活动量 = 侧信道）。
    pub async fn count_by_status_since(
        &self,
        status: &str,
        since: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        let query = SysWebHookLog::find()
            .filter(Column::Status.eq(status))
            .filter(Column::CreateTime.gte(since));
        query.count(self.base.db()).await
    }

    /// 分页查询记录（hook_id/event_type/status/dead_letter 过滤；create_time 范围）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `id DESC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        hook_id: Option<i64>,
        event_type: Option<&str>,
        status: Option<&str>,
        dead_letter: Option<bool>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysWebHookLog::find();
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(hid) = hook_id {
            query = query.filter(Column::HookId.eq(hid));
        }
        if let Some(ev) = event_type {
            query = query.filter(Column::EventType.like(like_contains(ev)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(dl) = dead_letter {
            query = query.filter(Column::DeadLetter.eq(dl));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 id DESC
        let rows = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_desc(Column::Id),
            None => query.order_by_desc(Column::Id),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 分页全量查询（导出/兼容调用用；b661 增加 dead_letter 过滤，与分页查询同判据）
    #[allow(clippy::too_many_arguments)]
    pub async fn find_all_filtered(
        &self,
        hook_id: Option<i64>,
        event_type: Option<&str>,
        status: Option<&str>,
        dead_letter: Option<bool>,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysWebHookLog::find();
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(hid) = hook_id {
            query = query.filter(Column::HookId.eq(hid));
        }
        if let Some(ev) = event_type {
            query = query.filter(Column::EventType.like(like_contains(ev)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(dl) = dead_letter {
            query = query.filter(Column::DeadLetter.eq(dl));
        }
        query
            .order_by_desc(Column::Id)
            .limit(crate::common::page::EXPORT_MAX_ROWS)
            .all(self.base.db())
            .await
    }

    /// b661：选出待人工批量重放的死信（仅可原样重发者）。
    ///
    /// 条件：`status='1' AND dead_letter=true AND payload_truncated=false`；
    /// 截断载荷不可重发（`retry_logs` 也会跳过，这里提前排除避免占满批次上限）。
    /// 按 id 升序（先处理最老的死信），`limit` 由服务层按硬上限校验。
    /// 租户范围复用 `tenant_scope` 单一谓词（租户管理员仅本租户，平台可为全部）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_dead_letter_ids_filtered(
        &self,
        hook_id: Option<i64>,
        event_type: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        limit: u64,
    ) -> Result<Vec<i64>, DbErr> {
        let mut query = SysWebHookLog::find()
            .filter(Column::Status.eq("1"))
            .filter(Column::DeadLetter.eq(true))
            .filter(Column::PayloadTruncated.eq(false));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(hid) = hook_id {
            query = query.filter(Column::HookId.eq(hid));
        }
        if let Some(ev) = event_type {
            query = query.filter(Column::EventType.like(like_contains(ev)));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }
        let rows = query
            .order_by_asc(Column::Id)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().map(|r| r.id).collect())
    }

    /// 按 ID 列表物理删除
    pub async fn delete_by_ids(&self, ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysWebHookLog::delete_many()
            .filter(Column::Id.is_in(ids))
            .exec(self.base.db())
            .await
    }

    /// 保留期清理 + 全量清空的**原子组合**：两条 DELETE 同一事务，任一失败整体回滚。
    ///
    /// 返回 `(过期行数, 清空行数)`——分两条语句只为让管理端区分"按保留期清理"与
    /// "彻底清空"两个计数；旧实现各自独立提交，第二条失败时用户看到"清理失败"
    /// 而过期行已被删掉（半应用）。
    pub async fn clean_retention_and_all(
        &self,
        cutoff: chrono::NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<(u64, u64), DbErr> {
        // 闭包内不得捕获 `&self`：`transaction` 要求回调的 future 为 'static，
        // 故两条 DELETE 抽成**不依赖 self** 的自由函数（谓词仍单一事实源）。
        self.base
            .db()
            .transaction::<_, (u64, u64), DbErr>(|txn| {
                Box::pin(async move {
                    let expired = delete_older_than_conn(txn, cutoff, tenant_scope).await?;
                    let all = delete_all_conn(txn, tenant_scope).await?;
                    Ok((expired, all))
                })
            })
            .await
            .map_err(|e| match e {
                sea_orm::TransactionError::Transaction(db_err) => db_err,
                sea_orm::TransactionError::Connection(db_err) => db_err,
            })
    }

    /// b398：删除早于 cutoff 的推送记录行（保留期清理，tenant_scope=None = 平台视角全量）。
    ///
    /// 谓词**直接复用** `delete_older_than_conn`（与 `clean_retention_and_all` 的保留段
    /// 同一自由函数——同一判据不得出现第二份查询构造）。后台清理任务无操作人上下文，
    /// 走平台视角（与 logininfor/oper_log/job_log 的保留期清理同口径）；
    /// 与 [`Self::clean_retention_and_all`] 的区别：后者是管理端"清空"的原子组合
    /// （保留段 + 全量清空两阶段），本方法只做按期删除。
    pub async fn delete_older_than(
        &self,
        cutoff: chrono::NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        delete_older_than_conn(self.base.db(), cutoff, tenant_scope).await
    }

    /// 按指定 hook_id 物理删除（删除回调配置时级联清理记录）
    pub async fn delete_by_hook_id(&self, hook_id: i64) -> Result<DeleteResult, DbErr> {
        SysWebHookLog::delete_many()
            .filter(Column::HookId.eq(hook_id))
            .exec(self.base.db())
            .await
    }

    /// 按指定 hook_id 列表批量物理删除（事务内版本）：
    /// 供删除 WebHook 配置的级联清理事务复用（E1-e），任一步失败整体回滚。
    pub async fn delete_by_hook_ids_conn<C: ConnectionTrait>(
        &self,
        txn: &C,
        hook_ids: &[i64],
    ) -> Result<u64, DbErr> {
        if hook_ids.is_empty() {
            return Ok(0);
        }
        let res = SysWebHookLog::delete_many()
            .filter(Column::HookId.is_in(hook_ids.to_vec()))
            .exec(txn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 更新补写响应详情（投递完成后回填状态码/响应/错误/耗时与自动重试治理字段）
    ///
    /// 首次投递与自动重试就地更新共用本方法：`retry_count`/`next_retry_time`/`dead_letter`
    /// 由服务层按同一退避规则算出后传入（单一事实源，避免两处各写一套状态机）。
    pub async fn finish_log_with_retry(
        &self,
        id: i64,
        completion: LogCompletion,
    ) -> Result<UpdateResult, DbErr> {
        SysWebHookLog::update_many()
            .col_expr(Column::Status, Expr::value(completion.status.to_string()))
            .col_expr(Column::StatusCode, Expr::value(completion.status_code))
            .col_expr(Column::Response, Expr::value(completion.response))
            // b417：`error_msg` 是 `VARCHAR(1000)`，内容来自 `reqwest` 错误链
            // （`e.to_string()` 含 URL 与 source 展开）——长度不受控。SQLite 不校验列宽
            // ⇒ 本仓测试看不见；MySQL 严格模式/PG 会拒绝这条**回填**，行永远停在
            // "投递中"（只靠每日收敛兜底），且重试队列认领不到它。
            .col_expr(
                Column::ErrorMsg,
                Expr::value(crate::common::text_limit::clamp_opt_chars(
                    completion.error_msg,
                    crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
                )),
            )
            .col_expr(Column::CostMs, Expr::value(completion.cost_ms))
            .col_expr(Column::RetryCount, Expr::value(completion.retry_count))
            .col_expr(
                Column::NextRetryTime,
                Expr::value(completion.next_retry_time),
            )
            .col_expr(Column::DeadLetter, Expr::value(completion.dead_letter))
            .filter(Column::Id.eq(id))
            .exec(self.base.db())
            .await
    }

    /// 卡死投递行收敛（b272）：`status='0'`（进行中）**且** `status_code IS NULL`
    /// （终态未回填）且创建时间早于 `cutoff` 的行。
    ///
    /// 出站 HTTP 有硬超时上限（MAX_TIMEOUT_SECS=30s）+ 回填毫秒级——"进行中"超过
    /// cutoff 只能是回填丢失（`finish_log` 失败上抛 / 投递后进程中断）。重试队列只认
    /// `status='1'`，这些行永远显示"投递中"且不可重试。收敛为失败终态 + 明确 error_msg
    /// （出站事实**可能已发生且结果未知**，文案要求人工核对后重发，不冒充"确认失败"）。
    /// `status_code IS NULL` 谓词把正常成功行（status='0' 且已回填 200）排除在外。
    pub async fn converge_stale_in_flight(
        &self,
        cutoff: chrono::NaiveDateTime,
        error_msg: &str,
    ) -> Result<u64, DbErr> {
        SysWebHookLog::update_many()
            .col_expr(Column::Status, Expr::value("1".to_string()))
            // b417：与 `finish_log` 同源钳制（`error_msg` 是 `VARCHAR(1000)`；当前调用方
            // 传的是常量文案，但参数是 `&str`——钳制放在仓库层才不依赖"调用方都很短"）。
            .col_expr(
                Column::ErrorMsg,
                Expr::value(Some(crate::common::text_limit::clamp_chars(
                    error_msg,
                    crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
                ))),
            )
            .col_expr(
                Column::NextRetryTime,
                Expr::value(Option::<NaiveDateTime>::None),
            )
            .col_expr(Column::DeadLetter, Expr::value(true))
            .filter(Column::Status.eq("0"))
            .filter(Column::StatusCode.is_null())
            .filter(Column::CreateTime.lt(cutoff))
            .exec(self.base.db())
            .await
            .map(|r| r.rows_affected)
    }

    /// 插入记录
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新记录
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }
}

/// 事务内删除早于 `cutoff` 的记录（自由函数：`transaction` 回调不得捕获 `&self`）。
pub(crate) async fn delete_older_than_conn<C: ConnectionTrait>(
    txn: &C,
    cutoff: chrono::NaiveDateTime,
    tenant_scope: Option<i64>,
) -> Result<u64, DbErr> {
    let mut q = SysWebHookLog::delete_many().filter(Column::CreateTime.lt(cutoff));
    if let Some(tid) = tenant_scope {
        q = q.filter(Column::TenantId.eq(tid));
    }
    Ok(q.exec(txn).await?.rows_affected)
}

/// 事务内全量清空记录（自由函数：`transaction` 回调不得捕获 `&self`）。
pub(crate) async fn delete_all_conn<C: ConnectionTrait>(
    txn: &C,
    tenant_scope: Option<i64>,
) -> Result<u64, DbErr> {
    let mut q = SysWebHookLog::delete_many();
    if let Some(tid) = tenant_scope {
        q = q.filter(Column::TenantId.eq(tid));
    }
    Ok(q.exec(txn).await?.rows_affected)
}

#[cfg(test)]
mod delete_older_than_tests {
    use super::*;
    use chrono::Timelike;
    use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, EntityTrait, Statement};

    /// 构造一行推送记录（create_time 显式给——被测函数按它过滤）。
    ///
    /// 必须走原始 SQL：`before_save` 在 insert 时会把 create_time 覆盖成"现在"
    /// （只追加日志的既有语义），ActiveModel 种不出"过期行"（集成测试
    /// `test_web_hook_log_clean_*` 同款踩坑，实测记录在案）。
    async fn seed(
        db: &DatabaseConnection,
        id: i64,
        tenant_id: i64,
        create_time: chrono::NaiveDateTime,
    ) {
        db.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            format!(
                "INSERT INTO sys_web_hook_log (tenant_id, id, hook_id, hook_name, event_type, \
                 target_url, payload, status, status_code, response, error_msg, cost_ms, source, \
                 create_time) VALUES ({tenant_id}, {id}, NULL, 'ut-clean', 'ut.clean', \
                 'http://127.0.0.1:9/ut', NULL, '1', NULL, NULL, 'ut', 0, NULL, '{}')",
                create_time.format("%Y-%m-%d %H:%M:%S%.6f")
            ),
        ))
        .await
        .expect("插入推送记录失败");
    }

    /// b398 行为判据（真实迁移 schema + 真实 DB）：只删严格早于 cutoff 的行，
    /// 边界行（恰好等于 cutoff）保留（`lt` 严格小于——与 logininfor/job_log 的
    /// delete_older_than 同谓词口径）。
    #[tokio::test]
    async fn deletes_only_rows_older_than_cutoff() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = SysWebHookLogRepository::new(db.clone());

        // 亚秒清零（整秒基准）：原始 SQL 种行走 `%.6f` 文本化（微秒截断），DELETE
        // 绑定参数走 sea-query 自己的文本化（Display 变长裁剪）——SQLite 按字符串
        // 比较，两条路径的分数秒表示不保证逐字节一致（实测：非零纳秒时边界行被
        // 误判"早于 cutoff"）。整秒基准下日期部分先分出胜负，边界幸存判定与
        // 分数秒格式解耦（全保真边界的判别力由 b397 job_log 的 ActiveModel 路径
        // 测试钉住——两侧同一绑定路径，同一 `.lt` 谓词）。
        let now = chrono::Utc::now().naive_utc();
        let now = now - chrono::Duration::nanoseconds(now.nanosecond() as i64);
        let old = now - chrono::Duration::days(60);
        let edge = now - chrono::Duration::days(30); // 恰好等于 cutoff（retention=30）
        let fresh = now - chrono::Duration::days(1);
        seed(&db, 1, 1, old).await;
        seed(&db, 2, 1, edge).await;
        seed(&db, 3, 1, fresh).await;

        let cutoff = now - chrono::Duration::days(30);
        let affected = repo.delete_older_than(cutoff, None).await.unwrap();
        assert_eq!(affected, 1, "只删严格早于 cutoff 的 1 行");

        // 幸存集合 = {edge, fresh}（严格 lt 语义：边界行保留）
        let survivors = SysWebHookLog::find().all(&db).await.unwrap();
        let mut ids: Vec<i64> = survivors.iter().map(|m| m.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec![2, 3], "边界行与新鲜行必须幸存");
    }

    /// 租户过滤分支：Some(tid) 只删本租户的过期行（平台清理任务用 None，
    /// 但谓词本身的多租户面必须被钉住——TENANT_FILTER 矩阵的调用方自查面）。
    #[tokio::test]
    async fn tenant_scope_filters_the_delete() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = SysWebHookLogRepository::new(db.clone());

        // 同上：整秒基准（分数秒格式解耦）
        let base = chrono::Utc::now().naive_utc();
        let base = base - chrono::Duration::nanoseconds(base.nanosecond() as i64);
        let old = base - chrono::Duration::days(100);
        seed(&db, 10, 1, old).await;
        seed(&db, 11, 2, old).await;

        let cutoff = base;
        let affected = repo.delete_older_than(cutoff, Some(1)).await.unwrap();
        assert_eq!(affected, 1, "只删租户 1 的过期行");

        let survivors = SysWebHookLog::find().all(&db).await.unwrap();
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].tenant_id, 2, "租户 2 的行必须幸存");
    }

    /// b398 形状锁：清理轮必须包含推送记录分支且复用同一配置键；
    /// 服务内遮蔽常量必须保持不存在（口径唯一事实源回归锁）。
    ///
    /// 立案事实：b397 横向检索曾判"sys_job_log 是唯一缺口"，漏了本表——
    /// sys_web_hook_log 同为 insert 高频运维日志（每次出站投递一行，重试再一行），
    /// 此前只有管理端手动"清空"（clean_retention_and_all），无调度保留期清理。
    /// 本锁钉住"清理轮的推送记录子清理"与"配置键单一事实源"不被后续重构悄悄拆掉。
    #[test]
    fn b398_cleanup_round_includes_web_hook_log_branch() {
        let sched = include_str!("../scheduler/mod.rs");
        let sched_prod = sched.split("#[cfg(test)]").next().unwrap_or(sched);
        assert!(
            sched_prod.contains("web_hook_log_repo.delete_older_than(cutoff, None)"),
            "保留期清理轮必须包含推送记录分支（无限增长表回归）"
        );
        assert!(
            sched_prod.contains("web_hook_log_retention_days"),
            "推送记录清理必须读 [sys_log].web_hook_log_retention_days（同一保留语义）"
        );
        assert!(
            sched_prod.contains("清理推送记录失败"),
            "推送记录清理失败必须进 failures 折叠（整轮结局按失败处理）"
        );
        // 口径收敛锁：管理端"清空"保留段与清理轮同源（配置键），遮蔽常量不得复活
        let svc = include_str!("../service/sys_web_hook_service.rs");
        assert!(
            !svc.contains("const LOG_RETENTION_DAYS: i64 = 30"),
            "sys_web_hook_service 的遮蔽常量必须保持删除（保留期唯一事实源是 \
             [sys_log].web_hook_log_retention_days，同名双源 = 口径分裂）"
        );
    }
}
