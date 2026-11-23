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

use crate::common::like_escape;
use crate::common::sort::SortOrder;
use crate::entity::sys_web_hook_log::{ActiveModel, Column, Entity as SysWebHookLog, Model};
use crate::repository::base::BaseRepository;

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

    /// 分页查询记录（hook_id/event_type/status 过滤；create_time 范围）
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
            query = query.filter(Column::EventType.like(format!("%{}%", like_escape(ev))));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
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

    /// 分页全量查询（导出用）
    #[allow(clippy::too_many_arguments)]
    pub async fn find_all_filtered(
        &self,
        hook_id: Option<i64>,
        event_type: Option<&str>,
        status: Option<&str>,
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
            query = query.filter(Column::EventType.like(format!("%{}%", like_escape(ev))));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        query
            .order_by_desc(Column::Id)
            .limit(crate::common::page::EXPORT_MAX_ROWS)
            .all(self.base.db())
            .await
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

    /// 更新补写响应详情（投递完成后回填 status_code/response/error_msg/cost_ms）
    pub async fn finish_log(
        &self,
        id: i64,
        status: &str,
        status_code: Option<i32>,
        response: Option<String>,
        error_msg: Option<String>,
        cost_ms: i32,
    ) -> Result<UpdateResult, DbErr> {
        SysWebHookLog::update_many()
            .col_expr(Column::Status, Expr::value(status.to_string()))
            .col_expr(Column::StatusCode, Expr::value(status_code))
            .col_expr(Column::Response, Expr::value(response))
            .col_expr(Column::ErrorMsg, Expr::value(error_msg))
            .col_expr(Column::CostMs, Expr::value(cost_ms))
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
            .col_expr(Column::ErrorMsg, Expr::value(Some(error_msg.to_string())))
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
