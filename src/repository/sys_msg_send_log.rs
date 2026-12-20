// stepby-axum/src/repository/sys_msg_send_log.rs
//! sys_msg_send_log 数据访问层（消息发送记录表）
//!
//! 扩展方法：
//! - 按 to_addr/template_code/channel_code/status 过滤分页查询
//! - 按 ID 列表物理删除
//! - clean 清空（可加 limit 上限）
//! - 批量将指定记录置为待重试 status='2'（retry_log / trigger retry）
//! - 更新 retry_count 与 last_error
//! - 查询待重试批次（status='2' 且 retry_count<max_retry_count）
//! - 按 log_id 更新记录

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_msg_send_log::{ActiveModel, Column, Entity as SysMsgSendLog, Model};
use crate::repository::base::BaseRepository;

/// 消息发送记录 Repository
#[derive(Clone)]
pub struct SysMsgSendLogRepository {
    base: BaseRepository<SysMsgSendLog>,
}

impl SysMsgSendLogRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysMsgSendLog> {
        &self.base
    }

    /// 多条件分页查询（to_addr/template_code/channel_code/status 精确过滤；send_time 范围）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `log_id DESC`。
    /// 时间范围按 `send_time` 过滤（与列表展示的发送时间列一致）；待发送记录
    /// `send_time` 为 NULL，不落入任何范围（语义：查询已发送记录的时间段）。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        to_addr: Option<&str>,
        template_code: Option<&str>,
        channel_code: Option<&str>,
        status: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysMsgSendLog::find();
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(addr) = to_addr {
            query = query.filter(Column::ToAddr.like(like_contains(addr)));
        }
        if let Some(tc) = template_code {
            query = query.filter(Column::TemplateCode.eq(tc));
        }
        if let Some(cc) = channel_code {
            query = query.filter(Column::ChannelCode.eq(cc));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::SendTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::SendTime.lte(end));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 log_id DESC
        let rows = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_desc(Column::LogId),
            None => query.order_by_desc(Column::LogId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 按 ID 列表物理删除记录
    pub async fn delete_by_ids(&self, log_ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysMsgSendLog::delete_many()
            .filter(Column::LogId.is_in(log_ids))
            .exec(self.base.db())
            .await
    }

    /// 保留期清理：删除 send_time 早于 cutoff 的已完成投递记录（批五十七）
    ///
    /// send_time IS NULL（待发送/重试中）的记录永不清理；
    /// tenant_scope=Some(t) 仅清理该租户；None（平台兜底清理）→ 全量。
    pub async fn delete_older_than(
        &self,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysMsgSendLog::delete_many()
            .filter(Column::SendTime.is_not_null())
            .filter(Column::SendTime.lt(cutoff));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.exec(self.base.db()).await
    }

    /// 清空发送记录（可选 limit 上限，防误删全表；limit=None 时清空全部）
    ///
    /// tenant_scope=Some(t) 时仅清理该租户记录（mass-clean 必须按租户过滤）。
    pub async fn clean(&self, limit: Option<u64>, tenant_scope: Option<i64>) -> Result<u64, DbErr> {
        // limit 仅当存在时限制，避免误删全表；None 表示全部清空
        if let Some(l) = limit {
            let where_clause = match tenant_scope {
                Some(t) => format!("WHERE tenant_id = {t} "),
                None => String::new(),
            };
            let sql = format!(
                "DELETE FROM sys_msg_send_log WHERE log_id IN (SELECT log_id FROM sys_msg_send_log {where_clause}ORDER BY log_id DESC LIMIT {})",
                l
            );
            // execute_unprepared 返回 QueryResult，转换为 DeleteResult（rows_affected 对齐调用方语义）
            return self
                .base
                .db()
                .execute_unprepared(&sql)
                .await
                .map(|qr| qr.rows_affected());
        }
        let mut stmt = SysMsgSendLog::delete_many();
        if let Some(t) = tenant_scope {
            stmt = stmt.filter(Column::TenantId.eq(t));
        }
        stmt.exec(self.base.db()).await.map(|d| d.rows_affected)
    }

    /// 按 ID 列表把**失败终态**（status='1'）记录交回重试队列（status='2' 且重算额度）。
    ///
    /// 状态域：0=成功 1=失败（重试耗尽）2=待重试。两个条件都是必要的：
    /// - 带 `status='1'` 过滤：批量入口的选中集常混有成功行，无条件置 '2' 会被
    ///   `find_pending_retry` 重新投递，造成**对已成功收件人的重复短信/邮件**；
    ///   单条 retry_logs 仍允许对任意记录显式重发（操作员点在某一行上的主动动作）。
    /// - 同时把 `retry_count` 归零：失败终态行必然 retry_count>=max，而
    ///   `find_pending_retry` 只取 retry_count<max 的行——只改 status 会让它
    ///   永远停在"待重试"（既不发送也不再判定失败），等于把死信换成死循环。
    ///
    /// 因此 rows_affected 即"真正被交回队列的条数"，可直接提示用户。
    pub async fn mark_pending_retry(&self, log_ids: &[i64]) -> Result<UpdateResult, DbErr> {
        SysMsgSendLog::update_many()
            .col_expr(Column::Status, Expr::value("2"))
            .col_expr(Column::RetryCount, Expr::value(0i32))
            .filter(Column::LogId.is_in(log_ids.to_vec()))
            .filter(Column::Status.eq("1"))
            .exec(self.base.db())
            .await
    }

    /// 查询待重试记录（status='2' 且 retry_count<max_retry_count），按 log_id 升序取 limit 条
    pub async fn find_pending_retry(
        &self,
        limit: u64,
        tenant_scope: Option<i64>,
        active_tenant_ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        let mut q = SysMsgSendLog::find();
        q = q.filter(Column::Status.eq("2"));
        // retry_count < max_retry_count（跨库兼容写法：使用原样表达式）
        q = q.filter(Expr::col(Column::RetryCount).lt(Expr::col(Column::MaxRetryCount)));
        // b656：非 Active 租户的出站消息不重试；在 SQL 候选层排除，避免其积压行占满批次饿死活租户。
        q = q.filter(Column::TenantId.is_in(active_tenant_ids.to_vec()));
        if let Some(tid) = tenant_scope {
            q = q.filter(Column::TenantId.eq(tid));
        }
        q.order_by_asc(Column::LogId)
            .limit(limit)
            .all(self.base.db())
            .await
    }

    /// 按 log_id 更新记录（重试后更新状态/retry_count/last_error/send_time）
    ///
    /// b417：与 `insert` 同源钳制——重试失败时写回的 `last_error` 同样可能超列宽。
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(clamp_last_error(model)).await
    }

    /// 原子认领一次重试：`retry_count` 从 `expected` 加到 `expected + 1`，只有真正加上的
    /// 那个调用者才允许投递（返回 `true`）。
    ///
    /// 为什么用 `retry_count` 做版本号而不是新增「发送中」状态：状态机只有 0/1/2 三档，
    /// 新增一档会同时改变列表筛选、统计口径与前端枚举；`retry_count` 本来就是「已重试次数」，
    /// 用它做 CAS 不需要迁移、不需要新状态，且失败时保持单调递增。
    ///
    /// **刻意不按 `status` 过滤**：单条 `retry_logs` 允许对任意记录显式重发是既有契约
    /// （操作员点在某一行上的主动动作；前端只在失败/待重试行给出入口，见
    /// `views/system/message/log/index.vue::handleRetry`）。并发去重靠版本号即可——
    /// 两个请求从同一份快照出发时只有一个能把 `retry_count` 从 `expected` 推到 `expected+1`。
    pub async fn claim_retry(&self, log_id: i64, expected: i32) -> Result<bool, DbErr> {
        // retry_count 可空：NULL 与 0 都要能被 `expected == 0` 认领（否则旧数据永远抢不到）。
        let retry_cond = if expected == 0 {
            sea_orm::Condition::any()
                .add(Column::RetryCount.is_null())
                .add(Column::RetryCount.eq(0))
        } else {
            sea_orm::Condition::all().add(Column::RetryCount.eq(expected))
        };
        let res = SysMsgSendLog::update_many()
            .col_expr(
                Column::RetryCount,
                Expr::col(Column::RetryCount).if_null(0).add(1),
            )
            .filter(Column::LogId.eq(log_id))
            .filter(retry_cond)
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected == 1)
    }

    /// 原子把"永远投不出去"的行落终态失败：仅当它**仍停在被加载时的待重试版本**才写。
    ///
    /// b345：此前 service 层用加载快照全行 `update`，两个调度实例各自读到 `retry_count=N`
    /// 后会互相覆盖，最后写入者的 `status='1'` 还会盖掉另一路已经成功投递写回的 `status='0'`
    /// （收件人确实收到了，管理端却显示永久失败）。与 `claim_retry` 同构的版本号 CAS
    /// 让"落终态"与"投递"只能有一个赢家；`status='2'` 谓词把手动显式重发成功行的
    /// 语义隔在门外（那条路径走 `AbortBatch`，不调本方法）。
    pub async fn terminate_unrecoverable(
        &self,
        log_id: i64,
        expected: i32,
        reason: &str,
    ) -> Result<bool, DbErr> {
        let retry_cond = if expected == 0 {
            sea_orm::Condition::any()
                .add(Column::RetryCount.is_null())
                .add(Column::RetryCount.eq(0))
        } else {
            sea_orm::Condition::all().add(Column::RetryCount.eq(expected))
        };
        let res = SysMsgSendLog::update_many()
            .col_expr(Column::Status, Expr::value("1"))
            .col_expr(
                Column::RetryCount,
                Expr::col(Column::RetryCount).if_null(0).add(1),
            )
            // b417：与 insert/update 同源钳制——`reason` 由调用方拼错误链，可能超列宽。
            .col_expr(
                Column::LastError,
                Expr::value(crate::common::text_limit::clamp_chars(
                    reason,
                    crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
                )),
            )
            .filter(Column::LogId.eq(log_id))
            .filter(Column::Status.eq("2"))
            .filter(retry_cond)
            .exec(self.base.db())
            .await?;
        Ok(res.rows_affected == 1)
    }

    /// 按 ID 列表批量查询记录（单次 SELECT，用于 retry 前校验）
    pub async fn find_by_ids(&self, log_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if log_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysMsgSendLog::find()
            .filter(Column::LogId.is_in(log_ids.to_vec()))
            .all(self.base.db())
            .await
    }

    /// 插入发送记录
    ///
    /// b417：`last_error` 是 `VARCHAR(1000)`，内容来自 SMTP/网关错误链（`format!("{e}")`）
    /// —— 长度不受控。SQLite 不校验列宽 ⇒ 本仓测试看不见；MySQL 严格模式/PG 会拒绝整条
    /// 插入，失败留痕与重试队列同时少一行（用户只看到"发送失败"却没有任何原因）。
    /// 钳制收在本仓库的插入/更新两个单点（service 有 5 个写入调用方）。
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(clamp_last_error(model)).await
    }
}

/// `last_error` 列宽钳制（按字符，见 `common::text_limit`）。
fn clamp_last_error(mut model: ActiveModel) -> ActiveModel {
    if let sea_orm::ActiveValue::Set(Some(msg)) = &model.last_error {
        model.last_error = sea_orm::ActiveValue::Set(Some(crate::common::text_limit::clamp_chars(
            msg,
            crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
        )));
    }
    model
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::test_support::migrated_db;
    use sea_orm::Set;

    /// 5000 字符的 SMTP 错误链 ⇒ `last_error` 落库必须钳到列宽（1000）+ 省略号。
    ///
    /// 可证伪：把 `insert` 里的 `clamp_last_error` 去掉后，SQLite 不校验列宽
    /// （本仓测试库），读回就是 5000 字符 ⇒ 当场红。MySQL 严格模式/PG 上这条
    /// **失败留痕**插入会直接报错——用户只看到"发送失败"，没有任何原因可查。
    #[tokio::test]
    async fn insert_clamps_overlong_last_error() {
        let db = migrated_db().await.unwrap();
        let repo = SysMsgSendLogRepository::new(db.clone());
        let am = ActiveModel {
            tenant_id: Set(0),
            to_addr: Set("probe@example.test".to_string()),
            status: Set(Some("1".to_string())),
            last_error: Set(Some("smtp: ".to_string() + &"x".repeat(5000))),
            ..Default::default()
        };
        let row = repo.insert(am).await.unwrap();
        let stored = row.last_error.clone().expect("失败行必须带原因");
        assert_eq!(
            stored.chars().count(),
            crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS,
            "超长失败原因必须钳到列宽"
        );
        assert!(stored.ends_with('…'));

        // update 与 insert 同源：重试失败写回的长原因同样被钳
        let mut am: ActiveModel = row.into();
        am.last_error = Set(Some("y".repeat(3000)));
        let updated = repo.update(am).await.unwrap();
        assert_eq!(
            updated.last_error.unwrap().chars().count(),
            crate::common::text_limit::LOG_TEXT_COLUMN_MAX_CHARS
        );
    }

    /// 短错误原样落库（钳制不得改写正常内容）；`None` 保持 `None`。
    #[tokio::test]
    async fn short_last_error_is_verbatim_and_none_stays_none() {
        let db = migrated_db().await.unwrap();
        let repo = SysMsgSendLogRepository::new(db.clone());
        let row = repo
            .insert(ActiveModel {
                tenant_id: Set(0),
                to_addr: Set("probe@example.test".to_string()),
                status: Set(Some("1".to_string())),
                last_error: Set(Some("smtp timeout".to_string())),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(row.last_error.as_deref(), Some("smtp timeout"));

        let row2 = repo
            .insert(ActiveModel {
                tenant_id: Set(0),
                to_addr: Set("probe2@example.test".to_string()),
                status: Set(Some("0".to_string())),
                last_error: Set(None),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(row2.last_error, None, "None 与空串是两件事");
    }
}
