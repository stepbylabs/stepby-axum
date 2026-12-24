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
use sea_orm::sea_query::{Expr, Query, SelectStatement};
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

    /// 保留期清理：删除 create_time 早于 cutoff 的**终态**发送记录。
    ///
    /// 终态 = `status IN ('0','1')`（成功 / 失败终态），以及兼容旧数据的
    /// `status IS NULL AND send_time IS NOT NULL`。失败终态（`status='1'`，
    /// 重试耗尽/渠道缺失/参数坏行）的 `send_time` 恒为 NULL，旧实现按
    /// `send_time < cutoff` 删除会让这类死信**永远清不掉**（只增不减）；
    /// 改按 `create_time` 后成功与失败终态都能按保留期收敛。
    ///
    /// `status='2'`（待重试）在仍有重试额度（`retry_count < max_retry_count`）时
    /// 无论多旧都**不清理**：它仍在重试队列里，清掉等于静默丢弃尚未投递的通知。
    /// 例外：`retry_count >= max_retry_count` 的待重试行已被 `find_pending_retry`
    /// 永久排除（认领后进程崩溃可留下这种"僵尸待重试"），实际已不可再投递，
    /// 按终态纳入清理，避免永远占据 status='2' 只增不减。
    /// tenant_scope=Some(t) 仅清理该租户；None（平台兜底清理）→ 全量。
    pub async fn delete_older_than(
        &self,
        cutoff: NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysMsgSendLog::delete_many()
            .filter(Column::CreateTime.lt(cutoff))
            .filter(terminal_send_log_condition());
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.exec(self.base.db()).await
    }

    /// 清空**终态**发送记录（可选 limit 上限；limit=None 时清空全部终态）。
    ///
    /// 与保留期清理共用 `terminal_send_log_condition`：`status='2'` 待重试
    /// 行即使被管理员点「清空」也必须保留（它们尚未投递，删除等同丢弃队列）。
    /// 旧实现无差别删除全部行，且 limit 分支拼裸 SQL；现在统一走实体查询，
    /// 同一谓词只定义一次。
    /// tenant_scope=Some(t) 时仅清理该租户记录（mass-clean 必须按租户过滤）。
    pub async fn clean(&self, limit: Option<u64>, tenant_scope: Option<i64>) -> Result<u64, DbErr> {
        if let Some(l) = limit {
            let mut select = SysMsgSendLog::find().filter(terminal_send_log_condition());
            if let Some(t) = tenant_scope {
                select = select.filter(Column::TenantId.eq(t));
            }
            let ids: Vec<i64> = select
                .order_by_desc(Column::LogId)
                .limit(l)
                .all(self.base.db())
                .await?
                .into_iter()
                .map(|m| m.log_id)
                .collect();
            if ids.is_empty() {
                return Ok(0);
            }
            // 删除时再次带终态谓词：选中后并发被 markPending 交回队列的行不得被误删
            return SysMsgSendLog::delete_many()
                .filter(Column::LogId.is_in(ids))
                .filter(terminal_send_log_condition())
                .exec(self.base.db())
                .await
                .map(|d| d.rows_affected);
        }
        let mut stmt = SysMsgSendLog::delete_many().filter(terminal_send_log_condition());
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

    // ==================== b678：站内信收件箱（收件人视角） ====================

    /// 收件人「我的站内信」分页（按 `log_id DESC`，最新在前）。
    ///
    /// 谓词统一来自同模块 `my_site_message_condition`：列表 / 未读数 / 单条/全部已读四条路径
    /// 共用同一份过滤（`to_addr = 用户 id` + `status='0'` + `send_time IS NOT NULL` +
    /// site 渠道），避免分页能看见但未读数不算、或能越权把别人的记录标已读。
    pub async fn find_my_site_page(
        &self,
        user_id: i64,
        offset: u64,
        limit: u64,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let query = SysMsgSendLog::find().filter(my_site_message_condition(user_id));
        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            .order_by_desc(Column::LogId)
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 收件人未读站内信数（`read_time IS NULL`）。
    pub async fn count_my_site_unread(&self, user_id: i64) -> Result<u64, DbErr> {
        SysMsgSendLog::find()
            .filter(my_site_message_condition(user_id))
            .filter(Column::ReadTime.is_null())
            .count(self.base.db())
            .await
    }

    /// 把本人指定 log_id 的**未读**站内信标为已读，返回实际更新条数。
    ///
    /// 谓词里带 `to_addr = user_id` 与 `read_time IS NULL`：别人的 log_id 传进来命中 0 行
    /// （不泄露存在性、不能越权改他人阅读状态），重复标记同一条返回 0（幂等，不刷新已读时刻）。
    pub async fn mark_my_site_read(
        &self,
        log_ids: &[i64],
        user_id: i64,
        now: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        if log_ids.is_empty() {
            return Ok(0);
        }
        SysMsgSendLog::update_many()
            .col_expr(Column::ReadTime, Expr::value(now))
            .filter(my_site_message_condition(user_id))
            .filter(Column::LogId.is_in(log_ids.to_vec()))
            .filter(Column::ReadTime.is_null())
            .exec(self.base.db())
            .await
            .map(|r| r.rows_affected)
    }

    /// 把本人全部未读站内信标为已读，返回实际更新条数。
    pub async fn mark_all_my_site_read(
        &self,
        user_id: i64,
        now: NaiveDateTime,
    ) -> Result<u64, DbErr> {
        SysMsgSendLog::update_many()
            .col_expr(Column::ReadTime, Expr::value(now))
            .filter(my_site_message_condition(user_id))
            .filter(Column::ReadTime.is_null())
            .exec(self.base.db())
            .await
            .map(|r| r.rows_affected)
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

/// 终态发送记录的**唯一**谓词（保留期清理与手工清空共用）。
///
/// - `status='0'` 成功、`status='1'` 失败终态：可清理；
/// - `status='2'` 待重试：仍有额度（`retry_count < max_retry_count`，NULL 比较
///   为未知一律保留）时永不清理；已达上限的僵尸待重试已不可再投递，按终态可清理；
/// - `status IS NULL`：仅当带 `send_time`（旧数据已完成投递）才视为终态，
///   未知且无发送时间的行按待处理保留，避免误删在途记录。
fn terminal_send_log_condition() -> Condition {
    Condition::any()
        .add(Column::Status.is_in(["0", "1"]))
        .add(
            Condition::all()
                .add(Column::Status.eq("2"))
                .add(Expr::col(Column::RetryCount).gte(Expr::col(Column::MaxRetryCount))),
        )
        .add(
            Condition::all()
                .add(Column::Status.is_null())
                .add(Column::SendTime.is_not_null()),
        )
}

/// site 类型渠道编码子查询（`sys_msg_channel.channel_type = 'site'`）。
///
/// 历史/既有渠道不一定编码为字面量 `site`（例如 `c_site`、`site_inner`），
/// 所以收件箱判定不能只写 `channel_code = 'site'`，必须同时认渠道表里类型为 site 的编码。
fn site_channel_code_subquery() -> SelectStatement {
    Query::select()
        .column(crate::entity::sys_msg_channel::Column::ChannelCode)
        .from(crate::entity::sys_msg_channel::Entity)
        .and_where(crate::entity::sys_msg_channel::Column::ChannelType.eq("site"))
        .to_owned()
}

/// 「某用户的可见站内信」唯一谓词（列表 / 未读数 / 标记已读 / 全部已读共用）。
///
/// 四条约束缺一不可：
/// - `to_addr = user_id.to_string()`：站内信投递约定 `to_addr` 是目标用户 id 字符串；
///   **不能**按 `tenant_id` 过滤——发送记录归模板租户（平台模板为 0），不归收件人租户；
/// - `status='0'`：仅成功行；
/// - `send_time IS NOT NULL`：被用户偏好/免打扰抑制的站内信写 `status='0'` 但无发送时间
///   （b678 DispatchOutcome::Suppressed），不属于收件箱可见消息；
/// - `channel_code = 'site' OR channel_code IN (site 类型渠道)`：排除投递给同一用户 id
///   字符串的邮件/短信等其它渠道记录（例如 to_addr 恰为数字串的邮件地址）。
fn my_site_message_condition(user_id: i64) -> Condition {
    let site_codes = site_channel_code_subquery();
    Condition::all()
        .add(Column::ToAddr.eq(user_id.to_string()))
        .add(Column::Status.eq("0"))
        .add(Column::SendTime.is_not_null())
        .add(
            Condition::any()
                .add(Column::ChannelCode.eq("site"))
                .add(Expr::col(Column::ChannelCode).in_subquery(site_codes)),
        )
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

    /// 保留期清理按 create_time 仅删终态：
    /// - 过期成功（status=0）与过期失败终态（status=1，send_time=NULL，旧实现永远漏删）都清理；
    /// - 过期待重试（status=2）永不清理；
    /// - cutoff 边界（严格 lt）与新鲜终态保留。
    #[tokio::test]
    async fn delete_older_than_cleans_terminal_rows_and_preserves_pending() {
        let db = migrated_db().await.unwrap();
        let repo = SysMsgSendLogRepository::new(db.clone());
        let now = chrono::Utc::now().naive_utc();
        let old = now - chrono::Duration::days(120);
        let fresh = now - chrono::Duration::days(1);
        let cutoff = now - chrono::Duration::days(90);

        let seed = |tenant: i64,
                    status: Option<&str>,
                    send_time: Option<NaiveDateTime>,
                    create_time: NaiveDateTime| {
            let repo = repo.clone();
            let status = status.map(str::to_string);
            async move {
                repo.insert(ActiveModel {
                    tenant_id: Set(tenant),
                    to_addr: Set("retention@example.test".to_string()),
                    template_code: Set(Some("ut-ret".to_string())),
                    channel_code: Set(Some("email".to_string())),
                    status: Set(status),
                    send_time: Set(send_time),
                    create_time: Set(Some(create_time)),
                    ..Default::default()
                })
                .await
                .unwrap()
            }
        };

        let old_success = seed(1, Some("0"), Some(old), old).await;
        // 失败终态：retry_pending 用完/不可投递后 send_time 恒为 NULL（旧实现漏删）
        let old_failed = seed(1, Some("1"), None, old).await;
        let old_pending = seed(1, Some("2"), None, old).await;
        // 僵尸待重试：重试额度已耗尽（认领后进程崩溃/历史坏行），find_pending_retry
        // 永远不再选中，实际已不可投递，必须与失败终态一样按保留期收敛
        let old_exhausted_pending = repo
            .insert(ActiveModel {
                tenant_id: Set(1),
                to_addr: Set("retention-exhausted@example.test".to_string()),
                template_code: Set(Some("ut-ret".to_string())),
                channel_code: Set(Some("email".to_string())),
                status: Set(Some("2".to_string())),
                retry_count: Set(Some(3)),
                max_retry_count: Set(Some(3)),
                send_time: Set(None),
                create_time: Set(Some(old)),
                ..Default::default()
            })
            .await
            .unwrap();
        let fresh_failed = seed(1, Some("1"), None, fresh).await;
        let edge_failed = seed(1, Some("1"), None, cutoff).await;
        let status_null_done = seed(1, None, Some(old), old).await;
        let status_null_unknown = seed(1, None, None, old).await;

        let affected = repo
            .delete_older_than(cutoff, None)
            .await
            .unwrap()
            .rows_affected;
        assert_eq!(
            affected, 4,
            "应清理 2 条 status 终态 + 1 条旧数据已发送终态 + 1 条僵尸待重试，实际 {affected}"
        );

        let survivors: Vec<i64> = SysMsgSendLog::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.log_id)
            .collect();
        for kept in [
            old_pending.log_id,
            fresh_failed.log_id,
            edge_failed.log_id,
            status_null_unknown.log_id,
        ] {
            assert!(
                survivors.contains(&kept),
                "log_id={kept} 必须保留: {survivors:?}"
            );
        }
        for gone in [
            old_success.log_id,
            old_failed.log_id,
            status_null_done.log_id,
            old_exhausted_pending.log_id,
        ] {
            assert!(
                !survivors.contains(&gone),
                "log_id={gone} 应被清理: {survivors:?}"
            );
        }

        // 租户隔离：仅清理指定租户的终态
        let other_old = seed(2, Some("1"), None, old).await;
        let scoped = repo
            .delete_older_than(cutoff, Some(2))
            .await
            .unwrap()
            .rows_affected;
        assert_eq!(scoped, 1, "只应清理租户 2 的过期终态");
        let all = SysMsgSendLog::find().all(&db).await.unwrap();
        assert!(all.iter().all(|m| m.log_id != other_old.log_id));
        assert!(
            all.iter().any(|m| m.log_id == old_pending.log_id),
            "租户过滤清理也必须保留待重试行"
        );
    }

    /// 手工清空（含 limit 分支）同样只删终态，待重试队列必须保留；租户过滤生效。
    #[tokio::test]
    async fn clean_preserves_pending_and_honors_limit_and_tenant_scope() {
        let db = migrated_db().await.unwrap();
        let repo = SysMsgSendLogRepository::new(db.clone());
        let now = chrono::Utc::now().naive_utc();

        let seed = |tenant: i64, status: &str| {
            let repo = repo.clone();
            let status = status.to_string();
            async move {
                repo.insert(ActiveModel {
                    tenant_id: Set(tenant),
                    to_addr: Set("clean@example.test".to_string()),
                    status: Set(Some(status)),
                    send_time: Set(None),
                    create_time: Set(Some(now)),
                    ..Default::default()
                })
                .await
                .unwrap()
                .log_id
            }
        };

        let t1_done_a = seed(1, "0").await;
        let t1_done_b = seed(1, "1").await;
        let t1_pending = seed(1, "2").await;
        let t2_done = seed(2, "1").await;

        // limit=1 且只清租户 1：按 log_id desc 删最新一条终态
        let n = repo.clean(Some(1), Some(1)).await.unwrap();
        assert_eq!(n, 1, "limit=1 只清理 1 条终态");
        let left: Vec<i64> = SysMsgSendLog::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.log_id)
            .collect();
        assert!(left.contains(&t1_pending), "待重试行不能被清空");
        assert!(left.contains(&t2_done), "他租记录不能被清空");
        assert_eq!(
            left.iter()
                .filter(|id| **id == t1_done_a || **id == t1_done_b)
                .count(),
            1,
            "租户 1 的两条终态只应删一条"
        );

        // 无 limit 清空租户 1：剩余终态删除，待重试仍保留
        let n = repo.clean(None, Some(1)).await.unwrap();
        assert_eq!(n, 1, "剩余 1 条终态被清理");
        let left: Vec<i64> = SysMsgSendLog::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.log_id)
            .collect();
        assert_eq!(
            left,
            vec![t1_pending, t2_done],
            "租户 1 只保留待重试行，租户 2 不受影响"
        );

        // 平台视角全量清空：只删租户 2 终态，待重试仍保留
        let n = repo.clean(None, None).await.unwrap();
        assert_eq!(n, 1);
        let left: Vec<i64> = SysMsgSendLog::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|m| m.log_id)
            .collect();
        assert_eq!(left, vec![t1_pending], "全量清空也不得删除待重试记录");
    }
}
