// stepby-axum/src/repository/sys_job_log.rs
//! sys_job_log 数据访问层（定时任务调度日志表，物理删除）
//!
//! 继承 BaseRepository 通用 CRUD，扩展任务日志特有查询：
//! - 按任务名称查询
//! - 按状态查询（0=成功 1=失败）

use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_job_log::{ActiveModel, Column, Entity as SysJobLog, Model};
use crate::repository::base::BaseRepository;
use chrono::NaiveDateTime;

/// 定时任务日志 Repository
pub struct SysJobLogRepository {
    base: BaseRepository<SysJobLog>,
}

impl SysJobLogRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysJobLog> {
        &self.base
    }

    /// 按任务名称查询日志
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户日志；None（平台 0）不过滤。
    pub async fn find_by_job_name(
        &self,
        job_name: &str,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysJobLog::find().filter(Column::JobName.eq(job_name));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.all(self.base.db()).await
    }

    /// 按状态查询（0=成功 1=失败）
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户日志；None（平台 0）不过滤。
    pub async fn find_by_status(
        &self,
        status: &str,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysJobLog::find().filter(Column::Status.eq(status));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query.all(self.base.db()).await
    }

    /// 多条件分页查询（job_name 模糊，job_group/status 精确，时间范围，按 create_time 倒序）
    ///
    /// 多租户 Phase 2：tenant_scope=Some(tid) 仅返回本租户日志；None（平台 0）不过滤。
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `create_time DESC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        job_name: Option<&str>,
        job_group: Option<&str>,
        status: Option<&str>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysJobLog::find();
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(name) = job_name {
            query = query.filter(Column::JobName.like(like_contains(name)));
        }
        if let Some(group) = job_group {
            query = query.filter(Column::JobGroup.eq(group));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        // P1：时间解析上移 service（parse_query_date 统一"本地日→UTC"换算），
        // repository 只收 NaiveDateTime，避免时区边界错位与 DbErr::Custom 中文泄漏
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 create_time 倒序
        // b283 稳定分页：同一调度周期内多条任务同秒落库 ⇒ 主键兜底
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_desc(Column::JobLogId),
            None => query
                .order_by_desc(Column::CreateTime)
                .order_by_desc(Column::JobLogId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 按 ID 列表查询（多租户归属校验用）
    pub async fn find_by_ids(&self, ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysJobLog::find()
            .filter(Column::JobLogId.is_in(ids.to_vec()))
            .all(self.base.db())
            .await
    }

    /// 批量物理删除
    pub async fn delete_by_ids(&self, ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysJobLog::delete_many()
            .filter(Column::JobLogId.is_in(ids))
            .exec(self.base.db())
            .await
    }

    /// 插入任务日志
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 清空任务日志（物理删除；tenant_scope=None 时清空全部，Some(tid) 仅清本租户）
    pub async fn clean_all(&self, tenant_scope: Option<i64>) -> Result<DeleteResult, DbErr> {
        let mut query = SysJobLog::delete_many();
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.exec(self.base.db()).await
    }

    /// b397：删除早于 cutoff 的调度日志行（保留期清理，tenant_scope=None = 平台视角全量）
    ///
    /// 与 [`Self::clean_all`] 的区别：保留期清理按 create_time 截断（运维观测数据的价值
    /// 半衰期），清空按钮按全表。后台清理任务无操作人上下文，走平台视角（与
    /// logininfor/oper_log 的保留期清理同口径）。
    pub async fn delete_older_than(
        &self,
        cutoff: chrono::NaiveDateTime,
        tenant_scope: Option<i64>,
    ) -> Result<DeleteResult, DbErr> {
        let mut query = SysJobLog::delete_many().filter(Column::CreateTime.lt(cutoff));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.exec(self.base.db()).await
    }

    /// G-09 运行报表：窗口内**最近** `max_rows` 条调度日志（应用层聚合的数据源）
    ///
    /// 只取报表聚合所需列的完整 Model（ORM Select 语义），窗口过滤在 DB 侧完成
    /// （`create_time >= begin`），聚合在应用层按 UTC 日期分桶——刻意不做 SQL
    /// `GROUP BY date(...)`：三方言日期函数分叉（SQLite `date()` / MySQL `DATE()` /
    /// PostgreSQL `date_trunc`），应用层聚合零方言差异且单测友好；窗口由调用方
    /// 限制（days ≤ 30），行数有上界保护（`max_rows` 截断，防失控表拖垮报表接口）。
    ///
    /// 截断方向（b708）：必须按 `create_time DESC, job_log_id DESC` 取**最新**的
    /// `max_rows` 条。此前是 `ORDER BY create_time ASC LIMIT max_rows`——窗口内超过
    /// 上界时留下的是最旧的一批、把最近几天的运行全部丢出统计，界面却只在底部提示
    /// "已达上界"，顶部"总执行/成功率/今日趋势"看起来像任务最近没跑。同毫秒并列
    /// 时以主键倒序兜底，保证截断集合确定。
    ///
    /// 多租户：tenant_scope=Some(tid) 仅本租户；None（平台 0）不过滤。
    pub async fn find_window_for_stats(
        &self,
        begin: NaiveDateTime,
        max_rows: u64,
        tenant_scope: Option<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        let mut query = SysJobLog::find().filter(Column::CreateTime.gte(begin));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query
            .order_by_desc(Column::CreateTime)
            .order_by_desc(Column::JobLogId)
            .limit(max_rows)
            .all(self.base.db())
            .await
    }
}

#[cfg(test)]
mod delete_older_than_tests {
    use super::*;
    use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};

    /// 构造一行调度日志（create_time 显式给——被测函数按它过滤）
    async fn seed(
        db: &DatabaseConnection,
        job_log_id: i64,
        tenant_id: i64,
        create_time: NaiveDateTime,
    ) {
        let am = ActiveModel {
            job_log_id: Set(job_log_id),
            tenant_id: Set(tenant_id),
            job_name: Set(format!("job-{job_log_id}")),
            job_group: Set("DEFAULT".to_string()),
            invoke_target: Set("test.target".to_string()),
            job_message: Set(None),
            status: Set(Some("1".to_string())),
            exception_info: Set(None),
            duration_ms: Set(None),
            create_time: Set(Some(create_time)),
        };
        am.insert(db).await.unwrap();
    }

    /// b397 行为判据（真实迁移 schema + 真实 DB）：只删早于 cutoff 的行，
    /// 边界行（恰好等于 cutoff）保留（`lt` 严格小于——与 logininfor 的
    /// delete_older_than 同谓词口径）。
    #[tokio::test]
    async fn deletes_only_rows_older_than_cutoff() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = SysJobLogRepository::new(db.clone());

        let now = chrono::Utc::now().naive_utc();
        let old = now - chrono::Duration::days(100);
        let edge = now - chrono::Duration::days(90); // 恰好等于 cutoff（retention=90）
        let fresh = now - chrono::Duration::days(1);
        seed(&db, 1, 1, old).await;
        seed(&db, 2, 1, edge).await;
        seed(&db, 3, 1, fresh).await;

        let cutoff = now - chrono::Duration::days(90);
        let result = repo.delete_older_than(cutoff, None).await.unwrap();
        assert_eq!(result.rows_affected, 1, "只删严格早于 cutoff 的 1 行");

        // 幸存集合 = {edge, fresh}（严格 lt 语义：边界行保留）
        let survivors = SysJobLog::find().all(&db).await.unwrap();
        let mut ids: Vec<i64> = survivors.iter().map(|m| m.job_log_id).collect();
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
        let repo = SysJobLogRepository::new(db.clone());

        let old = chrono::Utc::now().naive_utc() - chrono::Duration::days(100);
        seed(&db, 10, 1, old).await;
        seed(&db, 11, 2, old).await;

        let cutoff = chrono::Utc::now().naive_utc();
        let result = repo.delete_older_than(cutoff, Some(1)).await.unwrap();
        assert_eq!(result.rows_affected, 1, "只删租户 1 的过期行");

        let survivors = SysJobLog::find().all(&db).await.unwrap();
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].tenant_id, 2, "租户 2 的行必须幸存");
    }

    /// b708 行为判据（真实迁移 schema + 真实 DB）：报表数据源触发行数上界时
    /// 必须保留**最新**的 `max_rows` 条（而不是最旧的一批），且租户谓词同时生效。
    ///
    /// 旧实现 `order_by_asc(CreateTime).limit(max_rows)` 会在超限窗口里把最近
    /// 几天的运行全部丢出报表，页面顶部"总执行/成功率"看起来像任务停了。
    #[tokio::test]
    async fn stats_window_keeps_newest_rows_when_capped_and_scoped() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .unwrap();
        let repo = SysJobLogRepository::new(db.clone());

        let now = chrono::Utc::now().naive_utc();
        seed(&db, 1, 1, now - chrono::Duration::days(3)).await;
        seed(&db, 2, 1, now - chrono::Duration::days(2)).await;
        seed(&db, 3, 1, now - chrono::Duration::days(1)).await;
        // 他租户更新的一行：既不能被租户 1 读到，也不能占租户 1 的上界名额
        seed(&db, 4, 2, now).await;

        let rows = repo
            .find_window_for_stats(now - chrono::Duration::days(7), 2, Some(1))
            .await
            .unwrap();
        let ids: Vec<i64> = rows.iter().map(|m| m.job_log_id).collect();
        assert_eq!(
            ids,
            vec![3, 2],
            "截断必须保留租户 1 最新的两行（最新优先），旧行与他租户行都不得入内"
        );
    }

    /// b397 形状锁：清理轮必须包含 job_log 分支且复用同一 retention_days。
    ///
    /// 立案事实：调度日志此前只有管理端手动删/清空，无自动保留期清理（对比
    /// oper/logininfor/frontendError 三类都有每日清理）——高频任务一年 52 万行
    /// 无限增长。本锁钉住"清理轮的第五类子清理"不被后续重构悄悄删掉。
    #[test]
    fn b397_cleanup_round_includes_job_log_branch() {
        let src = include_str!("../scheduler/mod.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            prod.contains("job_log_repo.delete_older_than(cutoff, None)"),
            "保留期清理轮必须包含调度日志分支（无限增长表回归）"
        );
        // 复用同一 retention_days（不得另开独立键造成口径分裂）
        assert!(
            prod.contains("cutoff_days_ago(retention_days)"),
            "调度日志清理必须复用 sys_log.retention_days（同一保留语义）"
        );
        // 失败必须进 failures 折叠（b187：子清理失败不得静默吞掉）
        assert!(
            prod.contains("清理调度日志失败"),
            "调度日志清理失败必须进 failures 折叠（整轮结局按失败处理）"
        );
    }
}
