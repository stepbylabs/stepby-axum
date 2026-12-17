// stepby-axum/src/repository/sys_report_sub.rs
//! sys_report_sub 数据访问层（报表订阅表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展订阅特有查询：
//! - 按 sub_id / report_id 查询
//! - 分页查询（report_id/sub_name/status 过滤）
//! - 查询某报表下的订阅列表（下拉/级联）
//! - 查询全部启用订阅（供定时推送扫描）
//! - 按 ID 列表物理/逻辑删除
//! - 更新 last_run_time
//! - 级联删除某报表的所有订阅

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_report_sub::{ActiveModel, Column, Entity as SysReportSub, Model};
use crate::repository::base::BaseRepository;

/// 报表订阅 Repository
#[derive(Clone)]
pub struct SysReportSubRepository {
    base: BaseRepository<SysReportSub>,
}

impl SysReportSubRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysReportSub> {
        &self.base
    }

    /// 按 sub_id 查询订阅（未删除）
    pub async fn find_by_id(&self, sub_id: i64) -> Result<Option<Model>, DbErr> {
        SysReportSub::find()
            .filter(Column::SubId.eq(sub_id))
            .filter(Column::DelFlag.ne("2"))
            .one(self.base.db())
            .await
    }

    /// 查询全部启用订阅（status='0' 且未删除），**按租户分组**返回，供定时推送扫描。
    ///
    /// 定时推送为后台批量任务：必须先按租户分组，再逐组以该组 tid 为上下文生成快照，
    /// 严禁跨租户聚合数据（A 租户报表不得统计 B 租户数据）。
    pub async fn find_all_enabled(&self) -> Result<Vec<(i64, Vec<Model>)>, DbErr> {
        let rows = SysReportSub::find()
            .filter(Column::Status.eq("0"))
            .filter(Column::DelFlag.ne("2"))
            .order_by_asc(Column::SubId)
            .all(self.base.db())
            .await?;
        Ok(crate::common::tenant::group_by_tenant(rows, |s| {
            s.tenant_id
        }))
    }

    /// 分页查询订阅（report_id/sub_name/status 过滤）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 或未命中时回退默认 `sub_id ASC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        report_id: Option<i64>,
        sub_name: Option<&str>,
        status: Option<&str>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysReportSub::find();
        query = query.filter(Column::DelFlag.ne("2"));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(rid) = report_id {
            query = query.filter(Column::ReportId.eq(rid));
        }
        if let Some(name) = sub_name {
            query = query.filter(Column::SubName.like(like_contains(name)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }

        let total = query.clone().count(self.base.db()).await?;
        let rows = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_asc(Column::SubId),
            None => query.order_by_asc(Column::SubId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// 按 ID 列表查询订阅（用于删除前校验）
    pub async fn find_by_ids(&self, sub_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if sub_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysReportSub::find()
            .filter(Column::SubId.is_in(sub_ids.to_vec()))
            .filter(Column::DelFlag.ne("2"))
            .all(self.base.db())
            .await
    }

    /// 按 ID 列表物理删除
    pub async fn delete_by_ids(&self, sub_ids: Vec<i64>) -> Result<DeleteResult, DbErr> {
        SysReportSub::delete_many()
            .filter(Column::SubId.is_in(sub_ids))
            .exec(self.base.db())
            .await
    }

    /// 按 ID 列表逻辑删除（del_flag='2'）
    pub async fn soft_delete_by_ids(&self, sub_ids: &[i64]) -> Result<UpdateResult, DbErr> {
        self.soft_delete_by_ids_conn(self.base.db(), sub_ids).await
    }

    /// [`Self::soft_delete_by_ids`] 的**事务内版本**（b468）。
    ///
    /// 审计留痕必须与业务写同事务（原方法只用 `self.base.db()`，在
    /// `transaction(|txn| ...)` 里调用会另开连接）。同一段 SQL 的唯一实现。
    /// 保留 `soft_delete_time::deleted_at_expr()`（b456 立的"软删必须同时写删除时刻"）。
    pub async fn soft_delete_by_ids_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        sub_ids: &[i64],
    ) -> Result<UpdateResult, DbErr> {
        SysReportSub::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::SubId.is_in(sub_ids.to_vec()))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }

    /// 级联逻辑删除某报表下的全部订阅（删除报表时调用）
    pub async fn soft_delete_by_report_id(&self, report_id: i64) -> Result<UpdateResult, DbErr> {
        SysReportSub::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::ReportId.eq(report_id))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 按 report_id 列表级联软删全部订阅（事务内版本，E1-f 单事务包络）
    pub async fn soft_delete_by_report_ids_conn<C: ConnectionTrait>(
        &self,
        txn: &C,
        report_ids: &[i64],
    ) -> Result<UpdateResult, DbErr> {
        if report_ids.is_empty() {
            return Ok(UpdateResult::default());
        }
        SysReportSub::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::ReportId.is_in(report_ids.to_vec()))
            // b568：已删订阅不得被报表级联再次改写删除时刻（保留首次删除的
            // update_time 快照，避免与 b566 删除审计/CAS 口径漂移）。
            .filter(Column::DelFlag.ne("2"))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(txn)
            .await
    }

    /// 更新 last_run_time（定时推送成功后调用）
    pub async fn update_last_run_time(
        &self,
        sub_id: i64,
        last_run_time: chrono::NaiveDateTime,
    ) -> Result<UpdateResult, DbErr> {
        SysReportSub::update_many()
            .col_expr(Column::LastRunTime, Expr::value(last_run_time))
            .filter(Column::SubId.eq(sub_id))
            .exec(self.base.db())
            .await
    }

    /// 插入订阅
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新订阅
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }
}
