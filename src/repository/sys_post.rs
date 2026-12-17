// stepby-axum/src/repository/sys_post.rs
//! sys_post 数据访问层
//!
//! 继承 BaseRepository 通用 CRUD，扩展岗位特有查询：
//! - 软删除过滤（del_flag = '0'）
//! - 按状态查询
//! - 按岗位编码查询（查重）

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_post::{ActiveModel, Column, Entity as SysPost, Model};
use crate::repository::base::BaseRepository;

/// 岗位 Repository
#[derive(Clone)]
pub struct SysPostRepository {
    base: BaseRepository<SysPost>,
}

impl SysPostRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysPost> {
        &self.base
    }

    /// 查询未删除岗位（del_flag = '0'）。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户岗位（`tenant_id = tid`）；
    /// `None`（平台操作者）→ 全量不过滤。
    pub async fn find_active_all(&self, tenant_scope: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysPost::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.all(self.base.db()).await
    }

    /// 按岗位编码查询（查重用）
    pub async fn find_by_post_code(&self, post_code: &str) -> Result<Option<Model>, DbErr> {
        SysPost::find()
            .filter(Column::PostCode.eq(post_code))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(self.base.db())
            .await
    }

    /// 按 post_id 列表查询未删除岗位（用于获取岗位名称拼接 postGroup）
    pub async fn find_by_ids(&self, post_ids: Vec<i64>) -> Result<Vec<Model>, DbErr> {
        if post_ids.is_empty() {
            return Ok(vec![]);
        }
        SysPost::find()
            .filter(Column::PostId.is_in(post_ids))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(self.base.db())
            .await
    }

    /// 软删除岗位
    pub async fn soft_delete(&self, post_id: i64) -> Result<UpdateResult, DbErr> {
        SysPost::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::PostId.eq(post_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 软删除岗位（使用指定连接，用于事务内调用）
    pub async fn soft_delete_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        post_id: i64,
    ) -> Result<UpdateResult, DbErr> {
        SysPost::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::PostId.eq(post_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }

    /// 软删除岗位并重命名 post_code（REGRESS-003：释放唯一索引 uk_sys_post_code）
    ///
    /// 软删除记录仍占用 post_code 唯一索引，导致无法重新创建同 post_code。
    /// 在同一 UPDATE 中将 post_code 改为 `{original}_deleted_{post_id}`，避免冲突。
    ///
    /// b573：SQL 自带存活过滤，重复/并发删除不再命中已删行改写删除时刻与重命名。
    pub async fn soft_delete_with_rename_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        post_id: i64,
        new_post_code: String,
    ) -> Result<UpdateResult, DbErr> {
        SysPost::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .col_expr(Column::PostCode, Expr::value(new_post_code))
            .filter(Column::PostId.eq(post_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(conn)
            .await
    }

    /// 按 post_id 查询未删除岗位
    pub async fn find_active_by_id(&self, post_id: i64) -> Result<Option<Model>, DbErr> {
        SysPost::find()
            .filter(Column::PostId.eq(post_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(self.base.db())
            .await
    }

    /// 按 post_id 查询未删除岗位（事务内调用，b573：CAS 落空后回读区分 404 与并发改）
    pub async fn find_active_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        post_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysPost::find()
            .filter(Column::PostId.eq(post_id))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .one(conn)
            .await
    }

    /// 按 post_id 批量查询未删除岗位（事务内调用）
    ///
    /// b339：过滤口径与批删前的单条点查逐字同源（`del_flag = '0'`），
    /// 供批删把 N 次点查收敛成 1 次 `IN (...)`，保持"缺失即 404"的逐 id 判定顺序。
    pub async fn find_active_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        post_ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        if post_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysPost::find()
            .filter(Column::PostId.is_in(post_ids.iter().copied()))
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .all(conn)
            .await
    }

    /// 多条件分页查询（post_code 模糊，post_name 模糊，status 精确，创建时间闭区间）
    ///
    /// `begin` / `end` 为 UTC naive 时间边界（由 service 的 `parse_query_range` 统一换算）；
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `post_id ASC` 稳定排序。
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        post_code: Option<&str>,
        post_name: Option<&str>,
        status: Option<&str>,
        begin: Option<NaiveDateTime>,
        end: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysPost::find().filter(crate::common::alive::del_flag_alive_condition(
            Column::DelFlag,
        ));
        // 多租户 Phase 2：租户用户仅见本租户岗位；平台 0 不过滤
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(code) = post_code {
            query = query.filter(Column::PostCode.like(like_contains(code)));
        }
        if let Some(name) = post_name {
            query = query.filter(Column::PostName.like(like_contains(name)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        if let Some(begin) = begin {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end {
            query = query.filter(Column::CreateTime.lte(end));
        }
        // P1：稳定排序，防翻页重复/漏行；动态排序（白名单已解析）优先，默认 post_id ASC
        query = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_asc(Column::PostId),
            None => query.order_by_asc(Column::PostId),
        };

        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 插入岗位
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新岗位
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// B-3 / b284：批量取给定岗位 ID 中**实际存在且未删除**行的 `(id, tenant_id)` 配对。
    ///
    /// 供调用方的两道判据**共用一次查询**：① 存在性（`unresolved_ids` 比对 id 集合）；
    /// ② 租户归属（`tenant_allowed` 比对 tenant_id）。只回 `tenant_id` 的旧形态让
    /// ① 形同虚设——它拿资源 id 去比租户 id 集合，正常分配会被误判成"缺失"
    /// （b284 实测：`role_id=2 / tenant_id=0` ⇒ 2 不在 {0} 里 ⇒ 全量 400）。
    ///
    /// 过滤 `del_flag='0'`：已删行的 tenant_id 仍然合法，不过滤会把"分配一个已删除
    /// 岗位"放过去，绑定行照写、读侧不显示 ⇒ 管理员以为已分配、实际静默失效。
    /// 不存在的 id 不出现在结果中，由调用方按需求点名 400。
    pub async fn active_id_tenant_pairs(&self, ids: &[i64]) -> Result<Vec<(i64, i64)>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysPost::find()
            .select_only()
            .column(Column::PostId)
            .column(Column::TenantId)
            .filter(crate::common::alive::del_flag_alive_condition(
                Column::DelFlag,
            ))
            .filter(Column::PostId.is_in(ids.to_vec()))
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await
    }
}
