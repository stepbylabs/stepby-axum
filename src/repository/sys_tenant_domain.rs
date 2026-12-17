// stepby-axum/src/repository/sys_tenant_domain.rs
//! sys_tenant_domain 数据访问层（多租户 Phase 3 域名绑定链路）
//!
//! 域名表语义：`domain` **全局唯一**（唯一索引不分软删，历史占用同样拦截），
//! 故占用探测必须用 [`SysTenantDomainRepository::find_by_domain_any`]（含软删行）。

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::entity::sys_tenant_domain::{Column, Entity as SysTenantDomain, Model};
use crate::repository::base::BaseRepository;

/// 租户域名 Repository
#[derive(Clone)]
pub struct SysTenantDomainRepository {
    base: BaseRepository<SysTenantDomain>,
}

impl SysTenantDomainRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysTenantDomain> {
        &self.base
    }

    /// 按 domain_id 查询未删除行
    pub async fn find_by_id(&self, domain_id: i64) -> Result<Option<Model>, DbErr> {
        SysTenantDomain::find()
            .filter(Column::DomainId.eq(domain_id))
            .filter(Column::DelFlag.eq("0"))
            .one(self.base.db())
            .await
    }

    /// 按 domain 查询（**含软删行**：唯一索引不分软删，历史占用同样需拦截）
    pub async fn find_by_domain_any(&self, domain: &str) -> Result<Option<Model>, DbErr> {
        SysTenantDomain::find()
            .filter(Column::Domain.eq(domain))
            .one(self.base.db())
            .await
    }

    /// 按 domain 查询**可解析**行为（del_flag='0' + status='0' + verify_status='1'）：
    /// host→tid 解析回源专用，仅返回已验证且启用的绑定。
    pub async fn find_active_by_domain(&self, domain: &str) -> Result<Option<Model>, DbErr> {
        SysTenantDomain::find()
            .filter(Column::Domain.eq(domain))
            .filter(Column::DelFlag.eq("0"))
            .filter(Column::Status.eq("0"))
            .filter(Column::VerifyStatus.eq("1"))
            .one(self.base.db())
            .await
    }

    /// 域名列表（del_flag='0'；`tenant_id=Some(tid)` 时仅本租户，`None` 为平台全量）
    pub async fn list(&self, tenant_id: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysTenantDomain::find().filter(Column::DelFlag.eq("0"));
        if let Some(tid) = tenant_id {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query
            .order_by_asc(Column::TenantId)
            .order_by_asc(Column::IsPrimary)
            .order_by_asc(Column::DomainId)
            .all(self.base.db())
            .await
    }

    /// 按租户查询主域名（is_primary='0'，未删除）
    pub async fn find_primary_by_tenant(&self, tenant_id: i64) -> Result<Option<Model>, DbErr> {
        SysTenantDomain::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::IsPrimary.eq("0"))
            .filter(Column::DelFlag.eq("0"))
            .order_by_asc(Column::DomainId)
            .one(self.base.db())
            .await
    }

    /// 该租户未删除域名数量
    pub async fn count_by_tenant(&self, tenant_id: i64) -> Result<u64, DbErr> {
        SysTenantDomain::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DelFlag.eq("0"))
            .count(self.base.db())
            .await
    }

    /// 插入一条域名行（返回完整 Model）
    pub async fn insert(
        &self,
        model: crate::entity::sys_tenant_domain::ActiveModel,
    ) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新一条域名行（返回更新后的 Model）
    pub async fn update(
        &self,
        model: crate::entity::sys_tenant_domain::ActiveModel,
    ) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 软删（del_flag='2'，并记录 update_by / update_time）。
    ///
    /// `freed_domain` 由 `common::soft_delete_key::freed_key` 生成：`domain` 是**全局唯一**索引
    /// （不含 del_flag），只软删会让该域名永久不可再绑定（同租户复活分支之外全是死路）。
    /// 改名与软删必须在同一条 UPDATE 里完成——分两步写的话，第二步失败会留下
    /// "行仍活跃但域名已改"的更坏状态。
    pub async fn soft_delete(
        &self,
        domain_id: i64,
        operator: &str,
        freed_domain: &str,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
    ) -> Result<u64, DbErr> {
        self.soft_delete_conn(
            self.base.db(),
            domain_id,
            operator,
            freed_domain,
            snapshot_update_time,
        )
        .await
    }

    /// [`Self::soft_delete`] 的**事务内版本**（b459）。
    ///
    /// 立的案：审计留痕必须与业务写同事务（分开写时业务已提交、审计失败就产生
    /// "域名已解绑但查不到是谁删的"）。而 `soft_delete` 只会用 `self.base.db()`
    /// —— 在 `transaction(|txn| ...)` 里调用它会拿到**另一个连接**，于是软删
    /// 在事务外提交、审计在事务内：`audit_delete` 回滚时那条软删已经落库。
    ///
    /// 这个函数是同一段 SQL 的唯一实现，`soft_delete` 只是它的非事务包装。
    pub async fn soft_delete_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        domain_id: i64,
        operator: &str,
        freed_domain: &str,
        snapshot_update_time: Option<chrono::NaiveDateTime>,
    ) -> Result<u64, DbErr> {
        let time_filter = match snapshot_update_time {
            Some(t) => Column::UpdateTime.eq(t),
            None => Column::UpdateTime.is_null(),
        };
        let res = SysTenantDomain::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .col_expr(Column::Domain, Expr::value(freed_domain))
            .col_expr(Column::UpdateBy, Expr::value(operator))
            .col_expr(
                Column::UpdateTime,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::DomainId.eq(domain_id))
            .filter(Column::DelFlag.eq("0"))
            .filter(time_filter)
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }
}
