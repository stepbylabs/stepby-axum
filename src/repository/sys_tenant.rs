// stepby-axum/src/repository/sys_tenant.rs
//! sys_tenant 数据访问层（多租户 Phase 3）
//!
//! 租户主表 = 租户身份唯一事实源（`tenant_id` 独立 id 空间，不复用 dept_id）。
//! 本 Repository 只做「租户行」的读写；组织树（sys_dept）与用户统计由服务层组合。

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::entity::sys_tenant::{Column, Entity as SysTenant, Model};
use crate::repository::base::BaseRepository;

/// 租户 Repository
#[derive(Clone)]
pub struct SysTenantRepository {
    base: BaseRepository<SysTenant>,
}

impl SysTenantRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysTenant> {
        &self.base
    }

    /// 按 tenant_id 查询未删除租户
    pub async fn find_active_by_id(&self, tenant_id: i64) -> Result<Option<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::DelFlag.eq("0"))
            .one(self.base.db())
            .await
    }

    /// 按 tenant_id 查询（含软删行，回收站/恢复链路用）
    pub async fn find_by_id_any(&self, tenant_id: i64) -> Result<Option<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::TenantId.eq(tenant_id))
            .one(self.base.db())
            .await
    }

    /// tenant_code 占用探测（**含软删行**：唯一索引不分软删，软删行经 `_del_{id}` 让位）
    pub async fn find_by_code_any(&self, tenant_code: &str) -> Result<Option<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::TenantCode.eq(tenant_code))
            .one(self.base.db())
            .await
    }

    /// 按 tenant_code 查询**可用**租户（DelFlag='0'；host→tid 解析回源用，status 判定在 service 层）
    pub async fn find_active_by_code(&self, tenant_code: &str) -> Result<Option<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::TenantCode.eq(tenant_code))
            .filter(Column::DelFlag.eq("0"))
            .one(self.base.db())
            .await
    }

    /// 租户名重复探测（仅未删除行；同一名字允许被软删租户占用）
    pub async fn find_active_by_name(&self, tenant_name: &str) -> Result<Option<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::TenantName.eq(tenant_name))
            .filter(Column::DelFlag.eq("0"))
            .one(self.base.db())
            .await
    }

    /// 批量查询 tenant_id → tenant_name（在线用户分层视图/审计展示；不含软删行）
    pub async fn find_name_map(&self, tenant_ids: &[i64]) -> Result<Vec<(i64, String)>, DbErr> {
        if tenant_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysTenant::find()
            .select_only()
            .column(Column::TenantId)
            .column(Column::TenantName)
            .filter(Column::TenantId.is_in(tenant_ids.to_vec()))
            .filter(Column::DelFlag.eq("0"))
            .into_tuple::<(i64, String)>()
            .all(self.base.db())
            .await
    }

    /// 全部启用租户（登录/公开页按域名或在册租户定位时使用）
    pub async fn find_all_active(&self) -> Result<Vec<Model>, DbErr> {
        SysTenant::find()
            .filter(Column::DelFlag.eq("0"))
            .order_by_asc(Column::TenantId)
            .all(self.base.db())
            .await
    }

    /// 租户状态 CAS（b475）：仅当行仍是 `from` 且未删除时改成 `to`，返回是否真正完成跃迁。
    ///
    /// 用条件 UPDATE 而不是"读旧快照 → 无条件写"（b337 同款口径）：`change_status` 的
    /// 停用分支会在**同一事务内**吊销该租户全部 PAT（不可逆）并踢线全部会话——
    /// 两个并发请求（停用 A / 启用 A）各自基于同一旧快照时，写序与吊销/踢线序可以相反，
    /// 终态出现"界面显示启用但 PAT 已全部吊销、会话已被踢"。CAS 让**只有真正完成
    /// 跃迁的那一次**拥有吊销/踢线动作权：落败方重读后同态幂等返回、异态 409。
    /// 数据库本身提供单行状态机原子性（`UPDATE … WHERE status=?`），三方言同形。
    pub async fn cas_update_status<C>(
        &self,
        conn: &C,
        tenant_id: i64,
        from: &str,
        to: &str,
        update_by: &str,
        update_time: chrono::NaiveDateTime,
    ) -> Result<bool, DbErr>
    where
        C: ConnectionTrait,
    {
        let res = SysTenant::update_many()
            .col_expr(Column::Status, Expr::value(to.to_string()))
            .col_expr(Column::UpdateBy, Expr::value(update_by.to_string()))
            .col_expr(Column::UpdateTime, Expr::value(update_time))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::Status.eq(from))
            .filter(Column::DelFlag.eq("0"))
            .exec(conn)
            .await?;
        Ok(res.rows_affected == 1)
    }
}
