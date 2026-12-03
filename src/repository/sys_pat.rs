// stepby-axum/src/repository/sys_pat.rs
//! 个人访问令牌（sys_pat 表）数据访问层
//!
//! 提供鉴权查库（按 token_hash）、按用户/全量分页、吊销与最近使用时间更新。
//! 插入使用应用生成的 pat_id（uuid），直接走 SeaORM `insert`，不经 BaseRepository::insert
//! （其对 MySQL 非自增主键表返回错误指引）。

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::entity::sys_pat::{ActiveModel, Column, Entity as SysPat, Model};
use crate::entity::sys_user;
use crate::repository::base::BaseRepository;

/// 个人访问令牌 Repository
#[derive(Clone)]
pub struct SysPatRepository {
    base: BaseRepository<SysPat>,
}

impl SysPatRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysPat> {
        &self.base
    }

    /// 按 token_hash 查询（鉴权热路径）
    pub async fn find_by_hash(&self, token_hash: &str) -> Result<Option<Model>, DbErr> {
        SysPat::find()
            .filter(Column::TokenHash.eq(token_hash))
            .one(self.base.db())
            .await
    }

    /// 插入一条令牌记录（pat_id 由调用方生成）
    pub async fn insert(&self, model: Model) -> Result<(), DbErr> {
        self.insert_conn(self.base.db(), model).await
    }

    /// [`Self::insert`] 的**事务内版本**（b459）。
    ///
    /// 审计留痕必须与业务写同事务（`insert` 只用 `self.base.db()`，在
    /// `transaction(|txn| ...)` 里调它会另开连接 ⇒ 令牌在事务外落库、
    /// 审计在事务内，回滚时令牌已生效）。同一段 SQL 的唯一实现。
    pub async fn insert_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        model: Model,
    ) -> Result<(), DbErr> {
        let am: ActiveModel = model.into();
        SysPat::insert(am).exec(conn).await?;
        Ok(())
    }

    /// 统计某用户当前有效（status='0'）令牌数，用于上限校验
    pub async fn count_active_by_user(&self, user_id: i64) -> Result<u64, DbErr> {
        SysPat::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Status.eq("0"))
            .count(self.base.db())
            .await
    }

    /// 按用户分页查询令牌（自助管理，含已吊销）
    pub async fn find_page_by_user(
        &self,
        user_id: i64,
        offset: u64,
        limit: u64,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let query = SysPat::find().filter(Column::UserId.eq(user_id));
        let total = query.clone().count(self.base.db()).await?;
        // b339：`create_time` 非唯一（MySQL DATETIME 秒精度，同一秒可建多枚令牌），
        // 单列排序 + OFFSET 无法构成全序 ⇒ 同值行会在相邻页重复/漏显。主键兜底。
        let rows = query
            .order_by_desc(Column::CreateTime)
            .order_by_desc(Column::PatId)
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 全量分页查询（管理员），可选按 user_id 过滤
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户令牌；`None`（平台）→ 全量。
    pub async fn find_page_all(
        &self,
        user_id: Option<i64>,
        offset: u64,
        limit: u64,
        tenant_scope: Option<i64>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysPat::find();
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(uid) = user_id {
            query = query.filter(Column::UserId.eq(uid));
        }
        let total = query.clone().count(self.base.db()).await?;
        // b339：同 `find_page_by_user`，非唯一列排序必须带主键 tie-breaker。
        let rows = query
            .order_by_desc(Column::CreateTime)
            .order_by_desc(Column::PatId)
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 吊销令牌（置 status='1'），返回受影响行数
    ///
    /// `owner_user_id` 为 Some 时仅吊销该用户的令牌（自助场景越权保护）；None 为管理员场景。
    /// `tenant_scope` 为 Some(tid) 时仅吊销本租户令牌（管理员越权保护）；None 不过滤。
    pub async fn revoke(
        &self,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        self.revoke_conn(self.base.db(), pat_id, owner_user_id, tenant_scope)
            .await
    }

    /// [`Self::revoke`] 的**事务内版本**（b459）。
    ///
    /// 与 `sys_tenant_domain::soft_delete_conn` 同族：审计留痕必须与业务写在**同一事务**，
    /// 而 `revoke` 只会用 `self.base.db()` —— 在 `transaction(|txn| ...)` 里调它会拿到
    /// **另一个连接**，于是吊销在事务外提交、审计在事务内：审计回滚时吊销已落库，
    /// 产生"凭证已失效但查不到是谁吊销的"。本函数是同一段 SQL 的唯一实现。
    pub async fn revoke_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<u64, DbErr> {
        let mut update = SysPat::update_many()
            .col_expr(Column::Status, Expr::value("1"))
            .col_expr(
                Column::UpdateTime,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::PatId.eq(pat_id));
        if let Some(uid) = owner_user_id {
            update = update.filter(Column::UserId.eq(uid));
        }
        if let Some(t) = tenant_scope {
            update = update.filter(Column::TenantId.eq(t));
        }
        let res = update.exec(conn).await?;
        Ok(res.rows_affected)
    }

    /// 按主键查（带可选的属主/租户收敛）—— 审计要 before 快照，没有它就无从回答
    /// "吊销了哪一个"（b459）。
    pub async fn find_by_id_scoped(
        &self,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        let mut q = SysPat::find().filter(Column::PatId.eq(pat_id));
        if let Some(uid) = owner_user_id {
            q = q.filter(Column::UserId.eq(uid));
        }
        if let Some(t) = tenant_scope {
            q = q.filter(Column::TenantId.eq(t));
        }
        q.one(self.base.db()).await
    }

    /// [`Self::find_by_id_scoped`] 的事务内版本。
    pub async fn find_by_id_scoped_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        pat_id: &str,
        owner_user_id: Option<i64>,
        tenant_scope: Option<i64>,
    ) -> Result<Option<Model>, DbErr> {
        let mut q = SysPat::find().filter(Column::PatId.eq(pat_id));
        if let Some(uid) = owner_user_id {
            q = q.filter(Column::UserId.eq(uid));
        }
        if let Some(t) = tenant_scope {
            q = q.filter(Column::TenantId.eq(t));
        }
        q.one(conn).await
    }

    /// best-effort 更新最近使用时间
    pub async fn touch_last_used(&self, pat_id: &str) -> Result<(), DbErr> {
        SysPat::update_many()
            .col_expr(
                Column::LastUsedAt,
                Expr::value(crate::common::datetime::now_naive()),
            )
            .filter(Column::PatId.eq(pat_id))
            .exec(self.base.db())
            .await?;
        Ok(())
    }

    /// 批量解析 user_id → user_name（供管理员列表显示属主用户名）
    pub async fn find_usernames(&self, user_ids: &[i64]) -> Result<Vec<(i64, String)>, DbErr> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        // 列投影（b74 §一.16 同族）：只需要 `(user_id, user_name)`，不得把含 `password`
        // 的整行读进群发/列表链路的内存
        let rows = sys_user::Entity::find()
            .select_only()
            .column(sys_user::Column::UserId)
            .column(sys_user::Column::UserName)
            .filter(sys_user::Column::UserId.is_in(user_ids.iter().copied()))
            .into_tuple::<(i64, String)>()
            .all(self.base.db())
            .await?;
        Ok(rows)
    }
}
