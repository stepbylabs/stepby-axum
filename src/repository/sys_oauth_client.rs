// stepby-axum/src/repository/sys_oauth_client.rs
//! sys_oauth_client 数据访问层（OIDC Provider：已注册客户端配置表）
//!
//! 继承 BaseRepository 通用 CRUD，扩展客户端特有查询：
//! - 按 client_id 查询（公开标识，鉴权热路径）
//! - 分页查询（client_name 模糊 + enabled 精确）
//! - 按内部主键 sso_client_id 查询、批量删除、启停

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::entity::sys_oauth_client::{ActiveModel, Column, Entity as SysOauthClient, Model};
use crate::repository::base::BaseRepository;

/// SSO 客户端 Repository
#[derive(Clone)]
pub struct SysOauthClientRepository {
    base: BaseRepository<SysOauthClient>,
}

impl SysOauthClientRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysOauthClient> {
        &self.base
    }

    /// 按内部主键查询（排除软删）
    pub async fn find_by_pk(&self, sso_client_id: i64) -> Result<Option<Model>, DbErr> {
        self.find_by_pk_conn(self.base.db(), sso_client_id).await
    }

    /// 按内部主键查询（事务上下文版本）：`conn` 可为 `DatabaseTransaction`。
    pub async fn find_by_pk_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        sso_client_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysOauthClient::find()
            .filter(Column::SsoClientId.eq(sso_client_id))
            .filter(Column::DelFlag.ne("2"))
            .one(conn)
            .await
    }

    /// 按 client_id（公开标识）查询（唯一；排除软删——软删的 client 一切协议行为失效）
    pub async fn find_by_client_id(&self, client_id: &str) -> Result<Option<Model>, DbErr> {
        SysOauthClient::find()
            .filter(Column::ClientId.eq(client_id))
            .filter(Column::DelFlag.ne("2"))
            .one(self.base.db())
            .await
    }

    /// 查询全部启用客户端（v5-D2：JWKS 聚合 RS256 公钥用）
    pub async fn find_all_enabled(&self) -> Result<Vec<Model>, DbErr> {
        SysOauthClient::find()
            .filter(Column::Enabled.eq("1"))
            .filter(Column::DelFlag.ne("2"))
            .all(self.base.db())
            .await
    }

    /// client_id 是否已存在（含软删——client_id 唯一约束不因软删释放，防重建同名 client
    /// 继承旧用户授权记录造成静默授权，v2-K4）
    pub async fn exists_by_client_id(&self, client_id: &str) -> Result<bool, DbErr> {
        let count = SysOauthClient::find()
            .filter(Column::ClientId.eq(client_id))
            .count(self.base.db())
            .await?;
        Ok(count > 0)
    }

    /// 分页查询（client_name 模糊 + client_id/enabled 精确；仅有效记录）
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        client_name: Option<&str>,
        client_id: Option<&str>,
        enabled: Option<&str>,
        tenant_id: Option<i64>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysOauthClient::find().filter(Column::DelFlag.ne("2"));
        // v5-N2 Phase 2：租户过滤（平台管理员 None 全量；租户用户 Some(tid) 隔离）
        if let Some(tid) = tenant_id {
            query = query.filter(Column::TenantId.eq(tid));
        }
        if let Some(name) = client_name {
            query = query.filter(Column::ClientName.like(like_contains(name)));
        }
        if let Some(cid) = client_id {
            query = query.filter(Column::ClientId.eq(cid));
        }
        if let Some(en) = enabled {
            query = query.filter(Column::Enabled.eq(en));
        }
        query = query.order_by_desc(Column::SsoClientId);

        let total = query.clone().count(self.base.db()).await?;
        let rows = query
            .offset(offset)
            .limit(limit)
            .all(self.base.db())
            .await?;
        Ok((rows, total))
    }

    /// 插入客户端（返回带自增主键的 Model）
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新客户端
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 软删除（v2-K7/P1-5：对齐 sys_* 规范，del_flag='2'；物理删除会留下孤儿授权记录与
    /// "重建同名 client 继承旧授权"的静默授权风险）
    pub async fn soft_delete_by_ids(&self, ids: Vec<i64>) -> Result<(), DbErr> {
        self.soft_delete_by_ids_conn(self.base.db(), ids).await
    }

    /// 软删除（事务上下文版本）：`conn` 可为 `DatabaseTransaction`。
    ///
    /// 与 `soft_delete_by_ids` 语义完全一致，仅执行连接不同——用于
    /// `delete_clients` 这类"级联清理 + 软删"必须原子化的场景（B-1）。
    pub async fn soft_delete_by_ids_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        ids: Vec<i64>,
    ) -> Result<(), DbErr> {
        let now = crate::common::datetime::now_naive();
        SysOauthClient::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .col_expr(Column::UpdateTime, Expr::value(now))
            .filter(Column::SsoClientId.is_in(ids))
            .exec(conn)
            .await?;
        Ok(())
    }

    /// b351：按主键集合批查（批量吊销用——替代循环逐主键往返）。
    pub async fn find_by_pks_conn<C: sea_orm::ConnectionTrait>(
        &self,
        conn: &C,
        ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // b567：只返回存活客户端。原实现漏了 del_flag 过滤，重复删除已软删客户端时
        // 仍会被当成"存在" → 再次软删并重复写一条 DELETE 审计。
        SysOauthClient::find()
            .filter(Column::SsoClientId.is_in(ids.iter().copied()))
            .filter(Column::DelFlag.ne("2"))
            .all(conn)
            .await
    }
}
