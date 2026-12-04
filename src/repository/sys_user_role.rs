// stepby-axum/src/repository/sys_user_role.rs
//! sys_user_role 数据访问层（用户角色关联表，复合主键）
//!
//! 继承 BaseRepository 通用 CRUD，扩展关联特有查询：
//! - 按用户 ID 查询关联角色
//! - 按角色 ID 查询关联用户
//! - 按用户 ID / 角色 ID 删除关联

use sea_orm::*;

use crate::entity::sys_user_role::{ActiveModel, Column, Entity as SysUserRole, Model};
use crate::repository::base::BaseRepository;

/// 用户角色关联 Repository
#[derive(Clone)]
pub struct SysUserRoleRepository {
    base: BaseRepository<SysUserRole>,
}

impl SysUserRoleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysUserRole> {
        &self.base
    }

    /// 按用户 ID 查询所有角色关联
    pub async fn find_by_user_id(&self, user_id: i64) -> Result<Vec<Model>, DbErr> {
        SysUserRole::find()
            .filter(Column::UserId.eq(user_id))
            .all(self.base.db())
            .await
    }

    /// 批量查询多个用户的角色关联（用于用户分页 N+1 优化）
    ///
    /// 一次性查询所有指定用户的角色关联，返回 user_id → role_ids 的映射。
    /// 相比逐用户查询，将 N 次数据库调用合并为 1 次。
    pub async fn find_role_ids_by_user_ids(
        &self,
        user_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, Vec<i64>>, DbErr> {
        if user_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows = SysUserRole::find()
            .filter(Column::UserId.is_in(user_ids.to_vec()))
            .all(self.base.db())
            .await?;
        let mut map: std::collections::HashMap<i64, Vec<i64>> =
            std::collections::HashMap::with_capacity(user_ids.len());
        for ur in rows {
            map.entry(ur.user_id).or_default().push(ur.role_id);
        }
        Ok(map)
    }

    /// 按角色 ID 查询所有用户关联
    pub async fn find_by_role_id(&self, role_id: i64) -> Result<Vec<Model>, DbErr> {
        SysUserRole::find()
            .filter(Column::RoleId.eq(role_id))
            .all(self.base.db())
            .await
    }

    /// 删除某用户的所有角色关联（用户删除/重分配角色时调用）
    pub async fn delete_by_user_id(&self, user_id: i64) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .exec(self.base.db())
            .await
    }

    /// 删除某用户的**管理员手授**（source='admin'）角色关联——v5-D12 Group：
    /// 管理员编辑/授权用户时保留 SCIM 组联动行（source='scim:{gid}'），
    /// 消除"管理员取消勾选 → 下次组同步又加回来"的回写抖动。
    pub async fn delete_admin_by_user_id(&self, user_id: i64) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Source.eq("admin"))
            .exec(self.base.db())
            .await
    }

    /// 删除某角色的所有用户关联（角色删除时调用）
    pub async fn delete_by_role_id(&self, role_id: i64) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::RoleId.eq(role_id))
            .exec(self.base.db())
            .await
    }

    /// 插入关联
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 批量插入关联（**跨请求幂等**：`UNIQUE(user_id, role_id)` 冲突即忽略）
    ///
    /// b279 P1：原实现是裸 `insert_many`，唯一的调用方
    /// `sys_role_service::select_all_auth_users` 是"先读 existing → 内存过滤 → 批量
    /// INSERT"的 TOCTOU：两个管理员并发给同一角色勾选同一批用户，两边读到的
    /// `existing` 都为空、都构造出相同 `(user_id, role_id)` ⇒ 后提交者撞复合主键 →
    /// `DbErr` → HTTP 500（假失败：先提交者其实已写好，最终状态是对的）。
    /// 用显式冲突目标列的 `on_conflict_do_nothing_on` 把"重复授权"变成幂等成功：
    /// 目标列与复合主键严格对应，不会掩盖其它约束冲突；三方言由 ORM 各自生成
    /// `INSERT OR IGNORE` / `ON CONFLICT DO NOTHING` / `INSERT IGNORE`（与
    /// `sys_notice_read::mark_read_batch` 同口径，无目标列版在 SQLite 上不注入子句）。
    pub async fn insert_many(&self, models: Vec<ActiveModel>) -> Result<u64, DbErr> {
        let n = models.len() as u64;
        SysUserRole::insert_many(models)
            .on_conflict_do_nothing_on([Column::UserId, Column::RoleId])
            .exec(self.base.db())
            .await?;
        Ok(n)
    }

    /// 删除指定用户+角色的单条关联（取消单个授权）
    pub async fn delete_by_user_and_role(
        &self,
        user_id: i64,
        role_id: i64,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::RoleId.eq(role_id))
            .exec(self.base.db())
            .await
    }

    /// 删除某角色下多个用户的关联（批量取消授权）
    pub async fn delete_by_role_and_users(
        &self,
        role_id: i64,
        user_ids: Vec<i64>,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::UserId.is_in(user_ids))
            .exec(self.base.db())
            .await
    }

    /// 查询某角色下指定用户集合的关联记录（用于去重判断）
    pub async fn find_by_role_and_users(
        &self,
        role_id: i64,
        user_ids: Vec<i64>,
    ) -> Result<Vec<Model>, DbErr> {
        SysUserRole::find()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::UserId.is_in(user_ids))
            .all(self.base.db())
            .await
    }

    /// 统计某角色关联的用户数（级联删除校验用）
    pub async fn count_by_role_id(&self, role_id: i64) -> Result<u64, DbErr> {
        SysUserRole::find()
            .filter(Column::RoleId.eq(role_id))
            .count(self.base.db())
            .await
    }

    // ==================== 事务上下文方法（_conn 系列） ====================

    /// 事务内查某用户的角色 id 集合（b473：授权前后态 diff 用）。
    ///
    /// 与 [`Self::find_by_user_id`] 同口径（不过滤 source），但走指定连接，
    /// 保证"变更前读"与"变更后读"落在**同一个事务快照**里——两条读若各开连接，
    /// 中间被并发授权插入的行会混进 diff，审计里就出现"谁都没改过的变更"。
    pub async fn find_role_ids_by_user_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
    ) -> Result<Vec<i64>, DbErr> {
        SysUserRole::find()
            .filter(Column::UserId.eq(user_id))
            .select_only()
            .column(Column::RoleId)
            .into_tuple::<(i64,)>()
            .all(conn)
            .await
            .map(|rows| rows.into_iter().map(|(rid,)| rid).collect())
    }

    /// 删除某用户的所有角色关联（使用指定连接，用于事务内调用）
    pub async fn delete_by_user_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .exec(conn)
            .await
    }

    /// 删除某用户的**管理员手授**角色关联（事务内；v5-D12 Group——保留
    /// source='scim:{gid}' 行，授权来源两事实源分离）
    pub async fn delete_admin_by_user_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::Source.eq("admin"))
            .exec(conn)
            .await
    }

    /// 删除某角色的所有用户关联（使用指定连接，用于事务内调用）
    pub async fn delete_by_role_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_id: i64,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::RoleId.eq(role_id))
            .exec(conn)
            .await
    }

    /// 删除指定用户+角色的单条关联（事务内；b473：取消授权与留痕必须同事务）
    pub async fn delete_by_user_and_role_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
        role_id: i64,
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::RoleId.eq(role_id))
            .exec(conn)
            .await
    }

    /// 删除某角色下多个用户的关联（事务内；b473：批量取消授权与留痕同事务）
    pub async fn delete_by_role_and_users_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_id: i64,
        user_ids: &[i64],
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::UserId.is_in(user_ids.iter().copied()))
            .exec(conn)
            .await
    }

    /// 统计某角色关联的用户数（使用指定连接，用于事务内调用）（M-1 Major TOCTOU 修复）
    ///
    /// 用于在事务内重新检查用户关联，避免事务外预检查后被其他事务插入新关联（TOCTOU）。
    pub async fn count_by_role_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_id: i64,
    ) -> Result<u64, DbErr> {
        SysUserRole::find()
            .filter(Column::RoleId.eq(role_id))
            .count(conn)
            .await
    }

    /// 统计一批角色**各自**的关联用户数（b273 N+1 合并）
    ///
    /// 批量删除的事务内 TOCTOU 重查从"逐角色 COUNT"（上限 100 ⇒ 100 次往返）合并为
    /// 一次 `GROUP BY role_id`；未出现在结果里的角色 ⇒ 关联数为 0（语义与逐角色
    /// COUNT 完全一致）。返回 `(role_id, user_count)` 对。
    pub async fn count_by_role_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_ids: &[i64],
    ) -> Result<Vec<(i64, i64)>, DbErr> {
        use sea_orm::sea_query::Expr;
        SysUserRole::find()
            .filter(Column::RoleId.is_in(role_ids.iter().copied()))
            .select_only()
            .column(Column::RoleId)
            .column_as(Expr::col(Column::UserId).count(), "cnt")
            .group_by(Column::RoleId)
            .into_tuple::<(i64, i64)>()
            .all(conn)
            .await
    }

    /// 删除一批角色的所有用户关联（b273 N+1 合并：批量删除的"冗余保护"批删）
    ///
    /// 与逐角色调用 [`Self::delete_by_role_id_conn`] 完全同语义（按 role_id 物理删除），
    /// 差异只在往返次数（N → 1）。
    pub async fn delete_by_role_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_ids: &[i64],
    ) -> Result<DeleteResult, DbErr> {
        SysUserRole::delete_many()
            .filter(Column::RoleId.is_in(role_ids.iter().copied()))
            .exec(conn)
            .await
    }

    /// 批量插入关联（使用指定连接，用于事务内调用）
    pub async fn insert_many_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        models: Vec<ActiveModel>,
    ) -> Result<u64, DbErr> {
        let n = models.len() as u64;
        let _res = SysUserRole::insert_many(models).exec(conn).await?;
        Ok(n)
    }

    /// 事务内的**幂等**批量插入（b473）：与 [`Self::insert_many`] 同语义
    /// （复合主键冲突即忽略），但走指定连接，供"插入 + 审计留痕同事务"使用。
    ///
    /// 走裸 `insert_many` 会退回 b279 修掉的缺陷（并发勾选同一用户撞主键 → 500 假失败），
    /// 因此事务内这条路径也必须带 `on_conflict_do_nothing_on`。
    pub async fn insert_many_idempotent_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        models: Vec<ActiveModel>,
    ) -> Result<u64, DbErr> {
        let n = models.len() as u64;
        SysUserRole::insert_many(models)
            .on_conflict_do_nothing_on([Column::UserId, Column::RoleId])
            .exec(conn)
            .await?;
        Ok(n)
    }

    /// 管理员侧幂等授权（事务内；UNIQUE(user_id, role_id) 语义安全写入）：
    /// - 目标角色无行 → 插入 source='admin' 行
    /// - 已有 admin 行 → 幂等跳过
    /// - 已有 scim:{gid} 行 → 抢占改写为 source='admin'
    ///   （管理员显式授权优先；组撤销只删本组 source 行，被抢占角色不受影响）
    ///
    /// 管理端 add_user / update_user / auth_role 统一走此方法，替代裸 INSERT，
    /// 防止管理员勾选 SCIM 组已授角色时撞唯一约束（500）。
    /// 与 scim_group_service::grant_single 的"目标行已存在不覆盖"对称成完整闭环。
    pub async fn upsert_admin_grants_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
        role_ids: Vec<i64>,
    ) -> Result<(), DbErr> {
        // b131：同一角色写两遍会生成两行相同 ActiveModel，撞 UNIQUE(user_id, role_id)。
        // 本方法是管理端角色授权的唯一写入点，去重放在这里覆盖全部调用方。
        let role_ids = crate::common::batch_ids::dedupe_preserving_order(&role_ids);
        if role_ids.is_empty() {
            return Ok(());
        }
        let existing = SysUserRole::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::RoleId.is_in(role_ids.clone()))
            .all(conn)
            .await?;
        let mut preempt: Vec<i64> = Vec::new();
        let mut admin_held: std::collections::HashSet<i64> = std::collections::HashSet::new();
        for row in existing {
            if row.source == "admin" {
                admin_held.insert(row.role_id);
            } else {
                preempt.push(row.role_id);
            }
        }
        let to_insert: Vec<ActiveModel> = role_ids
            .iter()
            .filter(|rid| !admin_held.contains(rid) && !preempt.contains(rid))
            .map(|rid| ActiveModel {
                user_id: sea_orm::Set(user_id),
                role_id: sea_orm::Set(*rid),
                source: sea_orm::Set("admin".to_owned()),
            })
            .collect();
        if !to_insert.is_empty() {
            SysUserRole::insert_many(to_insert).exec(conn).await?;
        }
        for rid in preempt {
            SysUserRole::update_many()
                .col_expr(Column::Source, sea_query::Expr::value("admin".to_owned()))
                .filter(Column::UserId.eq(user_id))
                .filter(Column::RoleId.eq(rid))
                .exec(conn)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    /// b279 P1：批量授权 insert_many 必须跨请求幂等——复合主键 (user_id, role_id)
    /// 冲突时忽略而不是上抛 DbErr。这直接证伪 `select_all_auth_users` 的
    /// "两管理员并发勾选同一用户 → 后提交者撞主键 → HTTP 500 假失败"缺陷：
    /// 用真实 SQLite 复合主键表连续插入同一行两次，第二次必须成功、且表内只有一行。
    #[tokio::test]
    async fn insert_many_is_idempotent_on_composite_pk_conflict() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_raw(Statement::from_string(
            sea_orm::DatabaseBackend::Sqlite,
            "CREATE TABLE sys_user_role (user_id BIGINT, role_id BIGINT, source VARCHAR(32) DEFAULT 'admin', PRIMARY KEY (user_id, role_id))".to_owned(),
        ))
        .await
        .unwrap();

        let repo = SysUserRoleRepository::new(db.clone());
        let row = || ActiveModel {
            user_id: Set(7),
            role_id: Set(3),
            source: Set("admin".to_owned()),
        };

        // 第一次插入（模拟先提交的管理员）
        repo.insert_many(vec![row()]).await.unwrap();
        // 第二次插入同一 (user_id, role_id)（模拟后提交的并发管理员读到空 existing）
        // —— 必须幂等成功，不得撞主键报错。
        repo.insert_many(vec![row()]).await.unwrap();

        let count = SysUserRole::find().count(&db).await.unwrap();
        assert_eq!(count, 1, "幂等插入后复合主键行应恰好 1 行，实际 {count}");
    }
}
