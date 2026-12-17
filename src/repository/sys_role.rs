// stepby-axum/src/repository/sys_role.rs
//! sys_role 数据访问层
//!
//! 继承 BaseRepository 通用 CRUD，扩展角色特有查询：
//! - 按用户 ID 查询角色（关联 sys_user_role）
//! - 按 role_key 查询
//! - 软删除过滤（del_flag = '0'）
//! - 软删除操作（del_flag = '2'）

use chrono::NaiveDateTime;
use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_role::{ActiveModel, Column, Entity as SysRole, Model};
use crate::entity::sys_user;
use crate::entity::sys_user_role::{Column as UserRoleColumn, Entity as SysUserRole};
use crate::repository::base::BaseRepository;

/// 角色 Repository
#[derive(Clone)]
pub struct SysRoleRepository {
    base: BaseRepository<SysRole>,
}

impl SysRoleRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysRole> {
        &self.base
    }

    /// 查询未删除角色（del_flag = '0'）。
    ///
    /// 多租户：`tenant_scope = Some(tid)` → 仅本租户角色（`tenant_id = tid`）；
    /// `None`（平台操作者）→ 全量不过滤。
    pub async fn find_active_all(&self, tenant_scope: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysRole::find().filter(crate::common::alive::role_alive_condition());
        if let Some(tid) = tenant_scope {
            query = query.filter(Column::TenantId.eq(tid));
        }
        query.all(self.base.db()).await
    }

    /// 按 role_id 列表批量查询未删除角色（P0-R81-005 用于校验待分配角色层级）
    pub async fn find_by_ids(&self, role_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if role_ids.is_empty() {
            return Ok(vec![]);
        }
        SysRole::find()
            .filter(Column::RoleId.is_in(role_ids.to_vec()))
            .filter(crate::common::alive::role_alive_condition())
            .all(self.base.db())
            .await
    }

    /// 按 role_id 查询未删除角色（b574：写路径统一走存活过滤，不直接把含已删行的
    /// `find_by_id` 结果当存在）。
    pub async fn find_active_by_id(&self, role_id: i64) -> Result<Option<Model>, DbErr> {
        SysRole::find()
            .filter(Column::RoleId.eq(role_id))
            .filter(crate::common::alive::role_alive_condition())
            .one(self.base.db())
            .await
    }

    /// 按 role_id 查询未删除角色（事务内版本；CAS 落空后回读区分 404 与并发改）。
    pub async fn find_active_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysRole::find()
            .filter(Column::RoleId.eq(role_id))
            .filter(crate::common::alive::role_alive_condition())
            .one(conn)
            .await
    }

    /// 批量按 role_id 查询未删除角色（事务内版本，批删预读用）。
    pub async fn find_active_by_ids_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_ids: &[i64],
    ) -> Result<Vec<Model>, DbErr> {
        if role_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysRole::find()
            .filter(Column::RoleId.is_in(role_ids.to_vec()))
            .filter(crate::common::alive::role_alive_condition())
            .all(conn)
            .await
    }

    /// 按 role_key 在指定租户内查询未删除角色（事务内版本）。
    pub async fn find_by_role_key_in_tenant_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_key: &str,
        tenant_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysRole::find()
            .filter(Column::RoleKey.eq(role_key))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(crate::common::alive::role_alive_condition())
            .one(conn)
            .await
    }

    /// 按 role_key 在**指定租户内**查询（台账 P0-3：与唯一索引
    /// `uk_sys_role_tenant_key (tenant_id, role_key)` 语义对齐）。
    ///
    /// 管理面键租户内唯一（§27 原则 A）：不同租户可存在同名 role_key，
    /// 故写路径的查重范围必须是角色归属租户，而非全局。
    pub async fn find_by_role_key_in_tenant(
        &self,
        role_key: &str,
        tenant_id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysRole::find()
            .filter(Column::RoleKey.eq(role_key))
            .filter(Column::TenantId.eq(tenant_id))
            .filter(crate::common::alive::role_alive_condition())
            .one(self.base.db())
            .await
    }

    /// 按用户 ID 查询其**生效中**的角色：未删除、未停用，且**与该用户同租户**。
    ///
    /// 过滤 status='1'（停用）的角色：角色被禁用后，用户不应再使用该角色的权限（P0-43）
    ///
    /// 租户一致性（b153 项 1，收台账 b152 N-152-C）：`sys_user_role` 是**无 `tenant_id` 的关联表**，
    /// 蓝本 §27.13.1 对它的「依赖父表 JOIN 即可安全」判定，前提正是「写入时校验父资源归属」；
    /// 而写入侧长期只校验「角色与**操作者**同租」（`tenant_allowed`），平台操作者（tid=0）恒放行
    /// ⇒ 一行 `role.tenant_id ≠ user.tenant_id` 的关联（手工改库 / 外部同步 / 平台侧一次手滑）
    /// 会让**他租角色的档位**参与本租用户的可见范围计算：`data_scope` 取的是这些角色的**最小值**
    /// （最宽松者生效），一行 `data_scope='1'` 的他租角色就把本租 operator 的收窄整个顶掉；
    /// `is_platform_super_admin()` 同理是一枚「读到即通配权限」的短路（perms = `*:*:*`）。
    /// 两条都是往**更宽**的方向漂 ⇒ 判据落在读侧，而不指望关联表永远干净。
    ///
    /// 两条失败出口的方向都取「少补」而不是「不限制」：
    /// - 用户行**读不出**（`Err`）⇒ 上抛，由各调用方按 C.8 契约 fail-closed；
    /// - 用户行**不存在**（`None`，例如已物理删除）⇒ 返回空集合——没有任何授权事实可依据。
    pub async fn find_by_user_id(&self, user_id: i64) -> Result<Vec<Model>, DbErr> {
        // 先查用户角色关联表，获取 role_id 列表
        let user_roles: Vec<i64> = SysUserRole::find()
            .filter(UserRoleColumn::UserId.eq(user_id))
            .all(self.base.db())
            .await?
            .into_iter()
            .map(|ur| ur.role_id)
            .collect();

        if user_roles.is_empty() {
            return Ok(vec![]);
        }

        // 该用户自己的归属租户（判据本体见 `common::tenant::role_grant_is_consistent`，
        // 写侧 attach 路径共用同一函数，不在两侧各写一份等式）。
        let user_tid = sys_user::Entity::find()
            .filter(sys_user::Column::UserId.eq(user_id))
            .select_only()
            .column(sys_user::Column::TenantId)
            .into_tuple::<i64>()
            .one(self.base.db())
            .await?;
        let Some(user_tid) = user_tid else {
            return Ok(vec![]);
        };

        // 再查角色表，过滤已删除和已停用的角色
        Ok(SysRole::find()
            .filter(Column::RoleId.is_in(user_roles))
            .filter(crate::common::alive::role_alive_condition())
            .filter(Column::Status.eq("0"))
            .all(self.base.db())
            .await?
            .into_iter()
            .filter(|r| crate::common::tenant::role_grant_is_consistent(user_tid, r.tenant_id))
            .collect())
    }

    /// 批量取多用户的**有效角色档位映射**（b323：cancel_all/selectAll 的垂直越权
    /// 校验原为每用户 2 次点查（operator 侧还恒定重复），M 用户 2M 次往返收敛为
    /// 3 条语句——与 M 无关）。
    ///
    /// 过滤口径与 [`Self::find_by_user_id`] 逐字同源：未删（del_flag='0'）、启用
    /// （status='0'）、租户一致性（`role_grant_is_consistent(user_tid, role_tid)`）。
    /// 返回 `user_id → 该用户全部有效角色的 (role_id, role_sort)`；无有效角色
    /// 的用户不出现（调用方按 None 处理，与单条版语义一致）。
    pub async fn effective_roles_by_user_ids(
        &self,
        user_ids: &[i64],
    ) -> Result<std::collections::HashMap<i64, Vec<(i64, i32)>>, DbErr> {
        if user_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let links: Vec<(i64, i64)> = SysUserRole::find()
            .filter(UserRoleColumn::UserId.is_in(user_ids.to_vec()))
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await?;
        if links.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let role_ids: Vec<i64> = links.iter().map(|(_, rid)| *rid).collect();
        let user_tids: Vec<(i64, i64)> = sys_user::Entity::find()
            .filter(sys_user::Column::UserId.is_in(user_ids.to_vec()))
            .select_only()
            .columns([sys_user::Column::UserId, sys_user::Column::TenantId])
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await?;
        let tid_map: std::collections::HashMap<i64, i64> = user_tids.into_iter().collect();
        let roles: Vec<Model> = SysRole::find()
            .filter(Column::RoleId.is_in(role_ids))
            .filter(crate::common::alive::role_alive_condition())
            .filter(Column::Status.eq("0"))
            .all(self.base.db())
            .await?;
        let mut out: std::collections::HashMap<i64, Vec<(i64, i32)>> =
            std::collections::HashMap::new();
        for (uid, rid) in links {
            let Some(user_tid) = tid_map.get(&uid) else {
                continue;
            };
            if let Some(r) = roles
                .iter()
                .find(|r| r.role_id == rid)
                .filter(|r| crate::common::tenant::role_grant_is_consistent(*user_tid, r.tenant_id))
            {
                out.entry(uid).or_default().push((rid, r.role_sort));
            }
        }
        Ok(out)
    }

    /// 角色下拉选项查询（启用 + 未删 + 租户行级过滤，按 role_sort 排序）
    ///
    /// 供 `GET /system/role/optionselect`（数据权限规则页角色下拉等场景）。
    pub async fn find_all_enabled(&self, tenant_scope: Option<i64>) -> Result<Vec<Model>, DbErr> {
        let mut query = SysRole::find()
            .filter(crate::common::alive::role_alive_condition())
            .filter(Column::Status.eq("0"));
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        query
            .order_by_asc(Column::RoleSort)
            .all(self.base.db())
            .await
    }

    /// 软删除角色
    ///
    /// b574：SQL 自带存活过滤，重复/并发删除不再命中已删行改写删除时刻。
    pub async fn soft_delete(&self, role_id: i64) -> Result<UpdateResult, DbErr> {
        SysRole::update_many()
            .col_expr(Column::DelFlag, Expr::value("2"))
            .filter(Column::RoleId.eq(role_id))
            .filter(crate::common::alive::role_alive_condition())
            .col_expr(
                Column::UpdateTime,
                crate::common::soft_delete_time::deleted_at_expr(),
            )
            .exec(self.base.db())
            .await
    }

    /// 插入角色
    pub async fn insert(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.insert(model).await
    }

    /// 更新角色
    pub async fn update(&self, model: ActiveModel) -> Result<Model, DbErr> {
        self.base.update(model).await
    }

    /// 多条件分页查询 + data_scope 数据权限过滤（P0-R81-004）
    ///
    /// 在 find_page_filtered 基础上追加：
    /// - scope_role_ids: Some 时限定 role_id 在此集合内（用于 data_scope=5 仅本人角色）
    ///   - Some(空): 不可见任何角色 → 返回空结果
    ///   - Some(非空): 限定 role_id IN 集合
    ///   - None: 不追加过滤（data_scope=1 全部）
    ///
    /// `sort`：动态排序（方案 B，白名单已在 service 层解析为 `SortOrder`）；
    /// `None` 时回退默认 `role_sort ASC`。
    #[allow(clippy::too_many_arguments)]
    pub async fn find_page_with_data_scope(
        &self,
        offset: u64,
        limit: u64,
        role_name: Option<&str>,
        role_key: Option<&str>,
        status: Option<&str>,
        scope_role_ids: Option<&[i64]>,
        begin_time: Option<NaiveDateTime>,
        end_time: Option<NaiveDateTime>,
        tenant_scope: Option<i64>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysRole::find().filter(crate::common::alive::role_alive_condition());
        // 多租户 Phase 2：租户用户仅见本租户角色；平台 0 不过滤
        if let Some(t) = tenant_scope {
            query = query.filter(Column::TenantId.eq(t));
        }
        if let Some(name) = role_name {
            query = query.filter(Column::RoleName.like(like_contains(name)));
        }
        if let Some(key) = role_key {
            query = query.filter(Column::RoleKey.like(like_contains(key)));
        }
        if let Some(st) = status {
            query = query.filter(Column::Status.eq(st));
        }
        match scope_role_ids {
            Some([]) => {
                // 空集合：无可见角色，返回空结果（用永假条件）
                query = query.filter(Column::RoleId.eq(-1_i64));
            }
            Some(ids) => {
                query = query.filter(Column::RoleId.is_in(ids.to_vec()));
            }
            None => {}
        }
        if let Some(begin) = begin_time {
            query = query.filter(Column::CreateTime.gte(begin));
        }
        if let Some(end) = end_time {
            query = query.filter(Column::CreateTime.lte(end));
        }

        let total = query.clone().count(self.base.db()).await?;
        // 动态排序（白名单已解析）或默认 role_sort ASC（角色列表惯例，排序号小的在前）
        //
        // b283 稳定分页：role_sort 非唯一（新建角色默认 0、种子角色大量并列）⇒ 只按它排序时
        // 数据库可返回任意顺序，翻页出现重复行/漏行。主键作为兜底 tiebreaker 保证全序唯一；
        // 动态排序列同样可能不唯一（如 status），一并追加。
        let rows = match sort {
            Some(s) => query
                .order_by(s.column, s.dir)
                .order_by_desc(Column::RoleId),
            None => query
                .order_by_asc(Column::RoleSort)
                .order_by_desc(Column::RoleId),
        }
        .offset(offset)
        .limit(limit)
        .all(self.base.db())
        .await?;
        Ok((rows, total))
    }

    /// B-3 / b284：批量取给定角色 ID 中**实际存在且未删除**行的 `(id, tenant_id)` 配对。
    ///
    /// 供调用方的两道判据**共用一次查询**：① 存在性（`unresolved_ids` 比对 id 集合）；
    /// ② 租户归属（`tenant_allowed` 比对 tenant_id）。只回 `tenant_id` 的旧形态让
    /// ① 形同虚设——它拿资源 id 去比租户 id 集合，正常分配会被误判成"缺失"
    /// （b284 实测：`role_id=2 / tenant_id=0` ⇒ 2 不在 {0} 里 ⇒ 全量 400）。
    ///
    /// 过滤 `del_flag='0'`：已删行的 tenant_id 仍然合法，不过滤会把"分配一个已删除
    /// 角色"放过去，绑定行照写、读侧不显示 ⇒ 管理员以为已分配、实际静默失效。
    /// 不存在的 id 不出现在结果中，由调用方按需求点名 400。
    pub async fn active_id_tenant_pairs(&self, ids: &[i64]) -> Result<Vec<(i64, i64)>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysRole::find()
            .select_only()
            .column(Column::RoleId)
            .column(Column::TenantId)
            .filter(crate::common::alive::role_alive_condition())
            .filter(Column::RoleId.is_in(ids.to_vec()))
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await
    }

    /// 批量取 `(role_id, tenant_id)` 配对，**含软删角色**、**不含不存在的 ID**。
    ///
    /// 为什么不复用 [`Self::active_id_tenant_pairs`]：那条按 `del_flag='0'` 过滤后只回
    /// **未删除**角色的配对，而这里要的正是"含软删"的全集——「角色 12 属于 B 租、用户属于 A 租」
    /// 这类逐条判定无从下手；为什么这里**不**过滤
    /// `del_flag`：授权校验要区分「这个角色存在但已软删」与「这个 ID 从来不是角色」，
    /// 后者必须响亮拒绝（`upsert_admin_grants_conn` 会照原样插入关联行，不拦就是让
    /// **正规 API 自己**制造悬挂链接——读侧取不到角色而静默少授权，界面却写「授权成功」）。
    pub async fn id_tenant_pairs_by_ids(&self, ids: &[i64]) -> Result<Vec<(i64, i64)>, DbErr> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        SysRole::find()
            .select_only()
            .column(Column::RoleId)
            .column(Column::TenantId)
            .filter(Column::RoleId.is_in(ids.to_vec()))
            .into_tuple::<(i64, i64)>()
            .all(self.base.db())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// b326：`sys_role.del_flag` 可空（init 迁移 `.char().default("0")` 无 `NOT NULL`），
    /// b318 权威口径把「NULL 存活角色」与 NULL 存活用户同等对待（dashboard 的
    /// `role_alive_condition()` 即为此而设）。Repository 全部存活读点必须走共享构造器，
    /// 不得再出现裸 `DelFlag.eq("0")`（会把存量 NULL 存活角色整类漏掉——授权/分页/
    /// 投影都因此少角色，与 dashboard 总数口径分裂）。
    #[test]
    fn no_bare_del_flag_eq_zero_in_production_code() {
        let view = crate::common::prod_scan::prod_file(
            "src/repository/sys_role.rs",
            &crate::common::prod_scan::Scan::default(),
        )
        .text();
        assert_eq!(
            view.matches(r#"DelFlag.eq("0")"#).count(),
            0,
            "存活读点不得再留裸 eq(\"0\")——NULL 存活角色会被漏（b318 权威口径）"
        );
        assert!(
            view.matches("role_alive_condition()").count() >= 8,
            "8 处存活读点必须全部走共享构造器"
        );
        // 反例夹具：旧字面串必须能被本判据抓住（否则锁恒绿）。
        assert!(view.contains("role_alive_condition()"));
        let old_shape = r#".filter(Column::DelFlag.eq("0"))"#;
        assert!(
            !view.contains(old_shape),
            "生产码不得保留旧形状；反例：{old_shape}"
        );
    }

    /// b326：NULL 存活角色必须能被登录/授权链的存活读点命中（修复前 `eq("0")` 漏）。
    #[tokio::test]
    async fn null_del_flag_role_is_alive_on_active_reads() {
        let db = crate::repository::test_support::migrated_db()
            .await
            .expect("测试库必须迁移成功");
        let repo = SysRoleRepository::new(db.clone());
        // 造一个 del_flag = NULL 的存活角色（真实迁移库上直接 UPDATE 注入存量形态）。
        db.execute_unprepared(
            "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, tenant_id, status, del_flag) \
             VALUES (900001, 'it_null_role', 'it_null_role', 0, 1, '0', '0')",
        )
        .await
        .expect("种子角色失败");
        db.execute_unprepared("UPDATE sys_role SET del_flag = NULL WHERE role_id = 900001")
            .await
            .expect("置 NULL 失败");

        // ① find_active_all（角色列表）：NULL 存活角色必须出现。
        let all = repo.find_active_all(Some(1)).await.expect("查存活角色失败");
        assert!(
            all.iter().any(|r| r.role_id == 900001),
            "NULL 存活角色必须进角色列表（eq(\"0\") 会漏）"
        );
        // ② 按 ID 批查：NULL 存活角色必须命中。
        let got = repo.find_by_ids(&[900001]).await.expect("按 ID 批查失败");
        assert!(
            got.iter().any(|r| r.role_id == 900001),
            "NULL 存活角色必须被批查命中"
        );
        // 软删后差异法：不再命中（判据确实在过滤删除，不是恒真）。
        db.execute_unprepared("UPDATE sys_role SET del_flag = '2' WHERE role_id = 900001")
            .await
            .expect("软删失败");
        let after = repo.find_by_ids(&[900001]).await.expect("复查失败");
        assert!(
            !after.iter().any(|r| r.role_id == 900001),
            "软删角色不得再被存活读点命中（判据活性）"
        );
    }
}

#[cfg(test)]
mod b574_repo_tests {
    use super::*;
    use crate::repository::test_support::migrated_db;

    /// b574：角色仓储新增活跃点查/批查/唯一键事务读与 soft_delete 存活过滤。
    #[tokio::test]
    async fn b574_active_reads_and_soft_delete_alive_filter_on_migrated_db() {
        let db = migrated_db().await.expect("测试库必须迁移成功");
        let repo = SysRoleRepository::new(db.clone());
        for (id, key, del) in [
            (970001i64, "b574_repo_a", "'0'"),
            (970002, "b574_repo_b", "'2'"),
            (970003, "b574_repo_c", "NULL"),
        ] {
            let sql = format!(
                "INSERT INTO sys_role (role_id, role_name, role_key, role_sort, tenant_id, status, del_flag) \
                 VALUES ({id}, 'b574-{id}', '{key}', 0, 0, '0', {del})"
            );
            db.execute_unprepared(&sql).await.expect("插入角色测试行");
        }

        assert!(repo.find_active_by_id(970001).await.unwrap().is_some());
        assert!(
            repo.find_active_by_id(970002).await.unwrap().is_none(),
            "软删角色不得命中活跃点查"
        );
        assert!(
            repo.find_active_by_id(970003).await.unwrap().is_some(),
            "NULL del_flag 存量存活角色必须命中"
        );
        let batch = repo
            .find_active_by_ids_conn(&db, &[970001, 970002, 970003])
            .await
            .unwrap();
        assert_eq!(batch.len(), 2, "批查只返回存活角色");
        assert!(
            repo.find_by_role_key_in_tenant_conn(&db, "b574_repo_b", 0)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.find_by_role_key_in_tenant_conn(&db, "b574_repo_a", 0)
                .await
                .unwrap()
                .is_some()
        );

        let deleted = repo.soft_delete(970001).await.unwrap();
        assert_eq!(deleted.rows_affected, 1, "首次软删应命中 1 行");
        let second = repo.soft_delete(970001).await.unwrap();
        assert_eq!(second.rows_affected, 0, "重复软删不得再命中已删行");
        assert!(repo.find_active_by_id(970001).await.unwrap().is_none());
    }
}
