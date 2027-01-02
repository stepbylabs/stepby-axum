// stepby-axum/src/repository/sys_user_pref.rs
//! 用户消息偏好 / 免打扰（sys_user_pref 表）数据访问层
//!
//! 以 user_id 为主键，每用户至多一行。提供单用户查询、批量查询（enforcement 用）
//! 与安全的 upsert 写入（跨 SQLite / PostgreSQL / MySQL 均采用原生冲突处理语义）。

use std::collections::{HashMap, HashSet};

use sea_orm::*;

use crate::common::alive::{del_flag_alive_condition, role_alive_condition, user_alive_condition};
use crate::entity::sys_dept::{Column as DeptColumn, Entity as DeptEntity};
use crate::entity::sys_role::{Column as RoleColumn, Entity as RoleEntity};
use crate::entity::sys_user::{Column as UserColumn, Entity as UserEntity};
use crate::entity::sys_user_pref::{Column, Entity as SysUserPref, Model};
use crate::entity::sys_user_role::{Column as UserRoleColumn, Entity as UserRoleEntity};
use crate::repository::base::BaseRepository;

/// 用户消息偏好 Repository
#[derive(Clone)]
pub struct SysUserPrefRepository {
    base: BaseRepository<SysUserPref>,
}

impl SysUserPrefRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysUserPref> {
        &self.base
    }

    /// 按 user_id 查询偏好（无记录返回 None，调用方按默认值处理）
    pub async fn find_by_user_id(&self, user_id: i64) -> Result<Option<Model>, DbErr> {
        SysUserPref::find_by_id(user_id).one(self.base.db()).await
    }

    /// 批量查询多个用户的偏好（enforcement：一次查询关联用户，减少 N 次往返）
    pub async fn find_by_user_ids(&self, user_ids: &[i64]) -> Result<Vec<Model>, DbErr> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        SysUserPref::find()
            .filter(Column::UserId.is_in(user_ids.iter().copied()))
            .all(self.base.db())
            .await
    }

    /// b630：查询同租户下 `extra` 可能含共享筛选方案的用户行（只投影 user_id / extra）。
    ///
    /// 用紧凑 JSON 字面量 `"shared":true` 做粗筛，仅减少跨用户扫描面；最终以服务层
    /// 反序列化后的 `shared == true` 为准，脏 JSON / 旧数据在解析时自然跳过。
    pub async fn find_tenant_pref_extras(
        &self,
        tenant_id: i64,
    ) -> Result<Vec<(i64, Option<String>)>, DbErr> {
        use crate::entity::sys_user_pref::Entity as PrefEntity;
        PrefEntity::find()
            .select_only()
            .column(Column::UserId)
            .column(Column::Extra)
            .filter(Column::TenantId.eq(tenant_id))
            .filter(Column::Extra.like("%\"shared\":true%"))
            .into_tuple::<(i64, Option<String>)>()
            .all(self.base.db())
            .await
    }

    /// b642：查询 `extra` 可能含导出定时订阅的用户行（只投影 user_id / tenant_id / extra）。
    ///
    /// 用紧凑 JSON 字面量 `"exportSubscriptions"` 做粗筛，减少跨用户扫描面；最终以
    /// 服务层反序列化后的订阅结构为准，脏 JSON / 旧数据自然跳过。
    pub async fn find_export_subscription_extras(
        &self,
    ) -> Result<Vec<(i64, i64, Option<String>)>, DbErr> {
        use crate::entity::sys_user_pref::Entity as PrefEntity;
        PrefEntity::find()
            .select_only()
            .column(Column::UserId)
            .column(Column::TenantId)
            .column(Column::Extra)
            .filter(Column::Extra.like("%\"exportSubscriptions\"%"))
            .into_tuple::<(i64, i64, Option<String>)>()
            .all(self.base.db())
            .await
    }

    /// b633：批量查询同租户**启用且存活**用户的所属部门（只投影 user_id / dept_id）。
    ///
    /// 共享筛选方案/导出模板/导出订阅需要按「本部门」过滤并剔除已软删、停用或不存在的
    /// 分享人；调用方只传候选 user_id（通常 ≤ 少量共享者），此查询一次批量取回，避免
    /// 逐用户 N+1 查询。
    /// 存活口径复用 `common::alive::user_alive_condition()`（NULL 视为存活），并显式要求
    /// `status = '0'`（启用）：停用账号的历史共享必须与软删账号同口径不再下发（b653）。
    /// 返回映射中「存在键且值为 None」表示启用存活但未分配部门；键缺失表示非本租户/
    /// 不存在/已删除/已停用。
    pub async fn find_alive_user_dept_ids(
        &self,
        tenant_id: i64,
        user_ids: &[i64],
    ) -> Result<HashMap<i64, Option<i64>>, DbErr> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = UserEntity::find()
            .select_only()
            .column(UserColumn::UserId)
            .column(UserColumn::DeptId)
            .filter(UserColumn::TenantId.eq(tenant_id))
            .filter(UserColumn::UserId.is_in(user_ids.iter().copied()))
            .filter(user_alive_condition())
            .filter(UserColumn::Status.eq("0"))
            .into_tuple::<(i64, Option<i64>)>()
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// b635：批量查询同租户**启用且存活**的用户档案（user_name / dept_id）。
    ///
    /// 用于共享目标校验与所有权转移目标校验：软删、停用、跨租户或不存在的用户均不返回。
    /// 调用方按 `profiles.len()` 判断是否全部合法；映射缺失即非法目标。
    pub async fn find_enabled_user_profiles(
        &self,
        tenant_id: i64,
        user_ids: &[i64],
    ) -> Result<HashMap<i64, (String, Option<i64>)>, DbErr> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = UserEntity::find()
            .select_only()
            .column(UserColumn::UserId)
            .column(UserColumn::UserName)
            .column(UserColumn::DeptId)
            .filter(UserColumn::TenantId.eq(tenant_id))
            .filter(UserColumn::UserId.is_in(user_ids.iter().copied()))
            .filter(user_alive_condition())
            .filter(UserColumn::Status.eq("0"))
            .into_tuple::<(i64, String, Option<i64>)>()
            .all(self.base.db())
            .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, dept)| (id, (name, dept)))
            .collect())
    }

    /// b635：批量查询同租户存活部门的祖先链（`sys_dept.ancestors`，CSV 字符串）。
    ///
    /// 用于「按部门共享 + 包含子部门」判定：调用者部门祖先链中包含分享人部门即命中。
    /// 键缺失表示部门不存在、已软删或属于其它租户（调用方按不命中处理，fail-closed）。
    pub async fn find_alive_dept_ancestors(
        &self,
        tenant_id: i64,
        dept_ids: &[i64],
    ) -> Result<HashMap<i64, Option<String>>, DbErr> {
        if dept_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = DeptEntity::find()
            .select_only()
            .column(DeptColumn::DeptId)
            .column(DeptColumn::Ancestors)
            .filter(DeptColumn::TenantId.eq(tenant_id))
            .filter(DeptColumn::DeptId.is_in(dept_ids.iter().copied()))
            .filter(del_flag_alive_condition(DeptColumn::DelFlag))
            .into_tuple::<(i64, Option<String>)>()
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// b635：批量校验同租户**启用且存活**的角色 ID（自定义共享目标校验用）。
    pub async fn find_alive_role_ids(
        &self,
        tenant_id: i64,
        role_ids: &[i64],
    ) -> Result<HashSet<i64>, DbErr> {
        if role_ids.is_empty() {
            return Ok(HashSet::new());
        }
        let rows: Vec<i64> = RoleEntity::find()
            .select_only()
            .column(RoleColumn::RoleId)
            .filter(RoleColumn::TenantId.eq(tenant_id))
            .filter(RoleColumn::RoleId.is_in(role_ids.iter().copied()))
            .filter(RoleColumn::Status.eq("0"))
            .filter(role_alive_condition())
            .into_tuple::<i64>()
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// b635：查询用户在本租户下的有效角色 ID 集合（启用 + 存活 + 同租户）。
    ///
    /// 共享列表过滤自定义 ACL 时一次取回调用者角色集合，避免每条共享方案重复查库。
    pub async fn find_alive_role_ids_for_user(
        &self,
        tenant_id: i64,
        user_id: i64,
    ) -> Result<HashSet<i64>, DbErr> {
        let role_ids: Vec<i64> = UserRoleEntity::find()
            .select_only()
            .column(UserRoleColumn::RoleId)
            .filter(UserRoleColumn::UserId.eq(user_id))
            .into_tuple::<i64>()
            .all(self.base.db())
            .await?;
        self.find_alive_role_ids(tenant_id, &role_ids).await
    }

    /// b635/b711：共享目标候选用户列表（同租户启用存活用户，按 user_id 升序，限量）。
    ///
    /// `exclude_user_id` 必须在 SQL `limit` 之前生效：旧实现先取前 `limit` 条再由调用方
    /// 在内存里剔掉当前用户，活跃用户恰好超过上限且调用者在窗口内时会少返回 1 条并漏掉
    /// 第 `limit + 1` 个合法候选。
    pub async fn list_enabled_share_users(
        &self,
        tenant_id: i64,
        exclude_user_id: Option<i64>,
        limit: u64,
    ) -> Result<Vec<(i64, String, String)>, DbErr> {
        let mut query = UserEntity::find()
            .select_only()
            .column(UserColumn::UserId)
            .column(UserColumn::UserName)
            .column(UserColumn::NickName)
            .filter(UserColumn::TenantId.eq(tenant_id))
            .filter(user_alive_condition())
            .filter(UserColumn::Status.eq("0"));
        if let Some(exclude_user_id) = exclude_user_id {
            query = query.filter(UserColumn::UserId.ne(exclude_user_id));
        }
        query
            .order_by_asc(UserColumn::UserId)
            .limit(limit)
            .into_tuple::<(i64, String, String)>()
            .all(self.base.db())
            .await
    }

    /// b635：共享目标候选角色列表（同租户启用存活角色，按 role_sort / role_id 升序，限量）。
    pub async fn list_enabled_share_roles(
        &self,
        tenant_id: i64,
        limit: u64,
    ) -> Result<Vec<(i64, String, String)>, DbErr> {
        RoleEntity::find()
            .select_only()
            .column(RoleColumn::RoleId)
            .column(RoleColumn::RoleName)
            .column(RoleColumn::RoleKey)
            .filter(RoleColumn::TenantId.eq(tenant_id))
            .filter(RoleColumn::Status.eq("0"))
            .filter(role_alive_condition())
            .order_by_asc(RoleColumn::RoleSort)
            .order_by_asc(RoleColumn::RoleId)
            .limit(limit)
            .into_tuple::<(i64, String, String)>()
            .all(self.base.db())
            .await
    }

    /// 幂等写入偏好（用户无记录则插入，有则整行更新）
    ///
    /// 使用数据库原生 upsert 语义（SQLite/PostgreSQL `ON CONFLICT ... DO UPDATE`，
    /// MySQL `ON DUPLICATE KEY UPDATE`），避免「先查后写」的 TOCTOU 竞态，
    /// 并规避 BaseRepository::insert 在 MySQL 复合/非自增主键表上的局限（本表主键为 user_id）。
    pub async fn upsert(&self, user_id: i64, model: &Model) -> Result<(), DbErr> {
        self.upsert_conn(self.base.db(), user_id, model).await
    }

    /// b635：事务连接上的幂等写入（所有权转移需在同一事务写源/目标两行 + 审计流水）。
    ///
    /// SQL 与 [`Self::upsert`] 逐字同源，仅把执行连接从默认连接换成调用方传入的
    /// `ConnectionTrait`（SQLite/MySQL/PG 的事务句柄与普通连接共用该 trait）。
    pub async fn upsert_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        user_id: i64,
        model: &Model,
    ) -> Result<(), DbErr> {
        let backend = conn.get_database_backend();
        let now = crate::common::datetime::now_naive();
        let sql = match backend {
            DatabaseBackend::Sqlite => {
                "INSERT INTO sys_user_pref \
                 (user_id, tenant_id, email_notify, sysmsg_notify, announce_notify, dnd_enabled, dnd_start, dnd_end, extra, update_time) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(user_id) DO UPDATE SET \
                    tenant_id=excluded.tenant_id, email_notify=excluded.email_notify, sysmsg_notify=excluded.sysmsg_notify, \
                    announce_notify=excluded.announce_notify, dnd_enabled=excluded.dnd_enabled, \
                    dnd_start=excluded.dnd_start, dnd_end=excluded.dnd_end, extra=excluded.extra, update_time=excluded.update_time"
            }
            DatabaseBackend::Postgres => {
                "INSERT INTO sys_user_pref \
                 (user_id, tenant_id, email_notify, sysmsg_notify, announce_notify, dnd_enabled, dnd_start, dnd_end, extra, update_time) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT(user_id) DO UPDATE SET \
                    tenant_id=excluded.tenant_id, email_notify=excluded.email_notify, sysmsg_notify=excluded.sysmsg_notify, \
                    announce_notify=excluded.announce_notify, dnd_enabled=excluded.dnd_enabled, \
                    dnd_start=excluded.dnd_start, dnd_end=excluded.dnd_end, extra=excluded.extra, update_time=excluded.update_time"
            }
            DatabaseBackend::MySql => {
                "INSERT INTO sys_user_pref \
                 (user_id, tenant_id, email_notify, sysmsg_notify, announce_notify, dnd_enabled, dnd_start, dnd_end, extra, update_time) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE \
                    tenant_id=VALUES(tenant_id), email_notify=VALUES(email_notify), sysmsg_notify=VALUES(sysmsg_notify), \
                    announce_notify=VALUES(announce_notify), dnd_enabled=VALUES(dnd_enabled), \
                    dnd_start=VALUES(dnd_start), dnd_end=VALUES(dnd_end), extra=VALUES(extra), update_time=VALUES(update_time)"
            }
            backend => unreachable!("unknown backend: {backend:?}"),
        };
        let values: Vec<Value> = vec![
            user_id.into(),
            model.tenant_id.into(),
            model.email_notify.clone().into(),
            model.sysmsg_notify.clone().into(),
            model.announce_notify.clone().into(),
            model.dnd_enabled.clone().into(),
            model.dnd_start.clone().into(),
            model.dnd_end.clone().into(),
            // `extra` 是扩展列：本仓唯一已知用途是引导版本（`tourSeenVersion`），
            // 但也必须**照常写回**——不写的话调用方算好的合并结果永远落不了库
            // （真机：写版本返回 200、复读仍是空，因为这条 SQL 的 SET 里压根没有它）。
            model.extra.clone().into(),
            now.into(),
        ];
        let stmt = Statement::from_sql_and_values(backend, sql, values);
        conn.execute_raw(stmt).await?;
        Ok(())
    }
}
