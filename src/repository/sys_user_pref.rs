// stepby-axum/src/repository/sys_user_pref.rs
//! 用户消息偏好 / 免打扰（sys_user_pref 表）数据访问层
//!
//! 以 user_id 为主键，每用户至多一行。提供单用户查询、批量查询（enforcement 用）
//! 与安全的 upsert 写入（跨 SQLite / PostgreSQL / MySQL 均采用原生冲突处理语义）。

use std::collections::HashMap;

use sea_orm::*;

use crate::common::alive::user_alive_condition;
use crate::entity::sys_user::{Column as UserColumn, Entity as UserEntity};
use crate::entity::sys_user_pref::{Column, Entity as SysUserPref, Model};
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

    /// b633：批量查询同租户存活用户的所属部门（只投影 user_id / dept_id）。
    ///
    /// 共享筛选方案需要按「本部门」过滤并剔除已软删/不存在的分享人；调用方只传候选
    /// user_id（通常 ≤ 少量共享者），此查询一次批量取回，避免逐用户 N+1 查询。
    /// 存活口径复用 `common::alive::user_alive_condition()`（NULL 视为存活）。
    /// 返回映射中「存在键且值为 None」表示存活但未分配部门；键缺失表示非本租户/不存在/已删除。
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
            .into_tuple::<(i64, Option<i64>)>()
            .all(self.base.db())
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// 幂等写入偏好（用户无记录则插入，有则整行更新）
    ///
    /// 使用数据库原生 upsert 语义（SQLite/PostgreSQL `ON CONFLICT ... DO UPDATE`，
    /// MySQL `ON DUPLICATE KEY UPDATE`），避免「先查后写」的 TOCTOU 竞态，
    /// 并规避 BaseRepository::insert 在 MySQL 复合/非自增主键表上的局限（本表主键为 user_id）。
    pub async fn upsert(&self, user_id: i64, model: &Model) -> Result<(), DbErr> {
        let db = self.base.db();
        let backend = db.get_database_backend();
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
        db.execute_raw(stmt).await?;
        Ok(())
    }
}
