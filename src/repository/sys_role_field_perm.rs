// stepby-axum/src/repository/sys_role_field_perm.rs
//! sys_role_field_perm 数据访问层（角色字段级权限矩阵，物理删除）
//!
//! 提供字段权限矩阵的读写：
//! - 按角色 + 表查询 hidden 字段行（矩阵回显）
//! - 按角色集合 + 表查询 hidden 字段并集（列表裁剪判定的高频路径）
//! - 全量覆盖式保存（事务内 DELETE + INSERT，INSERT 冲突忽略保证幂等重放）
//!
//! 唯一约束 (role_id, table_key, field_key) 由迁移 m20261003_000005 承担，
//! 并发覆盖保存不会产生重复行。

use sea_orm::*;

use crate::entity::sys_role_field_perm::{Column, Entity as SysRoleFieldPerm, Model};
use crate::repository::base::BaseRepository;

/// 角色字段级权限 Repository
#[derive(Clone)]
pub struct SysRoleFieldPermRepository {
    base: BaseRepository<SysRoleFieldPerm>,
}

impl SysRoleFieldPermRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            base: BaseRepository::new(db),
        }
    }

    pub fn base(&self) -> &BaseRepository<SysRoleFieldPerm> {
        &self.base
    }

    /// 查询某角色在某业务表下的 hidden 字段行（矩阵回显用）
    pub async fn find_by_role_and_table(
        &self,
        role_id: i64,
        table_key: &str,
    ) -> Result<Vec<Model>, DbErr> {
        SysRoleFieldPerm::find()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::TableKey.eq(table_key))
            .all(self.base.db())
            .await
    }

    /// 查询角色集合在某业务表下的 hidden 字段并集（去重）
    ///
    /// 列表裁剪判定入口：operator 可能持有多个角色，hidden 语义取**并集**
    /// （任一角色声明隐藏即隐藏，收窄方向单一，不会因角色叠加而放宽）。
    pub async fn hidden_fields_by_roles(
        &self,
        role_ids: &[i64],
        table_key: &str,
    ) -> Result<Vec<String>, DbErr> {
        if role_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = SysRoleFieldPerm::find()
            .filter(Column::RoleId.is_in(role_ids.to_vec()))
            .filter(Column::TableKey.eq(table_key))
            .all(self.base.db())
            .await?;
        // 去重：UNIQUE 约束保证 (role, table, field) 不重复，但多角色可声明同一字段
        let mut seen = std::collections::HashSet::new();
        Ok(rows
            .into_iter()
            .map(|r| r.field_key)
            .filter(|f| seen.insert(f.clone()))
            .collect())
    }

    /// 按角色集合物理删除 hidden 行（角色删除级联清理；事务上下文变体）
    ///
    /// 对齐 sys_role_menu 删除纪律：角色删除时同步清理其字段权限配置，
    /// 避免孤儿行累积（hidden 判定按用户当前角色集合查询，孤儿行无泄漏
    /// 风险但违背关联表清理纪律）。
    pub async fn delete_by_role_ids_conn<C: ConnectionTrait>(
        &self,
        txn: &C,
        role_ids: &[i64],
    ) -> Result<u64, DbErr> {
        if role_ids.is_empty() {
            return Ok(0);
        }
        let res = SysRoleFieldPerm::delete_many()
            .filter(Column::RoleId.is_in(role_ids.to_vec()))
            .exec(txn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 全量覆盖式保存：删除该角色在该表下的全部行后重建 hidden 清单
    ///
    /// 事务保证：DELETE 与 INSERT 同事务，中途失败不产生"半清空"状态。
    /// INSERT 使用方言冲突忽略（依赖 UNIQUE 约束），重复提交 / 并发保存幂等。
    /// 入参 `hidden_fields` 应已由服务层做白名单过滤与去重。
    /// 连接访问器（b469：服务层要开事务把审计与业务写入绑在一起）。
    pub fn db(&self) -> &DatabaseConnection {
        self.base.db()
    }

    /// 读某角色在某表下的隐藏字段集合（事务内版本）。
    ///
    /// b469 用途：字段权限是**整表替换**（先删后建），没有"行级 diff"可留痕；
    /// 审计要答的是「这次把哪些字段从隐藏改成可见 / 反之」，所以必须能读前后集合。
    pub async fn find_hidden_fields_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        role_id: i64,
        table_key: &str,
    ) -> Result<Vec<String>, DbErr> {
        let rows = SysRoleFieldPerm::find()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::TableKey.eq(table_key))
            .order_by_asc(Column::FieldKey)
            .all(conn)
            .await?;
        Ok(rows.into_iter().map(|r| r.field_key).collect())
    }

    pub async fn replace_role_fields(
        &self,
        role_id: i64,
        table_key: &str,
        hidden_fields: &[String],
    ) -> Result<(), DbErr> {
        let db = self.base.db();
        let txn = db.begin().await?;
        self.replace_role_fields_txn(&txn, role_id, table_key, hidden_fields)
            .await?;
        txn.commit().await?;
        Ok(())
    }

    /// 事务内版本（b469）：审计必须与「整表替换」同事务，否则清空重建已完成、
    /// 审计却没写 ⇒ 字段可见性变更无痕。调用方负责 commit / rollback。
    pub async fn replace_role_fields_txn<C: ConnectionTrait>(
        &self,
        txn: &C,
        role_id: i64,
        table_key: &str,
        hidden_fields: &[String],
    ) -> Result<(), DbErr> {
        // 1) 清空该角色在该表下的既有行
        SysRoleFieldPerm::delete_many()
            .filter(Column::RoleId.eq(role_id))
            .filter(Column::TableKey.eq(table_key))
            .exec(txn)
            .await?;

        // 2) 重建 hidden 行（冲突忽略：并发保存时 UNIQUE 冲突静默跳过）。
        //    create_time **必须由应用侧显式绑定**，两个理由各踩过一次：
        //    ① 表列 NOT NULL 无默认，缺列会被 INSERT OR IGNORE/INSERT IGNORE **静默吞掉**
        //       （NOT NULL 违规同被忽略）⇒ 必须有第四列。
        //    ② b83 实测原实现的三个方言分支给了三个不同时间来源：PG `NOW()`=会话时区
        //       （compose 给 PG 容器设 TZ=Asia/Shanghai）、MySQL `NOW()`=会话时区、
        //       SQLite `datetime('now')`=UTC ⇒ 同一列同一语义三种口径。
        //       统一走 `common::datetime::now_naive()`（全仓落库时间的唯一事实源）。
        if !hidden_fields.is_empty() {
            let backend = self.base.db().get_database_backend();
            let now = crate::common::datetime::now_naive();
            // 列清单与时间表达式固定来自代码（无用户可控拼接面）；值经参数化绑定
            let insert_sql = match backend {
                DatabaseBackend::Postgres => {
                    "INSERT INTO sys_role_field_perm (role_id, table_key, field_key, create_time) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"
                }
                DatabaseBackend::Sqlite => {
                    "INSERT OR IGNORE INTO sys_role_field_perm (role_id, table_key, field_key, create_time) VALUES (?, ?, ?, ?)"
                }
                DatabaseBackend::MySql => {
                    "INSERT IGNORE INTO sys_role_field_perm (role_id, table_key, field_key, create_time) VALUES (?, ?, ?, ?)"
                }
                backend => unreachable!("unknown backend: {backend:?}"),
            };
            for field in hidden_fields {
                let stmt = Statement::from_sql_and_values(
                    backend,
                    insert_sql,
                    vec![role_id.into(), table_key.into(), field.into(), now.into()],
                );
                txn.execute_raw(stmt).await?;
            }
        }

        Ok(())
    }
}
