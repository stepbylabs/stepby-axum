// stepby-axum/migration/src/migrations/m20260925_000004_tenant_saas_governance.rs
//! 多租户 Phase 3.5f：SaaS 治理（config 治理列 + 唯一域租户化 + 审计目标租户）。
//!
//! 对应文档 §27.8（config 治理）/ §27.9（隔离缺口：审计目标租户）/ §29.7 P2
//! （config 治理列与两层缓存、审计 target_tenant_id）。**只做 DDL + 元数据 seed**：
//! 服务层的两层缓存与读写治理见 `src/service/sys_config_service.rs`。
//!
//! 内容：
//!   1. `sys_config` 增治理列 `scope` / `tenant_editable` / `visible_to_tenant`；
//!   2. `sys_oper_log` 增 `target_tenant_id`（平台代管时记录被操作资源租户，
//!      使租户可查"平台对我做过什么"；由审计写入链路负责赋值，本迁移只建列）；
//!   3. **唯一域租户化 4 项**（先删旧单列唯一索引，再建 `(tenant_id, <列>)` 复合唯一）：
//!      - `sys_role`：`uk_sys_role_key` → `uk_sys_role_tenant_key (tenant_id, role_key)`
//!      - `sys_user`：`idx_sys_user_scim_external_id` → `uk_sys_user_tenant_scim (tenant_id, scim_external_id)`
//!      - `sys_config`：`uk_sys_config_key` → `uk_sys_config_tenant_key (tenant_id, config_key)`
//!      - `sys_dict_type`：`uk_sys_dict_type` → `uk_sys_dict_type_tenant (tenant_id, dict_type)`
//!   4. config 治理元数据 seed（幂等 UPDATE，只改治理列，**不动 config_value**）：
//!      安全项 → `platform_only`；可下放项 → `platform_default`。
//!
//! 幂等：列存在性探测后 ALTER（sqlite pragma / pg·mysql information_schema）；
//! 删索引走跨迁移唯一实现 [`crate::drop_index_idempotent`]（b155 项 3 之前本文件与
//! `_000005` 各带一份私有副本，副本用 `COUNT(*)…unwrap_or(0)` 判存在 ⇒ 探测失败被折成
//! 「索引不存在」⇒ 跳过删除 ⇒ 旧单列全局唯一原样留着而迁移记账成功）；
//! 建索引走 [`crate::create_unique_index_tolerant`]（同一族的两份私有副本一并收编）。
//! **唯一索引创建失败只告警不阻断**（存量数据可能存在同租户重复 key，属数据问题，
//! 不应阻断启动/迁移）。
//! `sys_oper_log.target_tenant_id` 由另一条代码链路写入，本迁移不碰实体。

use governance::{keys_with_coverage, Coverage};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::Statement;

pub struct Migration;

/// 本迁移在共享 DDL 工具留痕里的身份（`migration::create_unique_index_tolerant` 的 label）。
const LABEL: &str = "m20260925_000004";

/// 判断当前数据库是否为 SQLite
fn is_sqlite(manager: &SchemaManager<'_>) -> bool {
    matches!(
        manager.get_connection().get_database_backend(),
        sea_orm_migration::sea_orm::DatabaseBackend::Sqlite
    )
}

/// 判断当前数据库是否为 PostgreSQL
fn is_postgres(manager: &SchemaManager<'_>) -> bool {
    matches!(
        manager.get_connection().get_database_backend(),
        sea_orm_migration::sea_orm::DatabaseBackend::Postgres
    )
}

/// 幂等加列：存在性探测后 `ALTER TABLE ADD COLUMN`（三方言）。
/// `column_def` 为列类型 + 约束，如 `VARCHAR(32) NOT NULL DEFAULT 'platform_only'`。
///
/// 大小写与模式口径与仓内其余探测对齐，理由见
/// `m20260925_000001_multitenant_phase2::ensure_tenant_column` 的文档（同一族，不重述）：
/// SQLite 侧 `lower(name) = lower('…')` 对齐 `eq_ignore_ascii_case`；
/// PG 侧必须带 `table_schema = current_schema()`，否则别处的同名列会把"缺列"读成"有列"，
/// 补列被静默跳过。
async fn ensure_column(
    manager: &SchemaManager<'_>,
    table: &str,
    column: &str,
    column_def: &str,
) -> Result<(), DbErr> {
    let conn = manager.get_connection();
    let exists_sql = if is_sqlite(manager) {
        format!(
            "SELECT COUNT(*) AS n FROM pragma_table_info('{table}') \
             WHERE lower(name) = lower('{column}')"
        )
    } else if is_postgres(manager) {
        format!(
            "SELECT COUNT(*) AS n FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = '{table}' \
               AND column_name = '{column}'"
        )
    } else {
        format!(
            "SELECT COUNT(*) AS n FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name = '{table}' AND column_name = '{column}'"
        )
    };
    let row = conn
        .query_one_raw(Statement::from_string(
            conn.get_database_backend(),
            exists_sql,
        ))
        .await?;
    let exists = crate::probe_count(row, "n")? > 0;
    if exists {
        return Ok(());
    }
    conn.execute_unprepared(&format!(
        "ALTER TABLE {table} ADD COLUMN {column} {column_def}"
    ))
    .await?;
    Ok(())
}

/// 安全项 / 可下放项 config key：**一律取自共享注册表 crate `governance`**。
///
/// 抽离动机：本 crate 无法依赖 `stepby-axum`（lib），此前只能保留同值本地副本并靠注释
/// 约束「修改时必须两处同步」。该形态已导致过治理静默失效事故，故上移为独立零依赖 crate，
/// 从物理上消除复制路径（启动兜底 `ensure_tenant_saas_governance` 引用同一份数据）。
/// 把键清单拼成 SQL 的 `'a', 'b'` 字面量列表。
fn quoted_list(keys: impl IntoIterator<Item = &'static str>) -> String {
    keys.into_iter()
        .map(|k| format!("'{k}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20260925_000004_tenant_saas_governance"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();

        // ---- 1. sys_config 治理列（列名/类型/默认值须与 AppInitializer 兜底逐列一致）----
        ensure_column(
            manager,
            "sys_config",
            "scope",
            "VARCHAR(32) NOT NULL DEFAULT 'platform_only'",
        )
        .await?;
        ensure_column(
            manager,
            "sys_config",
            "tenant_editable",
            "VARCHAR(1) NOT NULL DEFAULT '0'",
        )
        .await?;
        ensure_column(
            manager,
            "sys_config",
            "visible_to_tenant",
            "VARCHAR(1) NOT NULL DEFAULT '0'",
        )
        .await?;

        // ---- 2. sys_oper_log 目标租户列（§27.9 缺口 3）----
        ensure_column(manager, "sys_oper_log", "target_tenant_id", "BIGINT NULL").await?;

        // ---- 3. 唯一域租户化 4 项（先删旧单列唯一，再建复合唯一）----
        for (table, old_index, new_index, cols) in [
            (
                "sys_role",
                "uk_sys_role_key",
                "uk_sys_role_tenant_key",
                "tenant_id, role_key",
            ),
            (
                "sys_user",
                "idx_sys_user_scim_external_id",
                "uk_sys_user_tenant_scim",
                "tenant_id, scim_external_id",
            ),
            (
                "sys_config",
                "uk_sys_config_key",
                "uk_sys_config_tenant_key",
                "tenant_id, config_key",
            ),
            (
                "sys_dict_type",
                "uk_sys_dict_type",
                "uk_sys_dict_type_tenant",
                "tenant_id, dict_type",
            ),
        ] {
            crate::drop_index_idempotent(conn, table, old_index).await?;
            crate::create_unique_index_tolerant(conn, LABEL, table, new_index, cols).await?;
        }

        // ---- 4. config 治理元数据 seed（幂等 UPDATE，只改治理列，不动 config_value）----
        // 语义由共享注册表的 `Coverage` 单一事实源给出（§27.8）：platform_only = 租户不可见 +
        // 不可改；platform_default = 租户可见 + 可覆盖。按覆盖策略分组，新增治理域无需改本迁移。
        for coverage in [
            Coverage::Locked,
            Coverage::Free,
            Coverage::Ceiling,
            Coverage::Private,
        ] {
            let list = quoted_list(keys_with_coverage(coverage));
            if list.is_empty() {
                continue;
            }
            conn.execute_unprepared(&format!(
                "UPDATE sys_config SET scope = '{}', tenant_editable = '{}', \
                 visible_to_tenant = '{}' WHERE config_key IN ({list})",
                coverage.scope(),
                coverage.tenant_editable(),
                coverage.visible_to_tenant()
            ))
            .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        // 恢复旧单列唯一索引 + 删除新复合唯一索引（失败只告警，回滚不阻断）
        for (table, old_index, new_index, old_col) in [
            (
                "sys_role",
                "uk_sys_role_key",
                "uk_sys_role_tenant_key",
                "role_key",
            ),
            (
                "sys_user",
                "idx_sys_user_scim_external_id",
                "uk_sys_user_tenant_scim",
                "scim_external_id",
            ),
            (
                "sys_config",
                "uk_sys_config_key",
                "uk_sys_config_tenant_key",
                "config_key",
            ),
            (
                "sys_dict_type",
                "uk_sys_dict_type",
                "uk_sys_dict_type_tenant",
                "dict_type",
            ),
        ] {
            crate::drop_index_idempotent(conn, table, new_index).await?;
            crate::create_unique_index_tolerant(conn, LABEL, table, old_index, old_col).await?;
        }
        for (table, column) in [
            ("sys_config", "visible_to_tenant"),
            ("sys_config", "tenant_editable"),
            ("sys_config", "scope"),
            ("sys_oper_log", "target_tenant_id"),
        ] {
            conn.execute_unprepared(&format!("ALTER TABLE {table} DROP COLUMN {column}"))
                .await?;
        }
        Ok(())
    }
}
