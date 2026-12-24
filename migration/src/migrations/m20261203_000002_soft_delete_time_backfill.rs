// stepby-axum/migration/src/migrations/m20261203_000002_soft_delete_time_backfill.rs
//! 软删行「删除时刻」存量回填（b456）。
//!
//! ## 立案（真机取证，2026-12-03）
//!
//! 回收站（b433）与到期自动清理（b434）都靠 `update_time` 判断"什么时候删的"，
//! 而**全仓 25 处软删写入链一条都没写它**。真机取证：
//!
//! ```text
//! 回收站显示   2026-09-30 / 2026-10-19 / 2026-12-02 09:35   ← 其实是 create_time
//! 审计表说     2026-12-02 17:30:23（49 条字典数据同一秒删的）
//! 索引开关一开 上一秒刚删的行当场被判"过期" ⇒ 物理删除（不可逆）
//! ```
//!
//! 写侧修复（`common::soft_delete_time` + 25 处仓储链）只保证**新**删除有值；
//! 存量软删行的时刻仍然缺，若放着不管：
//! - 回收站里 `deletedAt` 全部显示 `-`（用户看不出什么时候删的）；
//! - 或者更糟——读侧若保留 `COALESCE(update_time, create_time)` 回退，就会拿
//!   `create_time` 顶替，把"刚删的"显示成"两个月前删的"。
//!
//! ## 唯一可信来源：审计表
//!
//! `sys_audit_change` 在每次 DELETE 时**独立**写一行 `(table_name, row_pk, action='DELETE',
//! operated_at)`，它的时刻与业务写入在同一事务里（`audit_delete` 与软删同 `txn`）。
//! 这是全仓唯一"删除时刻"的第二份记录，且真机验证覆盖率极高：
//!
//! ```text
//! sys_dict_data   47 条无 update_time 的软删行 → 47 条可从审计回填（缺口 0）
//! sys_menu         6 条无 update_time 的软删行 →  0 条（种子行，从无删除动作）
//! ```
//!
//! ## 为什么按"每行最后一次 DELETE"取
//!
//! 同一主键可能被删过多次（删除 → 恢复 → 再删除）。审计表按 `id` 自增，
//! 取 `MAX(operated_at)` 即"最后一次删除"的时刻——那正是当前这一轮软删的起点。
//! 用第一次删除的时刻会让保留期被提前耗尽。
//!
//! ## 幂等与安全
//!
//! `WHERE update_time IS NULL` 天然幂等：重复执行影响 0 行；已有值的行一个字节都不动
//! （那些行要么是新写侧写的真删除时刻，要么是编辑时刻——后者虽不完美，但覆盖它会把
//! "编辑过的行"改成"刚删的"，反而更远）。
//! `down()` **不回滚**：回填的删除时刻是真实事实，抹掉只会让回收站重新变成"无时刻"，
//! 且无法区分哪些是我们回填的。这是有意的不对称，写在这里以免后来者以为是遗漏。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 可回填的软删表清单：`(表名, 主键列)`。
///
/// **必须与 `stepby_axum::service::recycle_service::RECYCLE_TABLES` 逐条一致**
/// （判据 `backfill_face_covers_every_recycle_table` 双向对账）。这里刻意重复一份
/// 而不是从 app crate 引用：迁移 crate 不能依赖 app crate（会成环），
/// 所以用判据钉住两边同集合，而不是靠"记得同步"。
pub const BACKFILL_TABLES: &[(&str, &str)] = &[
    ("sys_user", "user_id"),
    ("sys_role", "role_id"),
    ("sys_dept", "dept_id"),
    ("sys_menu", "menu_id"),
    ("sys_post", "post_id"),
    ("sys_dict_type", "dict_id"),
    ("sys_dict_data", "dict_code"),
    ("sys_job", "job_id"),
    ("sys_data_rule", "rule_id"),
    ("sys_report", "report_id"),
    ("sys_report_sub", "sub_id"),
    ("report_dataset", "dataset_id"),
    ("report_dashboard", "dashboard_id"),
    ("flow_definition", "flow_id"),
    ("flow_graph_doc", "doc_id"),
    ("sys_msg_channel", "channel_id"),
    ("sys_msg_template", "template_id"),
    ("sys_web_hook", "id"),
    ("sys_oauth_client", "sso_client_id"),
    ("sys_scim_group", "group_id"),
    ("sys_tenant_domain", "domain_id"),
    ("sys_tenant_package", "package_id"),
    ("sys_tenant_menu", "l3_id"),
];

/// 单表回填语句（默认按 SQLite/PostgreSQL 口径，用 `VARCHAR(64)`）。
///
/// 口径（三方言都支持）：
/// - `UPDATE {t} SET update_time = (子查询)` —— 子查询取该行**最后一次** DELETE 的时刻；
/// - 只在 `update_time IS NULL AND del_flag <> '0'` 时生效（幂等 + 不碰在用行）；
/// - 子查询 `MAX(operated_at)` 命中 0 行时整条 UPDATE 退化为写 NULL（无变化），
///   因此不需要额外的 `EXISTS` 包裹。
///
/// 为什么不用 `UPDATE ... FROM`：MySQL 支持 `UPDATE t JOIN`、PG 支持 `UPDATE ... FROM`、
/// SQLite 3.33+ 才支持 `UPDATE ... FROM`——三方言唯一的共同写法就是相关子查询。
///
/// ⚠ `CAST(... AS VARCHAR(64))` 在 MySQL 8.0 是语法错误（b676 活库 smoke 实测 1064，
/// MySQL 的 CAST 目标类型只能是 `CHAR` / `SIGNED` / `DECIMAL` 等，没有 `VARCHAR`）。
/// 因此迁移与启动兜底必须走 [`backfill_statements_for_backend`]，按方言选 CAST 目标。
pub fn backfill_sql(table: &str, pk: &str) -> String {
    backfill_sql_for_backend(
        sea_orm_migration::sea_orm::DatabaseBackend::Sqlite,
        table,
        pk,
    )
}

/// 按目标方言生成单表回填语句：MySQL 用 `CAST(... AS CHAR)`，其余沿用
/// `CAST(... AS VARCHAR(64))`（PG/SQLite 均合法，且与已落库迁移保持同一文本）。
pub fn backfill_sql_for_backend(
    backend: sea_orm_migration::sea_orm::DatabaseBackend,
    table: &str,
    pk: &str,
) -> String {
    let (row_pk, a_pk, a2_pk) = match backend {
        sea_orm_migration::sea_orm::DatabaseBackend::MySql => {
            // `BINARY` 两侧同时转二进制比较：MySQL 8.0 在库级 collation 不是连接默认
            // （如 utf8mb4_unicode_ci vs utf8mb4_0900_ai_ci）时，`CAST(... AS CHAR)`
            // 与 `row_pk` 两个隐式 collation 会直接报 1267 Illegal mix of collations。
            // 审计主键是整数字符串，按字节比较与数值字符串等价，且不挑库/连接排序规则。
            (
                format!("BINARY CAST({table}.{pk} AS CHAR)"),
                "BINARY a.row_pk",
                "BINARY a2.row_pk",
            )
        }
        _ => (
            format!("CAST({table}.{pk} AS VARCHAR(64))"),
            "a.row_pk",
            "a2.row_pk",
        ),
    };
    format!(
        "UPDATE {table} SET update_time = ( \
             SELECT MAX(a.operated_at) FROM sys_audit_change a \
             WHERE a.table_name = '{table}' AND a.action = 'DELETE' \
               AND {a_pk} = {row_pk} \
         ) \
         WHERE {table}.update_time IS NULL AND {table}.del_flag <> '0' \
           AND EXISTS ( \
             SELECT 1 FROM sys_audit_change a2 \
             WHERE a2.table_name = '{table}' AND a2.action = 'DELETE' \
               AND {a2_pk} = {row_pk} \
         )"
    )
}

/// 全部回填语句（不携带方言信息的历史入口；迁移与启动兜底改用带 backend 的版本）。
pub fn backfill_statements() -> Vec<String> {
    BACKFILL_TABLES
        .iter()
        .map(|(t, pk)| backfill_sql(t, pk))
        .collect()
}

/// 全部回填语句（按目标方言生成，迁移与启动兜底共用的单一事实源）。
pub fn backfill_statements_for_backend(
    backend: sea_orm_migration::sea_orm::DatabaseBackend,
) -> Vec<String> {
    BACKFILL_TABLES
        .iter()
        .map(|(t, pk)| backfill_sql_for_backend(backend, t, pk))
        .collect()
}

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261203_000002_soft_delete_time_backfill"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for sql in backfill_statements_for_backend(conn.get_database_backend()) {
            // 逐表独立：某张表不存在（老库裁剪过）不该让整轮失败，其余表照常回填。
            // 迁移框架里不能用 `let _ =`（错误会被吞成"成功"），故只对
            // "表/列不存在"这一类做容错——其余错误照常上抛。
            if let Err(e) = conn.execute_unprepared(&sql).await {
                let msg = e.to_string().to_ascii_lowercase();
                let missing_object = msg.contains("no such table")
                    || msg.contains("no such column")
                    || msg.contains("doesn't exist")
                    || msg.contains("does not exist");
                if !missing_object {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 有意不回滚：回填的删除时刻是真实事实（来自审计表），抹掉只会让回收站
        // 重新变成"无时刻"，而"哪些是回填的"已无从区分。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每条都必须是**幂等 UPDATE**，且不得触碰在用行。
    #[test]
    fn statements_are_idempotent_and_skip_live_rows() {
        let stmts = backfill_statements();
        assert_eq!(stmts.len(), BACKFILL_TABLES.len());
        for sql in &stmts {
            assert!(sql.starts_with("UPDATE "), "必须是 UPDATE: {sql}");
            assert!(
                sql.contains("update_time IS NULL"),
                "缺幂等前提（会覆盖已有删除时刻）: {sql}"
            );
            assert!(
                sql.contains("del_flag <> '0'"),
                "必须排除在用行（改在用行的 update_time 会破坏它的编辑时刻）: {sql}"
            );
            assert!(
                sql.contains("action = 'DELETE'"),
                "只能取 DELETE 留痕（INSERT/UPDATE 的时刻不是删除时刻）: {sql}"
            );
            assert!(
                sql.contains("MAX(a.operated_at)"),
                "必须取最后一次删除（删→恢复→再删时，取首次会让保留期提前耗尽）: {sql}"
            );
        }
    }

    /// 表名/主键列必须是合法标识符——它们会拼进 SQL，来自常量表但也要拦一道。
    #[test]
    fn identifiers_are_safe() {
        for (t, pk) in BACKFILL_TABLES {
            for id in [*t, *pk] {
                assert!(
                    id.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                    "非法标识符 {id}（只允许 [a-z0-9_]）"
                );
                assert!(!id.is_empty(), "空标识符");
            }
        }
    }

    /// 清单不得有重复表——重复会让同一张表被回填两次（第二次是空转，但说明清单腐化）。
    #[test]
    fn no_duplicate_tables() {
        let mut seen = std::collections::BTreeSet::new();
        for (t, _) in BACKFILL_TABLES {
            assert!(seen.insert(*t), "重复登记的表: {t}");
        }
    }

    /// 方言分支：MySQL 的 CAST 目标必须是 `CHAR`（`VARCHAR(64)` 在 MySQL 8.0 实测 1064），
    /// PG/SQLite 保持 `VARCHAR(64)`；调用方必须按 backend 取语句。
    #[test]
    fn mysql_uses_char_cast_and_others_keep_varchar() {
        use sea_orm_migration::sea_orm::DatabaseBackend;
        let mysql = backfill_statements_for_backend(DatabaseBackend::MySql);
        let pg = backfill_statements_for_backend(DatabaseBackend::Postgres);
        let sqlite = backfill_statements_for_backend(DatabaseBackend::Sqlite);
        assert_eq!(mysql.len(), BACKFILL_TABLES.len());
        for sql in &mysql {
            assert!(
                sql.contains("BINARY a.row_pk = BINARY CAST("),
                "MySQL 两侧必须按二进制比较（避免库级/连接级 collation 1267）: {sql}"
            );
            assert!(
                !sql.to_ascii_uppercase().contains("AS VARCHAR"),
                "MySQL 不认 CAST AS VARCHAR: {sql}"
            );
        }
        for sql in pg.iter().chain(sqlite.iter()) {
            assert!(
                sql.contains("AND a.row_pk = CAST("),
                "PG/SQLite 保持既有列比较文本（BINARY 不是通用语法）: {sql}"
            );
            assert!(
                !sql.contains("BINARY"),
                "PG/SQLite 不得出现 MySQL 专属的 BINARY 运算符: {sql}"
            );
            assert!(
                sql.contains("AS VARCHAR(64))"),
                "PG/SQLite 保持既有 CAST 文本: {sql}"
            );
        }
        assert!(backfill_statements()
            .iter()
            .all(|s| s.contains("AS VARCHAR(64))")));
    }

    /// 采集面自检：清单不能塌成个位数（路径/常量改错时判据会恒绿）。
    #[test]
    fn face_is_not_collapsed() {
        assert!(
            BACKFILL_TABLES.len() >= 20,
            "回填面只剩 {} 张表（应与 RECYCLE_TABLES 的 23 张对齐）",
            BACKFILL_TABLES.len()
        );
    }
}
