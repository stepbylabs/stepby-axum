// stepby-axum/migration/src/migrations/m20270101_000004_ai_semantic_config.rs
//! 批 700（R6-U）：NL2SQL 语义层配置表（平台单行，TEXT 大字段）。
//!
//! 设计取舍：`sys_config.config_value` 为 `varchar(255)`，放不下业务术语（≤4000 字）、
//! few-shot 示例（≤8000 字）与模板（≤3000 字）这类自由文本（SQLite 不校验长度会掩盖
//! 问题，MySQL 严格模式 / PostgreSQL 会在保存时直接失败）。因此语义层四项落独立表
//! `ai_semantic_config`（固定 `id = 1` 单行，四列均为可空 TEXT），由 `/system/aiConfig`
//! 管理页读写；其余 `sys.ai.*` 短配置仍留在 `sys_config`。
//!
//! 幂等：
//! - 建表前探测存在性；
//! - 种子行 `id = 1` 用 `INSERT OR IGNORE`（SQLite）/ `ON CONFLICT DO NOTHING`（PG）/
//!   `INSERT IGNORE`（MySQL），不覆盖管理员已改值；
//! - 迁移 `up()` 与启动兜底 `ensure_ai_semantic_config_table` 共用本文件实现（单一事实源）。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::{DatabaseConnection, Statement};

/// 幂等检查表是否存在（三方言）
async fn has_table(manager: &SchemaManager<'_>, table: &str) -> Result<bool, DbErr> {
    let conn = manager.get_connection();
    let backend = conn.get_database_backend();
    match backend {
        sea_orm::DatabaseBackend::Sqlite => {
            let rows = conn
                .query_all_raw(Statement::from_string(
                    backend,
                    format!("SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'"),
                ))
                .await?;
            Ok(!rows.is_empty())
        }
        _ => {
            let schema = if backend == sea_orm::DatabaseBackend::Postgres {
                "table_schema=current_schema()"
            } else {
                "table_schema=DATABASE()"
            };
            let rows = conn
                .query_all_raw(Statement::from_string(
                    backend,
                    format!(
                        "SELECT 1 FROM information_schema.tables WHERE table_name='{table}' AND {schema} LIMIT 1"
                    ),
                ))
                .await?;
            Ok(!rows.is_empty())
        }
    }
}

/// 建表（不存在时）+ 幂等种子行 `id = 1`（全空串 = 关闭增强、提示词逐字不变）。
async fn ensure_with_manager(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !has_table(manager, "ai_semantic_config").await? {
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("ai_semantic_config"))
                    .col(
                        ColumnDef::new(Alias::new("id"))
                            .integer()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(Alias::new("semantic_notes")).text().null())
                    .col(
                        ColumnDef::new(Alias::new("few_shot_examples"))
                            .text()
                            .null(),
                    )
                    .col(ColumnDef::new(Alias::new("prompt_template")).text().null())
                    .col(ColumnDef::new(Alias::new("dict_mappings")).text().null())
                    .col(
                        ColumnDef::new(Alias::new("update_by"))
                            .string_len(64)
                            .null(),
                    )
                    .col(ColumnDef::new(Alias::new("update_time")).date_time().null())
                    .to_owned(),
            )
            .await?;
    }
    let conn = manager.get_connection();
    let backend = conn.get_database_backend();
    let now = crate::seed_now_expr();
    let body = format!(
        "ai_semantic_config (id, semantic_notes, few_shot_examples, prompt_template, dict_mappings, update_by, update_time) \
         VALUES (1, '', '', '', '', 'system', {now})"
    );
    let sql = match backend {
        sea_orm::DatabaseBackend::Sqlite => format!("INSERT OR IGNORE INTO {body}"),
        sea_orm::DatabaseBackend::Postgres => {
            format!("INSERT INTO {body} ON CONFLICT DO NOTHING")
        }
        _ => format!("INSERT IGNORE INTO {body}"),
    };
    conn.execute_unprepared(&sql).await?;
    Ok(())
}

/// 启动兜底入口：建表 + 幂等补 id=1 种子行（与迁移 `up()` 共用同一实现）。
pub async fn ensure_ai_semantic_config_table(db: &DatabaseConnection) -> Result<(), DbErr> {
    let manager = SchemaManager::new(db);
    ensure_with_manager(&manager).await
}

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20270101_000004_ai_semantic_config"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        ensure_with_manager(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if has_table(manager, "ai_semantic_config").await? {
            manager
                .drop_table(
                    Table::drop()
                        .table(Alias::new("ai_semantic_config"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, Statement};

    async fn create_table_only(db: &DatabaseConnection) {
        let manager = SchemaManager::new(db);
        manager
            .create_table(
                Table::create()
                    .table(Alias::new("ai_semantic_config"))
                    .col(
                        ColumnDef::new(Alias::new("id"))
                            .integer()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(Alias::new("semantic_notes")).text().null())
                    .col(
                        ColumnDef::new(Alias::new("few_shot_examples"))
                            .text()
                            .null(),
                    )
                    .col(ColumnDef::new(Alias::new("prompt_template")).text().null())
                    .col(ColumnDef::new(Alias::new("dict_mappings")).text().null())
                    .col(
                        ColumnDef::new(Alias::new("update_by"))
                            .string_len(64)
                            .null(),
                    )
                    .col(ColumnDef::new(Alias::new("update_time")).date_time().null())
                    .to_owned(),
            )
            .await
            .expect("create table");
    }

    #[tokio::test]
    async fn ensure_creates_table_seeds_single_row_and_preserves_admin_values() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        // 先只建表、不插种子行：ensure 必须补建 id=1 空串行（覆盖“表在行丢”的恢复场景）。
        create_table_only(&db).await;
        ensure_ai_semantic_config_table(&db).await.expect("ensure1");
        ensure_ai_semantic_config_table(&db)
            .await
            .expect("idempotent ensure");
        let backend = db.get_database_backend();
        let rows = db
            .query_all_raw(Statement::from_string(
                backend,
                "SELECT id, semantic_notes, few_shot_examples, prompt_template, dict_mappings, update_by FROM ai_semantic_config",
            ))
            .await
            .expect("query rows");
        assert_eq!(rows.len(), 1, "固定单行 id=1");
        let id: i32 = rows[0].try_get("", "id").expect("id");
        assert_eq!(id, 1);
        for col in [
            "semantic_notes",
            "few_shot_examples",
            "prompt_template",
            "dict_mappings",
        ] {
            let v: Option<String> = rows[0].try_get("", col).expect("decode");
            assert_eq!(v.as_deref().unwrap_or(""), "", "{col} 默认必须空串");
        }
        // 管理员改过的长文本不得被重复执行覆盖（也能存下超过 sys_config varchar(255) 的内容）。
        let long_notes = "订单状态口径".repeat(100);
        db.execute_unprepared(&format!(
            "UPDATE ai_semantic_config SET semantic_notes = '{long_notes}' WHERE id = 1"
        ))
        .await
        .expect("admin update");
        ensure_ai_semantic_config_table(&db).await.expect("ensure3");
        let got: Option<String> = db
            .query_one_raw(Statement::from_string(
                backend,
                "SELECT semantic_notes FROM ai_semantic_config WHERE id = 1",
            ))
            .await
            .expect("query row")
            .expect("row exists")
            .try_get("", "semantic_notes")
            .expect("decode");
        assert_eq!(got.as_deref(), Some(long_notes.as_str()));
        let update_by: Option<String> = rows[0].try_get("", "update_by").expect("update_by");
        assert_eq!(update_by.as_deref(), Some("system"));
    }

    #[tokio::test]
    async fn full_migrator_up_creates_semantic_table_with_seed_row() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        crate::Migrator::up(&db, None).await.expect("migrator up");
        let backend = db.get_database_backend();
        let row = db
            .query_one_raw(Statement::from_string(
                backend,
                "SELECT id, semantic_notes, few_shot_examples, prompt_template, dict_mappings FROM ai_semantic_config WHERE id = 1",
            ))
            .await
            .expect("query semantic row")
            .expect("full migrator up 缺少 ai_semantic_config 种子行");
        let id: i32 = row.try_get("", "id").expect("id");
        assert_eq!(id, 1);
        let notes: Option<String> = row.try_get("", "semantic_notes").expect("notes");
        assert_eq!(notes.as_deref().unwrap_or(""), "");
    }
}
