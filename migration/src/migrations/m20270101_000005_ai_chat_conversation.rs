// stepby-axum/migration/src/migrations/m20270101_000005_ai_chat_conversation.rs
//! 批 701（R6-X1）：`ai_chat_history` 追加 `conversation_id`（多轮上下文归属）。
//!
//! 设计取舍：
//! - 归入历史表而非新会话表：多轮上下文只需要按「同租户 + 同用户 + 同 conversationId」
//!   取最近若干条已成功的历史（问题 + 已守卫 SQL），历史行本身已有租户/用户/时间索引，
//!   复用现有滑动窗口裁剪与历史生命周期，避免再维护一张孤儿会话表；
//! - 旧前端不传 `conversationId` 时写入空串 = 单轮模式，行为与改造前完全等价；
//! - 迁移 `up()` 与启动兜底 `ensure_ai_chat_conversation_column` 共用本文件实现（单一事实源）。
//!
//! 幂等：先 `has_column` 探测再 ALTER（SQLite 无 `ADD COLUMN IF NOT EXISTS`，且存量库
//! 可能已由兜底路径补过列）。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::DatabaseConnection;

async fn ensure_with_manager(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if manager
        .has_column("ai_chat_history", "conversation_id")
        .await?
    {
        return Ok(());
    }
    manager
        .alter_table(
            Table::alter()
                .table(Alias::new("ai_chat_history"))
                .add_column(
                    ColumnDef::new(Alias::new("conversation_id"))
                        .string_len(64)
                        .not_null()
                        .default(""),
                )
                .to_owned(),
        )
        .await?;
    Ok(())
}

/// 启动兜底入口：存量库 `ai_chat_history` 幂等补 `conversation_id` 列。
pub async fn ensure_ai_chat_conversation_column(db: &DatabaseConnection) -> Result<(), DbErr> {
    let manager = SchemaManager::new(db);
    ensure_with_manager(&manager).await
}

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20270101_000005_ai_chat_conversation"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        ensure_with_manager(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager
            .has_column("ai_chat_history", "conversation_id")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new("ai_chat_history"))
                        .drop_column(Alias::new("conversation_id"))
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
    use sea_orm::{ConnectionTrait, Database, Statement};

    async fn create_history_without_conversation(db: &DatabaseConnection) {
        db.execute_unprepared(
            "CREATE TABLE ai_chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                question TEXT NOT NULL DEFAULT '',
                sql_text TEXT NOT NULL DEFAULT '',
                success TEXT NOT NULL DEFAULT '1'
            )",
        )
        .await
        .expect("create history table");
        db.execute_unprepared(
            "INSERT INTO ai_chat_history (tenant_id, user_id, question, sql_text) \
             VALUES (1, 2, 'old', 'SELECT 1')",
        )
        .await
        .expect("insert legacy row");
    }

    #[tokio::test]
    async fn ensure_adds_conversation_id_defaults_legacy_rows_and_is_idempotent() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        create_history_without_conversation(&db).await;
        ensure_ai_chat_conversation_column(&db)
            .await
            .expect("ensure1");
        ensure_ai_chat_conversation_column(&db)
            .await
            .expect("idempotent ensure");
        let backend = db.get_database_backend();
        let row = db
            .query_one_raw(Statement::from_string(
                backend,
                "SELECT conversation_id FROM ai_chat_history WHERE question = 'old'",
            ))
            .await
            .expect("query row")
            .expect("legacy row exists");
        let cid: String = row.try_get("", "conversation_id").expect("decode");
        assert_eq!(cid, "", "存量行必须回填空串（单轮模式）");
    }

    #[tokio::test]
    async fn full_migrator_up_has_conversation_id_column() {
        let db = Database::connect("sqlite::memory:")
            .await
            .expect("sqlite memory");
        crate::Migrator::up(&db, None).await.expect("migrator up");
        let manager = SchemaManager::new(&db);
        assert!(
            manager
                .has_column("ai_chat_history", "conversation_id")
                .await
                .expect("has_column"),
            "全量迁移后 ai_chat_history 必须含 conversation_id 列"
        );
    }
}
