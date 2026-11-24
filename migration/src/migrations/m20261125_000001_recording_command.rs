// stepby-axum/migration/src/migrations/m20261125_000001_recording_command.rs
//! 录制快捷命令（sys_recording_command）
//!
//! 把「一条录制好的操作」固化成用户可配置、可跨界面调用的快捷命令：
//!   - placement：context（右键）/ workbench（工作台）/ both
//!   - scope：右键可见的路由作用域，`*` 表示全部，或逗号分隔的路由前缀
//!   - options_json：回放选项（stopOnError/maxSteps/vars/timeoutSecs），不含 dryRun
//!   - recording_id：指向 sys_op_recording；**执行时服务端必须重新校验可见性与 replay 权限**
//!
//! 个人数据：owner_id + tenant_id 双隔离，每个用户只能管理自己的命令；
//! 不插入任何后台管理菜单（入口在录制页 / 工作台 / 全局右键，非 RBAC 菜单树）。
//! 幂等：CREATE TABLE IF NOT EXISTS。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 索引列标识（仅供 SeaQuery 跨方言建索引使用）
#[derive(Iden)]
enum RecordingCommand {
    #[iden = "sys_recording_command"]
    Table,
    #[iden = "tenant_id"]
    TenantId,
    #[iden = "owner_id"]
    OwnerId,
    #[iden = "recording_id"]
    RecordingId,
}

fn is_sqlite(manager: &SchemaManager<'_>) -> bool {
    let backend = manager.get_connection().get_database_backend();
    matches!(backend, sea_orm_migration::sea_orm::DatabaseBackend::Sqlite)
}

fn is_postgres(manager: &SchemaManager<'_>) -> bool {
    let backend = manager.get_connection().get_database_backend();
    matches!(
        backend,
        sea_orm_migration::sea_orm::DatabaseBackend::Postgres
    )
}

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261125_000001_recording_command"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 主键自增必须按方言写：SQLite 只有 INTEGER PRIMARY KEY 才是 rowid 别名（BIGINT
        // 不自增），PG 用 BIGSERIAL，MySQL 用 AUTO_INCREMENT——与 op_recording 同款。
        let (pk_type, time_type, engine_suffix) = if is_sqlite(manager) {
            ("INTEGER PRIMARY KEY AUTOINCREMENT", "DATETIME", "")
        } else if is_postgres(manager) {
            ("BIGSERIAL PRIMARY KEY", "TIMESTAMP", "")
        } else {
            (
                "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY",
                "DATETIME",
                " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
            )
        };
        let create_sql = format!(
            r#"CREATE TABLE IF NOT EXISTS sys_recording_command (
                command_id     {pk_type},
                tenant_id      BIGINT NOT NULL DEFAULT 0,
                owner_id       BIGINT NOT NULL,
                name           VARCHAR(60) NOT NULL,
                icon           VARCHAR(64) NOT NULL DEFAULT '',
                recording_id   BIGINT NOT NULL,
                placement      VARCHAR(16) NOT NULL DEFAULT 'both',
                scope          VARCHAR(512) NOT NULL DEFAULT '*',
                options_json   TEXT,
                enabled        VARCHAR(1) NOT NULL DEFAULT '1',
                sort           INT NOT NULL DEFAULT 0,
                create_time    {time_type},
                update_time    {time_type}
            ){engine_suffix}"#
        );
        manager
            .get_connection()
            .execute_unprepared(&create_sql)
            .await?;
        // 索引：owner 列表按租户+属主查，避免跨用户扫描（SeaQuery 跨 sqlite/pg/mysql）
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_rec_cmd_owner")
                    .table(RecordingCommand::Table)
                    .col(RecordingCommand::TenantId)
                    .col(RecordingCommand::OwnerId)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_rec_cmd_rec")
                    .table(RecordingCommand::Table)
                    .col(RecordingCommand::RecordingId)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP TABLE IF EXISTS sys_recording_command")
            .await?;
        Ok(())
    }
}
