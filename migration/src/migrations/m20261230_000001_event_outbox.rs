// stepby-axum/migration/src/migrations/m20261230_000001_event_outbox.rs
//! b682：可插拔消息队列（MQ）事务型 outbox 表 `sys_event_outbox`。
//!
//! 该表是 M1–M3 的最小闭环底座：`[mq].provider = "off"`（默认）时零写入；
//! 显式启用 `redis_stream` 后，租户生命周期领域事件与业务写在同一事务内入队，
//! 由后台 dispatcher 以租约领取并投递到 Redis Stream（`XADD`），成功标记
//! `published`，失败按指数退避重试，超过 `max_attempts` 进入 `dead`。
//!
//! - 状态窄枚举：`pending` / `published` / `dead`（不设 `processing` 持久态，
//!   领取中状态由 `lease_owner` + `lease_until` 表达，租约到期可被其它实例接管）；
//! - `event_id` 唯一：下游按它幂等去重；
//! - 表结构三方言一致：SQLite `DATETIME` / MySQL `DATETIME` / PostgreSQL `TIMESTAMP`；
//! - 幂等：`CREATE TABLE IF NOT EXISTS` + 索引走 `execute_index_ddl_ic`；
//!   启动兜底 `initialize::schema::ensure_event_outbox_table` 与迁移双写等价。

use crate::IndexDdlExt;
use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261230_000001_event_outbox"
    }
}

fn is_sqlite(manager: &SchemaManager<'_>) -> bool {
    matches!(
        manager.get_connection().get_database_backend(),
        sea_orm_migration::sea_orm::DatabaseBackend::Sqlite
    )
}

fn is_postgres(manager: &SchemaManager<'_>) -> bool {
    matches!(
        manager.get_connection().get_database_backend(),
        sea_orm_migration::sea_orm::DatabaseBackend::Postgres
    )
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        let create_sql = if is_sqlite(manager) {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id      VARCHAR(64) NOT NULL,
                tenant_id     BIGINT NOT NULL DEFAULT 0,
                event_type    VARCHAR(128) NOT NULL,
                payload       TEXT NOT NULL,
                status        VARCHAR(16) NOT NULL DEFAULT 'pending',
                attempts      INTEGER NOT NULL DEFAULT 0,
                next_retry_at DATETIME,
                lease_owner   VARCHAR(128),
                lease_until   DATETIME,
                last_error    VARCHAR(512),
                created_at    DATETIME NOT NULL,
                published_at  DATETIME
            )"#
        } else if is_postgres(manager) {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
                id            BIGSERIAL PRIMARY KEY,
                event_id      VARCHAR(64) NOT NULL,
                tenant_id     BIGINT NOT NULL DEFAULT 0,
                event_type    VARCHAR(128) NOT NULL,
                payload       TEXT NOT NULL,
                status        VARCHAR(16) NOT NULL DEFAULT 'pending',
                attempts      INTEGER NOT NULL DEFAULT 0,
                next_retry_at TIMESTAMP,
                lease_owner   VARCHAR(128),
                lease_until   TIMESTAMP,
                last_error    VARCHAR(512),
                created_at    TIMESTAMP NOT NULL,
                published_at  TIMESTAMP
            )"#
        } else {
            r#"CREATE TABLE IF NOT EXISTS sys_event_outbox (
                id            BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                event_id      VARCHAR(64) NOT NULL,
                tenant_id     BIGINT NOT NULL DEFAULT 0,
                event_type    VARCHAR(128) NOT NULL,
                payload       TEXT NOT NULL,
                status        VARCHAR(16) NOT NULL DEFAULT 'pending',
                attempts      INTEGER NOT NULL DEFAULT 0,
                next_retry_at DATETIME,
                lease_owner   VARCHAR(128),
                lease_until   DATETIME,
                last_error    VARCHAR(512),
                created_at    DATETIME NOT NULL,
                published_at  DATETIME
            )"#
        };
        conn.execute_unprepared(create_sql).await?;
        conn.execute_index_ddl_ic(
            "CREATE UNIQUE INDEX uk_sys_event_outbox_event_id ON sys_event_outbox (event_id)",
        )
        .await?;
        conn.execute_index_ddl_ic(
            "CREATE INDEX idx_sys_event_outbox_status_retry ON sys_event_outbox (status, next_retry_at)",
        )
        .await?;
        conn.execute_index_ddl_ic(
            "CREATE INDEX idx_sys_event_outbox_tenant_created ON sys_event_outbox (tenant_id, created_at)",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP TABLE IF EXISTS sys_event_outbox")
            .await?;
        Ok(())
    }
}
