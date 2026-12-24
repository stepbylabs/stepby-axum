// stepby-axum/migration/src/migrations/m20261225_000001_msg_send_log_read_time.rs
//! b678：站内信收件箱已读时刻 `sys_msg_send_log.read_time`。
//!
//! ## 立案
//!
//! `sys_msg_service` 的 site 渠道此前只把站内信写进 `sys_msg_send_log`（注释称
//! "消息中心按收件人读取"），但全仓只有管理端发送记录 CRUD（`system:msg:log:*`），
//! **没有任何收件人读取入口**：告警站内信、报表订阅、导出订阅结果、审批待办提醒
//! 等站内消息写进 `to_addr = 用户 id` 的日志行后，用户本人看不到，只有拥有
//! `system:msg:log:list` 的管理员能在审计页看到发送记录。
//!
//! 收件箱需要区分已读/未读与未读数。复用同一张发送记录表增加可空 `read_time`：
//! - `NULL` = 未读；
//! - 非空 = 用户本人已读时刻；
//! - 仅对 `status='0'` 且 `send_time` 非空、渠道类型为 site 的本人记录生效；
//! - 旧库存量站内信自动视为未读，无需回填。
//!
//! 列型 DATETIME NULL：与 `sys_msg_send_log.send_time/create_time` 一致（UTC naive）。
//! - MySQL：`ADD COLUMN ... AFTER send_time` 精确定位字段顺序
//! - PostgreSQL / SQLite：表尾追加
//!
//! ## 幂等守卫
//!
//! 与启动兜底 `initialize::schema::ensure_msg_send_log_read_time_column` 是同一件事
//! 的两个入口（存量库不跑迁移，由兜底补列；全新建库/显式迁移跑本迁移）。两者顺序
//! 不受控，故先 `manager.has_column` 判定，已存在即跳过，避免 duplicate column 卡死
//! 整个迁移链（与 m20261126_000002 同形状）。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261225_000001_msg_send_log_read_time"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.has_column("sys_msg_send_log", "read_time").await? {
            eprintln!(
                "[migration][skip] m20261225_000001: sys_msg_send_log.read_time 已存在（启动兜底或历史 ALTER 加过），跳过"
            );
            return Ok(());
        }
        match manager.get_connection().get_database_backend() {
            sea_orm_migration::sea_orm::DatabaseBackend::MySql => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_msg_send_log ADD COLUMN read_time DATETIME NULL AFTER send_time",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_msg_send_log ADD COLUMN read_time TIMESTAMP NULL",
                    )
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        "ALTER TABLE sys_msg_send_log ADD COLUMN read_time DATETIME NULL",
                    )
                    .await?;
            }
            _ => unreachable!("unknown backend"),
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        match manager.get_connection().get_database_backend() {
            sea_orm_migration::sea_orm::DatabaseBackend::MySql
            | sea_orm_migration::sea_orm::DatabaseBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared("ALTER TABLE sys_msg_send_log DROP COLUMN read_time")
                    .await?;
            }
            sea_orm_migration::sea_orm::DatabaseBackend::Sqlite => {
                eprintln!(
                    "[migration][warn] m20261225_000001: SQLite 不支持 DROP COLUMN，跳过回滚"
                );
            }
            _ => unreachable!("unknown backend"),
        }
        Ok(())
    }
}
