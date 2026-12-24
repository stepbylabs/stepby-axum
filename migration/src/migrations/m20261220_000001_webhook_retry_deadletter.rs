// stepby-axum/migration/src/migrations/m20261220_000001_webhook_retry_deadletter.rs
//! `sys_web_hook_log` WebHook 自动退避重试与死信治理字段（b658）。
//!
//! ## 字段语义
//!
//! - `retry_count`：本行已发生的重试序号（0=首次投递，N=第 N 次重试；手动与自动共用同一计数）。
//! - `max_retry_count`：自动重试上限快照（默认 3；测试来源与截断载荷为 0，禁止自动重试）。
//! - `next_retry_time`：下次自动重试到期时间（UTC，`common::datetime::now_naive()` 同口径）；
//!   `NULL` = 不再排队（成功 / 死信 / 测试 / 历史存量行）。
//! - `payload_truncated`：落库 payload 是否因超过 `MAX_PAYLOAD_BYTES` 被截断。
//!   截断体不得作为重试原文重发（会向外部系统发出损坏 JSON），自动与手动重试一律 fail-closed。
//! - `dead_letter`：死信标记（自动重试耗尽或不可自动重试的失败终态）；保留人工重试入口。
//!
//! ## 存量库与全新库
//!
//! 全新库由本迁移建列与索引；存量库启动不跑 `Migrator::up`，由
//! `initialize::ledger::ensure_webhook_event_tables` 引用本文件的同一份 DDL 常量幂等补列/补索引
//! （单一事实源，schema 等价性锁逐列比对）。

use crate::IndexDdlExt;
use sea_orm_migration::prelude::*;

pub struct Migration;

/// 待补列 `(列名, 列 DDL)`；迁移与启动兜底共用同一份常量。
pub const WEBHOOK_RETRY_COLUMNS: [(&str, &str); 5] = [
    ("retry_count", "retry_count INTEGER NOT NULL DEFAULT 0"),
    (
        "max_retry_count",
        "max_retry_count INTEGER NOT NULL DEFAULT 3",
    ),
    // b669：显式 `DEFAULT NULL`——可空列在存量行上本就补 NULL，写出来让
    // `ddl_constants_cover_every_governance_column` 的「新增列必须带默认值」检查
    // 与三方言语义一致（SQLite/PG/MySQL 均接受 `TIMESTAMP NULL DEFAULT NULL`）。
    (
        "next_retry_time",
        "next_retry_time TIMESTAMP NULL DEFAULT NULL",
    ),
    (
        "payload_truncated",
        "payload_truncated BOOLEAN NOT NULL DEFAULT FALSE",
    ),
    ("dead_letter", "dead_letter BOOLEAN NOT NULL DEFAULT FALSE"),
];

/// 到期自动重试扫描索引（status + next_retry_time）。
pub const WEBHOOK_RETRY_INDEX_NAME: &str = "idx_webhook_log_retry_due";
/// 索引列清单（`ensure_tenant_index` 与迁移同源）。
pub const WEBHOOK_RETRY_INDEX_COLUMNS: &str = "status, next_retry_time";

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261220_000001_webhook_retry_deadletter"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for (_, ddl) in WEBHOOK_RETRY_COLUMNS {
            conn.execute_unprepared(&format!("ALTER TABLE sys_web_hook_log ADD COLUMN {ddl}"))
                .await?;
        }
        conn.execute_index_ddl_ic(&format!(
            "CREATE INDEX {WEBHOOK_RETRY_INDEX_NAME} ON sys_web_hook_log ({WEBHOOK_RETRY_INDEX_COLUMNS})"
        ))
        .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 有意不回滚：列内承载重试链/死信事实，删列会丢失投递治理证据。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddl_constants_cover_every_governance_column() {
        let names: Vec<&str> = WEBHOOK_RETRY_COLUMNS.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            vec![
                "retry_count",
                "max_retry_count",
                "next_retry_time",
                "payload_truncated",
                "dead_letter"
            ]
        );
        for (name, ddl) in WEBHOOK_RETRY_COLUMNS {
            assert!(
                ddl.starts_with(name),
                "DDL 必须以列名开头（防止列名与 DDL 漂移）: {name} => {ddl}"
            );
            assert!(
                ddl.contains("DEFAULT"),
                "新增列必须带默认值以兼容存量行: {ddl}"
            );
        }
        assert!(
            WEBHOOK_RETRY_INDEX_COLUMNS.contains("next_retry_time"),
            "调度扫描索引必须覆盖到期时间"
        );
    }
}
