// stepby-axum/migration/src/migrations/m20261126_000001_op_recording_run_query_idx.rs
//! `sys_op_recording_run` 两条热点查询的索引（b339 数据层深审）
//!
//! 立案（可构造的负载放大）：
//! 1. `find_stale_running`（`status = 'running'` + `started_at IS NULL OR <= cutoff`）
//!    被 `spawn_stale_run_reclaimer` 以 **300s** 周期全局调用；建表迁移
//!    `m20261101_000001_op_recording` 只给了 `(recording_id)` 索引 ⇒ 每轮全表扫描。
//! 2. `find_run_by_task`（`task_id = ?`，任务详情跨链取回放）无索引 ⇒ 每次任务详情全表扫。
//!
//! 该表每次回放追加一行且没有自动删除（回放历史是审计事实，不随日志保留期清），
//! 行数只增不减 ⇒ 无索引的代价随时间线性增长，最终与业务写入争 IO。
//!
//! 幂等：`CREATE INDEX IF NOT EXISTS`（`execute_index_ddl_ic` 已带探测式跳过 + SAVEPOINT）。

use sea_orm_migration::prelude::*;

use crate::IndexDdlExt;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261126_000001_op_recording_run_query_idx"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        // 组合顺序按选择度：status 先收敛到 running 子集，再按 started_at 范围切
        conn.execute_index_ddl_ic(
            "CREATE INDEX IF NOT EXISTS idx_op_recording_run_status_started \
             ON sys_op_recording_run (status, started_at)",
        )
        .await?;
        conn.execute_index_ddl_ic(
            "CREATE INDEX IF NOT EXISTS idx_op_recording_run_task \
             ON sys_op_recording_run (task_id)",
        )
        .await?;
        Ok(())
    }

    /// 逆操作：删索引（MySQL 的 DROP INDEX 需要 ON <table>，PG/SQLite 不需要；
    /// 与 `m20261125_000002_msg_send_log_send_time_idx` 同形状）。
    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for (name, table) in [
            (
                "idx_op_recording_run_status_started",
                "sys_op_recording_run",
            ),
            ("idx_op_recording_run_task", "sys_op_recording_run"),
        ] {
            let sql = match conn.get_database_backend() {
                sea_orm::DatabaseBackend::MySql => {
                    format!("DROP INDEX {name} ON {table}")
                }
                _ => format!("DROP INDEX IF EXISTS {name}"),
            };
            conn.execute_unprepared(&sql).await?;
        }
        Ok(())
    }
}
