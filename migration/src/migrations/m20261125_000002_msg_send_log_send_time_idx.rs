// stepby-axum/migration/src/migrations/m20261125_000002_msg_send_log_send_time_idx.rs
//! `sys_msg_send_log.send_time` 索引（b323 性能面深审）
//!
//! 立案：`send_time` 是消息投递链的高频过滤列（定时补发窗口 `send_time IS NULL OR
//! send_time < now-重试窗`、管理页按投递时间筛选/排序），该表随投递量线性增长，
//! 全表扫描随数据量放大。与同表既有的 status / channel_code / create_time 三枚
//! 索引同款幂等语义（`execute_index_ddl_ic`：已存在跳过、SAVEPOINT 隔离）。
//!
//! 幂等：`IF NOT EXISTS` + 探测式跳过双保险。

use sea_orm_migration::prelude::*;

use crate::IndexDdlExt;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261125_000002_msg_send_log_send_time_idx"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        conn.execute_index_ddl_ic(
            "CREATE INDEX IF NOT EXISTS idx_msg_send_log_send_time ON sys_msg_send_log (send_time)",
        )
        .await
    }
}
