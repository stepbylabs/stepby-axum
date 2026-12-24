// stepby-axum/migration/src/migrations/m20260717_000001_add_indexes.rs
//! 第三次迁移：补充高频查询字段索引
//!
//! 新增索引：
//! 1. sys_oper_log.oper_name — 按操作人筛选审计日志（高频）
//! 2. sys_oper_log.oper_ip  — 按 IP 筛选审计日志
//! 3. sys_logininfor.ipaddr — 按 IP 筛选登录日志
//!
//! 修复 DB-07/DB-08：原迁移遗漏这些高频查询字段的索引。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20260717_000001_add_indexes"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // sys_oper_log: 按操作人筛选（高频查询）
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_sys_oper_log_oper_name")
                    .table(Alias::new("sys_oper_log"))
                    .col(Alias::new("oper_name"))
                    .to_owned(),
            )
            .await?;

        // sys_oper_log: 按 IP 筛选（安全审计场景）
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_sys_oper_log_oper_ip")
                    .table(Alias::new("sys_oper_log"))
                    .col(Alias::new("oper_ip"))
                    .to_owned(),
            )
            .await?;

        // sys_logininfor: 按 IP 筛选（安全审计场景）
        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_sys_logininfor_ipaddr")
                    .table(Alias::new("sys_logininfor"))
                    .col(Alias::new("ipaddr"))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // b669 同类收口：down 删除索引走跨迁移唯一幂等实现 `drop_index_idempotent`
        // （原 `manager.drop_index` 在索引已被更晚迁移删除/缺失时会让整条回滚链中断）。
        let conn = manager.get_connection();
        for (idx_name, table) in [
            ("idx_sys_oper_log_oper_name", "sys_oper_log"),
            ("idx_sys_oper_log_oper_ip", "sys_oper_log"),
            ("idx_sys_logininfor_ipaddr", "sys_logininfor"),
        ] {
            crate::drop_index_idempotent(conn, table, idx_name).await?;
        }
        Ok(())
    }
}
