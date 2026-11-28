// stepby-axum/migration/src/migrations/m20261129_000002_tenant_index_backfill.rs
//! 租户索引补齐：phase2 批量机制采集面之外的 15 张租户表补 `idx_<table>_tid`。
//!
//! ## 立案事实（b383 静态对账实测）
//!
//! 多租户读侧主路径是 `tenant_scope(...)` 产生的 `WHERE tenant_id = ?`。phase2
//! （m20260925_000001）给**当时存在**的 27 张表批量建了 `idx_<table>_tid`；
//! 此后新增的租户表逐表建索引时**没有沿用这条纪律**——b383 静态对账（全部 48 张
//! 含 `tenant_id` 的 entity 表 × 全部 migration 索引定义三种形态）实测 **16 张缺
//! tenant_id 索引**，其中 6 张连任何二级索引都没有（flow_definition / report_dashboard /
//! report_dataset / sys_audit_change / sys_recording_command / sys_report_board）。
//! 后果：这些表的租户列表查询随数据量增长退化为全表扫描；`sys_user`（认证核心表）
//! 的租户用户列表同样命中。
//!
//! ## 甄别与豁免
//!
//! - **豁免 `sys_tenant`**：平台自身表，`tenant_id` 恒为 0（行即租户），行数 = 租户数
//!   （个位/十位级），与 phase2 对 `sys_tenant` 的甄别一致。
//! - 其余 15 张全部补：`flow_definition` / `flow_demo_doc` / `report_dashboard` /
//!   `report_dataset` / `sys_audit_change` / `sys_flow_log` / `sys_flow_task` /
//!   `sys_oauth_client` / `sys_op_recording_run` / `sys_op_recording_step` /
//!   `sys_recording_command` / `sys_report_board` / `sys_scim_group` / `sys_user` /
//!   `sys_user_credential`。
//!   已有其它索引的表（如 sys_flow_task 的 assignee/status 组、sys_user_credential 的
//!   user_id）照补不误——业务索引是"按业务列查"，本索引是"按租户收敛"，两条路径并存。
//!
//! ## 防复发
//!
//! `integration_tests::tenant_index_guard`（b383）静态总锁：全部含 `tenant_id` 的
//! entity 表必须命中索引定义（phase2 TABLES 批量 ∪ 各 migration 显式定义 ∪ 豁免
//! `sys_tenant`），**无索引集合恰等于空**——新租户表进来要么带索引要么进豁免并写理由，
//! 逼作者决策而不是静默漏掉。
//!
//! 幂等：全部经 `execute_index_ddl_ic`（索引已存在即跳过，方言探测在唯一实现里）。
//! 表存在性：迁移链顺序保证（全部 15 张表的建表迁移都在本迁移之前），无需逐表探测。

use crate::IndexDdlExt;
use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261129_000002_tenant_index_backfill"
    }
}

/// 缺 `tenant_id` 索引的 15 张表（`sys_tenant` 豁免理由见文件头）。
const TABLES: &[&str] = &[
    "flow_definition",
    "flow_demo_doc",
    "report_dashboard",
    "report_dataset",
    "sys_audit_change",
    "sys_flow_log",
    "sys_flow_task",
    "sys_oauth_client",
    "sys_op_recording_run",
    "sys_op_recording_step",
    "sys_recording_command",
    "sys_report_board",
    "sys_scim_group",
    "sys_user",
    "sys_user_credential",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for table in TABLES {
            conn.execute_index_ddl_ic(&format!(
                "CREATE INDEX idx_{table}_tid ON {table} (tenant_id)"
            ))
            .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        let sqlite_or_pg = matches!(
            manager.get_database_backend(),
            sea_orm::DatabaseBackend::Sqlite | sea_orm::DatabaseBackend::Postgres
        );
        for table in TABLES {
            if sqlite_or_pg {
                conn.execute_unprepared(&format!("DROP INDEX IF EXISTS idx_{table}_tid"))
                    .await?;
            } else {
                conn.execute_unprepared(&format!("DROP INDEX idx_{table}_tid ON {table}"))
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// 对账脚本与迁移的 TABLES 必须同源：迁移清单里每张表都在"缺索引"实测清单里，
    /// 且不含豁免的 sys_tenant（防有人图省事整表抄 ALL 清单）。
    #[test]
    fn backfill_tables_match_audit_findings() {
        let mut sorted = super::TABLES.to_vec();
        sorted.sort_unstable();
        assert_eq!(
            sorted,
            [
                "flow_definition",
                "flow_demo_doc",
                "report_dashboard",
                "report_dataset",
                "sys_audit_change",
                "sys_flow_log",
                "sys_flow_task",
                "sys_oauth_client",
                "sys_op_recording_run",
                "sys_op_recording_step",
                "sys_recording_command",
                "sys_report_board",
                "sys_scim_group",
                "sys_user",
                "sys_user_credential",
            ],
            "补索引清单漂移——与 b383 静态对账实测不符，请复核 integration_tests::tenant_index_guard"
        );
        assert!(
            !sorted.contains(&"sys_tenant"),
            "sys_tenant 是豁免表（平台自身），不得出现在补索引清单"
        );
    }
}
