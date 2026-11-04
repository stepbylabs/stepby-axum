// stepby-axum/migration/src/migrations/m20260925_000005_tenant_unique_scope.rs
//! 多租户 Phase 3.5g：剩余唯一域租户化（flow_task 业务唯一、scim_group external_id）。
//!
//! 承接 `m20260925_000004_tenant_saas_governance`（该迁移租户化了 role/user-scim/
//! config/dict_type 四项唯一域），本迁移补齐审计 R5 报告剩余的两项**非平台全局语义**唯一域：
//!
//!   1. `sys_flow_task`：旧 `uk_flow_task_biz (biz_type, biz_id, round_no, node_seq,
//!      assignee_id)` → 新 `uk_flow_task_tenant_biz (tenant_id, biz_type, biz_id,
//!      round_no, node_seq, assignee_id)`。原因：不同租户可能使用相同的 biz_type/biz_id
//!      业务键，旧索引会导致跨租户业务键互相顶撞（第二个租户建单失败）。
//!   2. `sys_scim_group`：旧 `uk_scim_group_external_id (external_id)` → 新
//!      `uk_scim_group_tenant_external (tenant_id, external_id)`。原因：externalId 是
//!      **每个 IdP（每租户）内部**的唯一键，全局唯一会阻止不同租户使用相同 IdP 标识。
//!
//! **不包含** `sys_tenant.tenant_code` / `sys_tenant_domain.domain`：二者是平台全局语义
//! （租户短码、域名在全平台范围内必须唯一），保持单列唯一索引，属正确设计。
//!
//! 幂等：删索引与建索引都走跨迁移唯一实现 [`crate::drop_index_idempotent`] /
//! [`crate::create_unique_index_tolerant`]（此前本文件与 `_000004` 各带一份逐字副本，
//! 副本用 `COUNT(*)…unwrap_or(0)` 判存在 ⇒ 探测失败被折成「索引不存在」⇒ 跳过删除 ⇒
//! 旧单列全局唯一原样留着而迁移记账成功，见 b155 项 3）。**唯一索引创建失败只告警
//! 不阻断**（存量数据可能存在同租户重复键，属数据问题，不应阻断启动/迁移）。
//!
//! 本迁移与 `src/initialize/mod.rs::ensure_tenant_unique_scope` 为**双写**关系
//! （存量库启动不跑 `Migrator::up`，由 AppInitializer 幂等兜底）——修改时必须两处同步。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 本迁移在共享 DDL 工具留痕里的身份（`migration::create_unique_index_tolerant` 的 label）。
const LABEL: &str = "m20260925_000005";

/// 待租户化的唯一域：(表, 旧单列唯一索引, 旧索引列, 新复合唯一索引, 复合列)
const UNIQUE_SCOPES: &[(&str, &str, &str, &str, &str)] = &[
    (
        "sys_flow_task",
        "uk_flow_task_biz",
        "biz_type, biz_id, round_no, node_seq, assignee_id",
        "uk_flow_task_tenant_biz",
        "tenant_id, biz_type, biz_id, round_no, node_seq, assignee_id",
    ),
    (
        "sys_scim_group",
        "uk_scim_group_external_id",
        "external_id",
        "uk_scim_group_tenant_external",
        "tenant_id, external_id",
    ),
];

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20260925_000005_tenant_unique_scope"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for (table, old_index, _old_cols, new_index, new_cols) in UNIQUE_SCOPES {
            crate::drop_index_idempotent(conn, table, old_index).await?;
            crate::create_unique_index_tolerant(conn, LABEL, table, new_index, new_cols).await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for (table, old_index, old_cols, new_index, _new_cols) in UNIQUE_SCOPES {
            crate::drop_index_idempotent(conn, table, new_index).await?;
            crate::create_unique_index_tolerant(conn, LABEL, table, old_index, old_cols).await?;
        }
        Ok(())
    }
}
