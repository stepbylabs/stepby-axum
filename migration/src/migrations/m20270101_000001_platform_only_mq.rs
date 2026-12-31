// stepby-axum/migration/src/migrations/m20270101_000001_platform_only_mq.rs
//! 批 684 补迁：**`monitor:mq:` 纳入平台专属前缀**并按完整清单剔除。
//!
//! ## 为什么会有这条补迁（b694 真机首跑暴露）
//!
//! b684 给 `PLATFORM_ONLY_PERM_PREFIXES` 加了 `monitor:mq:`（MQ outbox 管理面是平台
//! 运维基础设施），但没有按本仓约定**新开一条携带完整清单的迁移**并推进
//! `src/common/tenant.rs` 的 `LATEST_SRC`。后果是：
//! 1. 单测 `platform_only_prefixes_match_migration_lists` 在 CI 上直接红；
//! 2. 更实质的是——**走迁移建库的部署**不会把 `monitor:mq:*` 菜单从
//!    `role_id = 2`（新建租户管理员模板）和存量租户角色上剔掉 ⇒ 租户可见菜单、
//!    点开恒 403（本仓明令禁止的"假入口"）。
//!
//! ## 口径
//!
//! 与 `m20261205_000001_platform_only_upload_config` 同款**按完整前缀清单**剔除
//! （不列"本批新增项"，避免漏剔）。清单必须与
//! `src/common/tenant.rs::PLATFORM_ONLY_PERM_PREFIXES` 逐项一致（19 项），由单测
//! `platform_only_prefixes_match_migration_lists` 编译期断言（`LATEST_SRC` 指向本迁移）。
//!
//! 本迁移**不做能力位感知**（迁移期无能力位上下文）——只保证"默认整面不下放"。
//! 删除天然幂等（重复执行 0 行）。
//!
//! 多租户与权限（全局铁律第一问）：剔除范围 ① `role_id = 2`（租户管理员模板源）
//! ② `tenant_id <> 0` 的存量租户自建角色；平台超管（`*:*:*`）不受影响，
//! 平台侧继续可用（能力全备，默认安全，不砍功能——MQ 管理面本身仍然存在，
//! 只是不再向租户面发放一个必然 403 的入口）。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20270101_000001_platform_only_mq"
    }
}

/// 与 `common::tenant::PLATFORM_ONLY_PERM_PREFIXES` **逐项一致**（19 项）。
/// 迁移 crate 无法引用 `src` 常量，故显式列出并由单测锁双向一致。
const PLATFORM_ONLY_PERM_PREFIXES: &[&str] = &[
    "system:tenant:domain:",
    "system:tenantMenu:",
    "tool:gen:",
    "tool:httpDebug:",
    "monitor:cache:",
    "monitor:log:",
    "monitor:slowSql:",
    "monitor:health:",
    "monitor:operlogArchive:",
    "monitor:alert:",
    "monitor:mq:",
    "monitor:iplocation:",
    "system:backup:",
    "system:rateLimit:",
    "system:aiConfig:",
    "system:uploadConfig:",
    "system:webhook:event:",
    "system:webhook:test-send",
    "system:menu:",
];

/// 构造 `perms LIKE '<prefix>%' OR ...` 的条件片段（前缀均来自本文件常量，无注入面）
fn perms_like_clause() -> String {
    PLATFORM_ONLY_PERM_PREFIXES
        .iter()
        .map(|p| format!("perms LIKE '{p}%'"))
        .collect::<Vec<_>>()
        .join(" OR ")
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        let clause = perms_like_clause();

        // ① 平台普通角色（role_id=2，新建租户管理员的菜单模板源）剔除
        conn.execute_unprepared(&format!(
            "DELETE FROM sys_role_menu WHERE role_id = 2 AND menu_id IN \
             (SELECT menu_id FROM sys_menu WHERE del_flag = '0' AND ({clause}))"
        ))
        .await?;

        // ② 存量租户自建角色剔除（按角色归属租户判定，不依赖 role_id 白名单）
        conn.execute_unprepared(&format!(
            "DELETE FROM sys_role_menu WHERE menu_id IN \
             (SELECT menu_id FROM sys_menu WHERE del_flag = '0' AND ({clause})) \
             AND role_id IN (SELECT role_id FROM sys_role WHERE tenant_id <> 0)"
        ))
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 回滚 = 恢复"平台普通角色默认持有"的语义（仅重插 sys_menu 中仍存在的菜单项；
        // 租户角色侧不回插——租户角色本不应持有平台面菜单）
        let conn = manager.get_connection();
        let clause = perms_like_clause();
        conn.execute_unprepared(&format!(
            "INSERT INTO sys_role_menu (role_id, menu_id) \
             SELECT 2, menu_id FROM sys_menu WHERE del_flag = '0' AND ({clause}) \
               AND menu_id NOT IN (SELECT menu_id FROM sys_role_menu WHERE role_id = 2)"
        ))
        .await?;
        Ok(())
    }
}
