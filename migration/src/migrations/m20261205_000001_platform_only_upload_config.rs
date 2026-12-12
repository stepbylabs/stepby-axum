// stepby-axum/migration/src/migrations/m20261205_000001_platform_only_upload_config.rs
//! 批 478：**`system:uploadConfig:` 纳入平台专属前缀**并按完整清单剔除。
//!
//! ## 为什么必须登记为"平台专属前缀"（真缺陷，非预防性改造）
//!
//! OSS 存储配置（菜单 4103）的三个端点——`GET`/`PUT /system/uploadConfig`、
//! `POST /system/uploadConfig/test`、`POST /system/uploadConfig/switchBackend`——
//! 在 handler 内都有 `ensure_platform`（`tenant_id == 0` 才放行），
//! 语义上早就是平台专属能力（与 4102 的 `system:aiConfig:` 同形）。
//!
//! 但 `PLATFORM_ONLY_PERM_PREFIXES` 原先没有 `system:uploadConfig:`，于是：
//! 1. `is_grantable_perm` 判该 perms **可授予** ⇒ 租户管理员能把它授给自己的角色；
//! 2. `prune_unassignable_menus` 不剪除该菜单 ⇒ `getRouters` 里看得见"OSS 存储配置"；
//! 3. 点进去请求恒 403（handler 门控）。
//!
//! 净效果正是本仓明令禁止的"**菜单可见但请求 403**"假入口。同一批的 4102 早在册，
//! 4103 是漏登记——不是新设计，是补齐既有判据的覆盖面。
//!
//! ## 口径
//!
//! 与 `m20261125_000001` 同款**按完整前缀清单**剔除（不列"本批新增项"，避免漏剔）。
//! 清单必须与 `src/common/tenant.rs::PLATFORM_ONLY_PERM_PREFIXES` 逐项一致，
//! 由单测 `platform_only_prefixes_match_migration_lists` 编译期断言（`LATEST_SRC` 指向本迁移）。
//!
//! 本迁移**不做能力位感知**（迁移期无能力位上下文）——只保证"默认整面不下放"。
//! 删除天然幂等（重复执行 0 行）。
//!
//! 多租户与权限（全局铁律第一问）：剔除范围 ① `role_id = 2`（租户管理员模板源）
//! ② `tenant_id <> 0` 的存量租户自建角色；平台超管（`*:*:*`）不受影响，
//! 平台侧继续可用（能力全备，默认安全，不砍功能——OSS 配置本身仍然存在，
//! 只是不再向租户面发放一个必然 403 的入口）。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261205_000001_platform_only_upload_config"
    }
}

/// 与 `common::tenant::PLATFORM_ONLY_PERM_PREFIXES` **逐项一致**（18 项，含本批新增的
/// `system:uploadConfig:` 与 `system:webhook:event:` / `system:webhook:test-send`）。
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
    "system:backup:",
    "system:rateLimit:",
    "system:aiConfig:",
    "system:uploadConfig:",
    "system:webhook:event:",
    "system:webhook:test-send",
    "system:menu:",
    "monitor:iplocation:",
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
