// stepby-axum/migration/src/migrations/m20261125_000001_platform_only_iplocation.rs
//! 批 328：**`monitor:iplocation:` 纳入平台专属前缀**并按完整清单剔除。
//!
//! ## 为什么必须登记为"平台专属前缀"（真缺陷，非预防性改造）
//!
//! `/system/ipLocation/*` 这一组接口管理的是**服务器侧**的 IP 归属地库：
//!
//! - `GET /status` / `GET /config` 回 `mmdb_path`（服务器文件系统路径）与下载源配置；
//! - `PUT /config` 改下载源（MaxMind / P3TERX 镜像 / 自定义 URL）；
//! - `POST /update` 让**服务端**按上述源出网抓取并落盘；
//! - `POST /reload` / `reloadXdb` 热加载 mmdb 文件。
//!
//! 这是运维面能力，与已在册的 `monitor:cache:` / `monitor:health:` / `monitor:slowSql:`
//! 同类。漏登记的直接后果有两条：
//! 1. 租户管理员能读到服务器文件路径（信息泄露），
//! 2. 能把下载源指向内网地址并让**服务端**去取（SSRF 面）。
//!
//! ## 口径
//!
//! 与 `m20261026_000003` 同款**按完整前缀清单**剔除（不列"本批新增项"，避免漏剔）。
//! 清单必须与 `src/common/tenant.rs::PLATFORM_ONLY_PERM_PREFIXES` 逐项一致，
//! 由单测 `platform_only_prefixes_match_migration_lists` 编译期断言（`LATEST_SRC` 指向本迁移）。
//!
//! 本迁移**不做能力位感知**（迁移期无能力位上下文）——只保证"默认整面不下放"。
//! 删除天然幂等（重复执行 0 行）。
//!
//! 多租户与权限（全局铁律第一问）：剔除范围 ① `role_id = 2`（租户管理员模板源）
//! ② `tenant_id <> 0` 的存量租户自建角色；平台超管（`*:*:*`）不受影响，
//! 平台侧继续可用（能力全备，默认安全，不砍功能）。

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261125_000001_platform_only_iplocation"
    }
}

/// 与 `common::tenant::PLATFORM_ONLY_PERM_PREFIXES` **逐项一致**（15 项，含本批新增的
/// `monitor:iplocation:`）。迁移 crate 无法引用 `src` 常量，故显式列出并由单测锁双向一致。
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
