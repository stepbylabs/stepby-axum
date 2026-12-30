// stepby-axum/migration/src/migrations/m20261230_000002_mq_menu.rs
//! MQ 管理面菜单（b684 / 路线图 M5）：4220 页面 + 4221 重放按钮。
//!
//! 与 `m20261201_000002_recycle_menu` 同构：迁移与启动兜底
//! `initialize::menu::ensure_mq_menu` 共用 [`menu_seed_bodies`] 生成的 INSERT 体，
//! 两条建库路径（全新库 Migrator::up / 存量库启动兜底）不会漂移。
//!
//! 授权口径：`monitor:mq:` 属平台专属前缀（`PLATFORM_ONLY_PERM_PREFIXES`），
//! 本迁移**不向 role 2（common）发放任何授权**；超管（role 1）靠 `*:*:*` 可见。
//! 若存量库曾被误授，启动治理 `ensure_tenant_role_menu_governance` 会按前缀剔除。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::DatabaseBackend;

pub struct Migration;

/// 本模块占用的 menu_id（页面 + 重放按钮）。
pub const MENU_IDS: [i64; 2] = [4220, 4221];

/// 页面菜单 id。
pub const PAGE_MENU_ID: i64 = MENU_IDS[0];

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261230_000002_mq_menu"
    }
}

/// 两条菜单的 `INSERT` 体（形如 `sys_menu (…) VALUES (…)`，不含方言前缀/后缀）。
///
/// `now` 必须是方言安全的时间字面量/表达式（调用方传 `seed_now_expr()` / `flow_now(db)`）。
pub fn menu_seed_bodies(now: &str) -> [String; 2] {
    let cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, \
                route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, \
                create_by, create_time, remark, del_flag, i18n_key)";
    [
        format!(
            "{cols} VALUES (4220, 'MQ 监控', 2, 70, 'mq', 'monitor/mq/index', '', '', '1', '0', 'C', '0', '0', 'monitor:mq:list', 'monitor', 'admin', {now}, '可插拔 MQ outbox 监控与死信重放（b684，平台专属）', '0', 'menu.mq')"
        ),
        format!(
            "{cols} VALUES (4221, '死信重放', 4220, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'monitor:mq:replay', '#', 'admin', {now}, '人工重放 dead 状态 outbox 行（幂等 + 写闸 + 审计）', '0', NULL)"
        ),
    ]
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        let backend = manager.get_database_backend();
        let now = crate::seed_now_expr();
        let (prefix, suffix) = match backend {
            DatabaseBackend::Sqlite => ("INSERT OR IGNORE INTO ", ""),
            DatabaseBackend::Postgres => ("INSERT INTO ", " ON CONFLICT DO NOTHING"),
            _ => ("INSERT IGNORE INTO ", ""),
        };
        for body in menu_seed_bodies(&now) {
            conn.execute_unprepared(&format!("{prefix}{body}{suffix}"))
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for id in MENU_IDS {
            conn.execute_unprepared(&format!("DELETE FROM sys_role_menu WHERE menu_id = {id}"))
                .await?;
            conn.execute_unprepared(&format!("DELETE FROM sys_menu WHERE menu_id = {id}"))
                .await?;
        }
        Ok(())
    }
}
