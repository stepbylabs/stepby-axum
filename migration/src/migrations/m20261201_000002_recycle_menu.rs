// stepby-axum/migration/src/migrations/m20261201_000002_recycle_menu.rs
//! 回收站页面菜单（b433）：4210 页面 + 4211/4212 按钮。
//!
//! ## 为什么需要这条迁移（而不是只靠启动兜底）
//!
//! 本仓有两条建库路径，**必须都拿到菜单**：
//!
//! 1. 全新库 / 测试隔离库：`Migrator::up` 逐条执行迁移 —— 这条路径**不跑**
//!    `initialize::run` 的全部菜单兜底（集成测试的 `build_isolated_state` 只跑
//!    `Migrator::up` + 少数 `ensure_*`）。b433 首次实现只写了启动兜底，结果
//!    `menu_perm_contract::test_backend_required_perms_covered_by_menu` 当场红：
//!    `system:recycle:list/restore/purge` 三个键在 `sys_menu.perms` 里不存在 ⇒
//!    这三项能力**无法被任何角色授予**（超管靠 `*:*:*` 侥幸可用，普通角色永远 403）。
//! 2. 存量库：启动不跑 `Migrator::up`，由 `initialize::menu::ensure_recycle_menu` 兜底。
//!
//! 两处共用 [`crate::migrations::m20261201_000002_recycle_menu::menu_seed_bodies`] 生成 INSERT 体（方言前缀各自由本侧与 `flow_insert`
//! 负责），因此**漂移物理不可能**——`sql` 文本只在这一处定义，与 b430
//! `backfill_statements()` 的手法同源。
//!
//! ## 授权口径
//!
//! 本迁移**不发放**任何 `sys_role_menu`：`common`（role 2）只该拿只读的
//! `system:recycle:list`，那条授权由启动兜底走 `governance::common_role_grant_select_body`
//! （DB 侧套策略子句，禁止裸 `VALUES (2, id)`）——迁移 crate 拿不到 governance 模块，
//! 在这里手写一份裸 INSERT 正是 AGENTS 铁律 2 明令禁止的形状。
//!
//! `down()` 删除这三条菜单（含可能存在的 role_menu 关联），语句逐条按 menu_id 收敛。

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::DatabaseBackend;

pub struct Migration;

/// 本模块占用的 menu_id（页面 + 两个按钮）。与 `initialize/menu.rs` 的占用检查同源。
pub const MENU_IDS: [i64; 3] = [4210, 4211, 4212];

/// 页面菜单 id（授权只发这一个）。
pub const PAGE_MENU_ID: i64 = MENU_IDS[0];

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261201_000002_recycle_menu"
    }
}

/// 三条菜单的 `INSERT` 体（形如 `sys_menu (…) VALUES (…)`，**不含方言前缀/后缀**）。
///
/// 调用方各自补幂等外壳：
/// - 迁移：`INSERT OR IGNORE` (SQLite) / `INSERT IGNORE` (MySQL) / `INSERT … ON CONFLICT DO NOTHING` (PG)；
/// - 启动兜底：`initialize::flow::flow_insert`（同一套外壳）。
///
/// `now` 必须是方言安全的时间**字面量/表达式**（迁移侧传 `seed_now_expr()`），
/// 不接受 `None`——菜单的 `create_time` 为空会让列表按时间排序时飘到最前。
pub fn menu_seed_bodies(now: &str) -> [String; 3] {
    let cols = "sys_menu (menu_id, menu_name, parent_id, order_num, path, component, query, \
                route_name, is_frame, is_cache, menu_type, visible, status, perms, icon, \
                create_by, create_time, remark, del_flag, i18n_key)";
    [
        format!(
            "{cols} VALUES (4210, '回收站', 1, 19, 'recycle', 'system/recycle/index', '', '', '1', '0', 'C', '0', '0', 'system:recycle:list', 'history', 'admin', {now}, '软删数据恢复与彻底删除（b433）', '0', 'menu.recycle')"
        ),
        format!(
            "{cols} VALUES (4211, '恢复', 4210, 1, '', '', '', '', '1', '0', 'F', '0', '0', 'system:recycle:restore', '#', 'admin', {now}, '把软删记录恢复到在用集（唯一键冲突/上级未恢复时逐条说明原因）', '0', NULL)"
        ),
        format!(
            "{cols} VALUES (4212, '彻底删除', 4210, 2, '', '', '', '', '1', '0', 'F', '0', '0', 'system:recycle:purge', '#', 'admin', {now}, '物理删除软删行，不可恢复', '0', NULL)"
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
            // 先删关联再删菜单：`sys_role_menu` 未必有级联外键（各方言不一致），
            // 留下孤儿关联会让"菜单已删但角色仍持有该 perm 的授权行"长期存在。
            conn.execute_unprepared(&format!("DELETE FROM sys_role_menu WHERE menu_id = {id}"))
                .await?;
            conn.execute_unprepared(&format!("DELETE FROM sys_menu WHERE menu_id = {id}"))
                .await?;
        }
        Ok(())
    }
}
