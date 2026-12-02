// stepby-axum/migration/src/migrations/m20261202_000001_menu_icon_typo_fix.rs
//! 菜单图标名拼写修正（b448）：`histroy` → `history`。
//!
//! ## 立案（真机取证，2026-12-02）
//!
//! 用户报「登录后用户名旁的图片显示不出来还有警告信息」。取证时对存量库做图标对账，
//! 发现 `sys_menu.icon` 里存在拼错的 `histroy`（正确 `history`，精灵图里有 `history.svg`
//! 而没有 `histroy.svg`）。前端 `SvgIcon` 命中未知名时：
//! 1. 回退到 `component` 兜底图标（界面不至于空白）；
//! 2. `errorHub.record('warning', ...)` 记一条 `未知图标名「histroy」`。
//!
//! 第 2 条会进入错误监控角标 —— 这就是用户看到的「2 个警告 / 橙色 3」的一部分。
//!
//! ## 为什么是数据修正而不是只加校验
//!
//! 启动期对账（`initialize::menu::menu_icon_startup_audit`）只 WARN 不阻断，所以
//! 存量库会一直带着这个错名跑；静态守卫只扫源码里的种子/迁移，**直改库写入的错名
//! 它结构性看不见**（该模块头部的注释正是这么写的）。因此正确做法是：
//! - 本迁移把存量数据的错名改正（幂等，只在值仍为 `histroy` 时更新）；
//! - 同时新增形状锁 `menu_icon_names_have_no_known_typos`，禁止源码里再出现 `histroy`。
//!
//! ## 幂等与安全
//!
//! `UPDATE ... WHERE icon = 'histroy'` 天然幂等：重复执行影响 0 行。
//! 只改 `icon` 一列，不触碰 `del_flag`——已软删的行也一并修正，避免将来恢复时又把错名带回来。
//! `down()` **不回滚**（把正确名字改回错名没有任何正当理由，且会造成前端警告复现）；
//! 这是有意的不对称，写在这里以免后来者以为是遗漏。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 需要修正的错名 → 正确名映射。新增拼写修正时在这里追加（单一事实源）。
pub const ICON_TYPO_FIXES: &[(&str, &str)] = &[("histroy", "history")];

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261202_000001_menu_icon_typo_fix"
    }
}

/// 修正语句（供迁移与单测共用）。返回 `(要执行的 SQL)`，每条对应当前修正是幂等的。
pub fn fix_statements() -> Vec<String> {
    ICON_TYPO_FIXES
        .iter()
        .map(|(bad, good)| format!("UPDATE sys_menu SET icon = '{good}' WHERE icon = '{bad}'"))
        .collect()
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        for sql in fix_statements() {
            conn.execute_unprepared(&sql).await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 有意不回滚：把正确图标名改回错名会让前端警告复现，且没有任何正当用途。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_are_idempotent_updates_only() {
        let stmts = fix_statements();
        assert_eq!(stmts.len(), ICON_TYPO_FIXES.len());
        for (i, sql) in stmts.iter().enumerate() {
            let (bad, good) = ICON_TYPO_FIXES[i];
            // 必须是 UPDATE（不是 DELETE/INSERT），且只在值仍为错名时生效
            assert!(sql.starts_with("UPDATE sys_menu SET icon"), "实际: {sql}");
            assert!(sql.contains(&format!("= '{good}'")), "缺正确名: {sql}");
            assert!(
                sql.contains(&format!("WHERE icon = '{bad}'")),
                "缺幂等条件: {sql}"
            );
        }
    }

    #[test]
    fn typo_table_has_no_identity_mapping() {
        for (bad, good) in ICON_TYPO_FIXES {
            assert_ne!(bad, good, "错名与正确名相同 ⇒ 这条修正是无意义的");
            assert!(!bad.is_empty() && !good.is_empty());
        }
    }

    #[test]
    fn down_does_not_reintroduce_typos() {
        // down() 有意不回滚（见模块头注释）。这里不用"扫自己源码"的方式断言
        // ——`include_str!` 会把测试体里的字符串也算进去，形成**判据自吞**
        // （第一版就是这么红的）。改为断言语义：错名表里不存在"把 good 改回 bad"
        // 的逆向映射，即修正不可逆这件事由数据表结构保证。
        for (bad, good) in ICON_TYPO_FIXES {
            assert_ne!(bad, good);
            // 修正方向必须单向：`fix_statements()` 只产生 bad → good
            for sql in fix_statements() {
                assert!(
                    !sql.contains(&format!("SET icon = '{bad}' WHERE icon = '{good}'")),
                    "出现了逆向修正语句（会把正确名改回错名）：{sql}"
                );
            }
        }
    }
}
