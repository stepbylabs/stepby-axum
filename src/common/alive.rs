// stepby-axum/src/common/alive.rs
//! 「存活行」判据的**单一事实源**（b326 A 组，承接 b318 SQL-NULL-1 的权威口径）。
//!
//! # 立案
//!
//! `sys_user.del_flag` / `sys_role.del_flag` 都是 `Option<String>`（migration
//! `.char().default("0")` 无 `NOT NULL`）。SQL 三值逻辑下 `del_flag <> '2'` 对 NULL
//! 求值为 NULL（**不匹配**），于是存量 `del_flag IS NULL` 的存活用户被整类漏掉。
//! 仓内权威口径（b318 台账 `docs/optimization/quality-batch-318-2026-11-24.md`
//! §2 SQL-NULL-1）明确为：`IS NULL OR <> '2'` 才算存活，对照
//! `scim_group_service.rs` 的内存判定 `as_deref() != Some("2")` 与
//! `sys_audit_change_service.rs` 的裸 SQL。b318 只收口了 dashboard 6 处，
//! **明确留下 sys_user 读点未收口**——本模块就是那一步收口。
//!
//! # 为什么 ORM 与裸 SQL 必须由同一个宏派生
//!
//! 同一条判据在本仓有两种形态：sea-orm 谓词（`Condition`）与 SCIM/审计的裸 SQL
//! 文本。历史上两者各写一份 `'2'` 与 `IS NULL`：dashboard 先漏 NULL，SCIM
//! `list_users` 又漏了一次（`get_user` 的内存判定却把 NULL 当存活 ⇒ list/get
//! 自相矛盾，IdP 据此把 NULL 用户判为已删除并触发不可逆 deprovisioning）。
//! 这里用 `define_del_flag_alive!` 把删除值写成**唯一字面量**，由它同时派生
//! 裸 SQL 常量与 ORM 构造器，结构上不再允许出现第三版判据。
//!
//! # 使用纪律
//!
//! - ORM 侧：`filter(crate::common::alive::user_alive_condition())` /
//!   `role_alive_condition()`；不得再写 `DelFlag.eq("0")`（那是"仅已标记在册"，
//!   不是"存活"）或裸 `DelFlag.ne("2")`。
//! - 裸 SQL 侧：`WHERE {USER_ALIVE_SQL}`；不得再手写
//!   `del_flag <> '2'` 或 `(del_flag IS NULL OR del_flag <> '2')`。
//! - 内存侧（如 `get_user` 的 `as_deref() != Some("2")`）语义已与此处一致，
//!   但它是 `Option` 上的比较，不构成第四版 SQL 判据。

use sea_orm::{ColumnTrait, Condition};

/// 把删除标记值定义成**唯一字面量**，并由此派生 SQL 常量与 ORM 构造器。
///
/// `concat!` 只接收字面量，所以用宏而非 `const` 参数：这样 SQL 文本里的 `'2'`
/// 与 `.ne(..)` 里的 `"2"` 是同一个 `$deleted` token，改一处就两处同步。
macro_rules! define_del_flag_alive {
    ($deleted:literal) => {
        /// 软删标记的唯一取值：`'2'` = 已删除；NULL 与其它值均为存活。
        pub const DEL_FLAG_DELETED: &str = $deleted;

        /// NULL-safe 裸 SQL 片段：`(del_flag IS NULL OR del_flag <> '2')`。
        ///
        /// 自带括号，可直接拼进 `WHERE {USER_ALIVE_SQL} AND ...`。与
        /// [`del_flag_alive_condition`] 同源（同一个 `$deleted` + 同一个双分支
        /// 结构），SCIM 的 COUNT/LIST 必须用它，不得另写一份。
        pub const USER_ALIVE_SQL: &str =
            concat!("(del_flag IS NULL OR del_flag <> '", $deleted, "')");

        /// ORM 形态的存活谓词：任意可空的 `del_flag` 列 →
        /// `del_flag <> '2' OR del_flag IS NULL`。
        ///
        /// 用 `Condition::any()`（OR）而不是 `and()`（AND）：`col.ne(..)` 对 NULL
        /// 求值为 NULL，只有并上 `is_null()` 才能把 NULL 行纳入。
        pub fn del_flag_alive_condition<C: ColumnTrait>(col: C) -> Condition {
            Condition::any().add(col.ne($deleted)).add(col.is_null())
        }
    };
}
define_del_flag_alive!("2");

/// `sys_user` 存活谓词（具名包装：调用点只读方法名即可自解释业务语义）。
pub fn user_alive_condition() -> Condition {
    del_flag_alive_condition(crate::entity::sys_user::Column::DelFlag)
}

/// `sys_role` 存活谓词（dashboard 的 TotalRoles / ActiveRoles 等共用）。
pub fn role_alive_condition() -> Condition {
    del_flag_alive_condition(crate::entity::sys_role::Column::DelFlag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{DatabaseBackend, EntityTrait, QueryFilter, QueryTrait};

    /// 两形态对账：ORM 渲染出的 SQL 与裸 SQL 常量必须表达**同一条**谓词
    /// （同时含 `IS NULL` 与删除值排除）。
    ///
    /// 反例夹具（裸 `.ne("2")` 无 `IS NULL`）证明判据可证伪，不是恒真绿。
    #[test]
    fn sql_fragment_and_orm_condition_are_the_same_predicate() {
        let orm = QueryTrait::build(
            &crate::entity::sys_user::Entity::find().filter(user_alive_condition()),
            DatabaseBackend::Sqlite,
        )
        .to_string();
        for (name, sql) in [("orm", orm.as_str()), ("raw", USER_ALIVE_SQL)] {
            assert!(
                sql.contains("IS NULL"),
                "{name} 判据缺 IS NULL 分支，NULL del_flag 存活行会被漏：{sql}"
            );
            assert!(
                sql.contains(DEL_FLAG_DELETED) && sql.contains("<>"),
                "{name} 判据丢了删除值排除：{sql}"
            );
        }
        let bare = QueryTrait::build(
            &crate::entity::sys_user::Entity::find()
                .filter(crate::entity::sys_user::Column::DelFlag.ne(DEL_FLAG_DELETED)),
            DatabaseBackend::Sqlite,
        )
        .to_string();
        assert!(
            !bare.contains("IS NULL"),
            "反例夹具失效：裸 .ne 竟含 IS NULL，本测测不出缺陷：{bare}"
        );
    }

    /// 生产视图（截到 `#[cfg(test)]` 之前）：三个接入面都不得再留旧判据副本。
    ///
    /// - sys_user Repository 8 处 `DelFlag.eq("0")` → 全改走 `user_alive_condition()`；
    /// - SCIM `list_users` 裸 `del_flag <> '2'` → 改走 `USER_ALIVE_SQL`；
    /// - dashboard 私有 helper → 提升为本模块共享构造器，本文件内零裸 `.ne("2")`。
    #[test]
    fn all_read_sites_route_through_the_shared_predicate() {
        /// 与 dashboard 形状锁同口径：`Comments::Blank` 保行号但把注释置空——
        /// 否则立案注释里引用的旧判据字面串（如 `del_flag <> '2'`）会被自己抓到。
        fn production_view(path: &str) -> String {
            crate::common::prod_scan::prod_file(path, &crate::common::prod_scan::Scan::default())
                .text()
        }

        let users = production_view("src/repository/sys_user.rs");
        assert_eq!(
            users.matches("DelFlag.eq(\"0\")").count(),
            0,
            "sys_user Repository 不得再用 eq(\"0\") 作存活判据（NULL 存活用户会被漏）"
        );
        assert!(
            users.matches("user_alive_condition()").count() >= 8,
            "sys_user 的存活读点必须全接共享构造器（原本 8 处 eq(\"0\")）"
        );

        let scim = production_view("src/service/scim_service.rs");
        assert_eq!(
            scim.matches("del_flag <> '2'").count(),
            0,
            "SCIM 裸 SQL 不得再手写 del_flag <>'2'（NULL 行漏出 totalResults）"
        );
        assert!(
            scim.contains("USER_ALIVE_SQL"),
            "SCIM list_users 必须拼共享裸 SQL 常量"
        );

        let dashboard = production_view("src/service/dashboard_service.rs");
        assert_eq!(
            dashboard.matches("DelFlag.ne(\"2\")").count(),
            0,
            "dashboard 私有 helper 已提升，本文件不得再留裸 ne 判据"
        );
        // b368：用户的 4 处读点分两种形态——ORM 用 `user_alive_condition()`，
        // 日分桶那处只能写裸 SQL（`GROUP BY` 需要方言表达式）用 `USER_ALIVE_SQL`，
        // 两者由同一个 `$deleted` 字面量派生，仍是单源。**按合计判**而不是分别写死条数：
        // 精确条数由 dashboard_service 自己的锁钉（那里能同时盯住"新增读点必须选共享判据"），
        // 这里只负责"没有第二套判据"，两把锁各管一个维度、不重复维护同一组数字。
        let user_sites = dashboard.matches("user_alive_condition()").count()
            + dashboard.matches("USER_ALIVE_SQL").count();
        assert!(
            user_sites >= 4 && dashboard.matches("role_alive_condition()").count() >= 2,
            "dashboard 的 6 处读点必须全接共享判据（ORM 构造器或共享裸 SQL 常量，两种形态同源）"
        );
    }
}
