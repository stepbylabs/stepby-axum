// stepby-axum/src/common/soft_delete_time.rs
//! 软删「删除时刻」的**唯一写入物**（b456）。
//!
//! # 立案（真机取证，2026-12-03）
//!
//! 回收站（b433）用 `COALESCE(update_time, create_time)` 当"删除时刻"，自动清理（b434）
//! 用同一个表达式决定"哪些行已经过了保留期、可以物理删除"。**但整条软删写入链从不写
//! `update_time`**。真机取证（当时运行库 `data/stepby.db`）：
//!
//! ```text
//! 回收站列表显示的删除时间                      2026-09-30 / 2026-10-19 / 2026-12-02 09:35
//! 直查 sys_dict_data.update_time               47/49 行为 NULL，另 2 行是**编辑**时刻
//! 审计表 sys_audit_change 的 DELETE operated_at  全部是 2026-12-02 17:30:23
//! ```
//!
//! 也就是说：**这 49 条字典数据是同一秒删的**，界面却把它们摊在两个月里，
//! 而自动清理会拿"两个月前"当依据。开关一旦打到 `on`（保留 30 天），
//! 上一秒刚删的行在这一轮就会被物理删除——**回收站承诺的保留期完全失效**。
//! 真机量化：当时库里 53 条软删行**全部**被判为"已过期"，一轮清理全清。
//!
//! 更直接的取证：新建岗位 → 删除 → 直查库，`update_time` 仍是**创建时刻**：
//!
//! ```text
//! create  sys_post(1108): create_time=22:39:20.83, update_time=22:39:20.83
//! delete  sys_post(1108): del_flag='2', post_code='b456probe_deleted_1108',
//!                         update_time=22:39:20.83   ← 一个字节都没动
//! ```
//!
//! # 为什么是缺陷而不是口味问题
//!
//! 三个面必须给出同一个答案，而三个面各不相同：
//!
//! | 面 | 读的是 | 真机上给出 |
//! |---|---|---|
//! | 回收站列表 | `COALESCE(update_time, create_time)` | 创建/编辑时刻（摊在两个月） |
//! | 到期自动清理 | 同一表达式 | 同上 ⇒ **立刻删** |
//! | 审计留痕 | `sys_audit_change.operated_at` | 真实删除时刻（同一秒） |
//!
//! 三方中只有审计是对的，因为它**另有一次独立写入**。这正说明"删除时刻"在本仓
//! 从来没有被当成一个需要落库的事实——它是被"推断"出来的。
//!
//! # 修法：写侧补写 + 读侧收窄 + 存量回填
//!
//! 1. **写侧**：本模块的 [`deleted_at_expr`] 是所有软删写入点唯一允许的
//!    `update_time` 表达式（`now_naive()` 的单点出口，与 `common::datetime` 同源）。
//! 2. **读侧**：`DELETED_AT_EXPR` 改为**只认 `update_time`**，不再回退 `create_time`。
//!    回退是个陷阱：`create_time` 是"这行什么时候被创建的"，与"什么时候被删的"
//!    没有任何关系，可用性上它还**几乎恒有值** ⇒ 回退分支永远命中，
//!    `update_time IS NULL` 这条真信号被彻底掩盖。
//!    收窄后"没有删除时刻"的行如实变成 `deleted_at = null`（前端显示 `-`），
//!    并且**永不自动删除**（`NULL < cutoff` 求值为 NULL ⇒ 不匹配）。
//! 3. **存量**：迁移 `m20261203_000002_soft_delete_time_backfill` 从审计表回填
//!    （`sys_audit_change` 的 DELETE 记录是唯一可信的删除时刻来源），回填不到的行
//!    保持 NULL 并**不参与自动清理**——宁可留僵尸行，不可误删（与 b434 同向）。
//!
//! # 为什么"回退 create_time"当初看起来是对的
//!
//! b434 写这段时的顾虑是"经迁移/手工改库留下的历史软删行可能只有 create_time"。
//! 这个顾虑真实存在，但**结论反了**：那些行的 `create_time` 不是删除时刻，
//! 用它当删除时刻等于**凭空造一个更早的时刻**，而更早的时刻在"到期清理"这条链上
//! 直接等于"立刻删"。缺时刻的正确表达是"未知"，不是"取另一个语义不同的列"。
//!
//! 判据：`soft_delete_writes_stamp_and_read_has_no_create_time_fallback`
//! （写侧机械扫全仓软删链必须带 `UpdateTime`；读侧 `DELETED_AT_EXPR` 不得含
//! `create_time`；NULL 语义由真机 SQL 双向钉住）。

use sea_orm::sea_query::{Expr, SimpleExpr};

/// 软删写入时 `update_time` 的唯一表达式。
///
/// 所有把 `del_flag` 写成非 `'0'` 的地方都必须同时写这一列——否则该行的"删除时刻"
/// 无从得知，回收站列表显示不出来、自动清理也不敢动它（`NULL < cutoff` 不成立）。
///
/// 各表的 `update_time` 都是 `Option<NaiveDateTime>`，这里按 `Some(now)` 写入。
pub fn deleted_at_expr() -> SimpleExpr {
    Expr::value(Some(crate::common::datetime::now_naive()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ColumnTrait, DatabaseBackend, EntityTrait, QueryFilter, QueryTrait};

    /// 把 `deleted_at_expr()` 放进一条**真实的 UPDATE 语句**里渲染。
    ///
    /// 为什么不用 `expr.into_query()`：`SimpleExpr` 没有 `QueryTrait` 实现，
    /// 单独渲染它需要自己拼 SelectStatement 外壳——外壳一旦写错，测的就不是
    /// 产品实际执行的那条语句了。这里直接用 `sys_post::Entity::update_many()`，
    /// 与生产调用走同一条构造路径（`col_expr` + `filter` 的前半段）。
    fn render_update(backend: DatabaseBackend) -> String {
        use crate::entity::sys_post;
        use sea_orm::sea_query::Expr as SqlExpr;
        QueryTrait::build(
            &sys_post::Entity::update_many()
                .col_expr(sys_post::Column::DelFlag, SqlExpr::value("2"))
                .col_expr(sys_post::Column::UpdateTime, deleted_at_expr())
                .filter(sys_post::Column::PostId.eq(1)),
            backend,
        )
        .to_string()
    }

    /// 表达式必须真的渲染出时间字面量，而不是常量 NULL。
    ///
    /// 反例（本仓出现过同族）：写成 `Expr::value(None::<NaiveDateTime>)` 时渲染为 `NULL`，
    /// 列上永远为空，而代码"看起来写了"。
    #[test]
    fn stamp_renders_a_real_timestamp() {
        let rendered = render_update(DatabaseBackend::Sqlite);
        assert!(
            rendered.contains("update_time"),
            "更新语句必须写 update_time 列: {rendered}"
        );
        assert!(
            rendered.contains('-') && rendered.contains(':'),
            "删除时刻必须渲染成时间字面量: {rendered}"
        );
        // 三种方言的标识符引用符不同（SQLite/PG 用 `"`，MySQL 用反引号），故只判值部分
        assert!(
            !rendered.contains("= NULL"),
            "删除时刻退化成 NULL（删除时间将永远为空）: {rendered}"
        );
    }

    /// 三种方言都能渲染（PG 的 timestamp 绑定与文本绑定不同，只测 SQLite 会漏 PG）。
    #[test]
    fn stamp_renders_in_all_dialects() {
        for backend in [
            DatabaseBackend::Sqlite,
            DatabaseBackend::MySql,
            DatabaseBackend::Postgres,
        ] {
            let rendered = render_update(backend);
            assert!(
                rendered.contains("update_time"),
                "{backend:?} 未写入 update_time: {rendered}"
            );
            assert!(
                !rendered.contains("= NULL"),
                "{backend:?} 把删除时刻渲染成 NULL: {rendered}"
            );
            assert!(
                rendered.contains('-') && rendered.contains(':'),
                "{backend:?} 未渲染成时间字面量: {rendered}"
            );
        }
    }

    /// 反向控制组：常量 NULL 必须能被上面那条判据抓到。
    ///
    /// 否则"渲染含 `-` 与 `:`"可能被别的子句满足而恒绿（本仓判据自欺的常见形态）。
    #[test]
    fn null_value_is_detectable_by_the_same_assertion() {
        use crate::entity::sys_post;
        use sea_orm::sea_query::Expr as SqlExpr;
        let rendered = QueryTrait::build(
            &sys_post::Entity::update_many()
                .col_expr(
                    sys_post::Column::UpdateTime,
                    SqlExpr::value(None::<chrono::NaiveDateTime>),
                )
                .filter(sys_post::Column::PostId.eq(1)),
            DatabaseBackend::Sqlite,
        )
        .to_string();
        assert!(
            rendered.contains("= NULL"),
            "反向夹具失效（判据抓不到 NULL 形态，正向断言可能恒绿）: {rendered}"
        );
    }
}
