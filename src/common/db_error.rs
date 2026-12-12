// stepby-axum/src/common/db_error.rs
//! 数据库错误分类的**唯一事实源**（b478）。
//!
//! # 为什么必须收在一处
//!
//! 「这条 DbErr 是不是唯一约束冲突」在改造前有 **4 份副本**，判定口径各不相同：
//!
//! | 位置 | 判据 |
//! |---|---|
//! | `repository/op_recording.rs::is_unique_violation` | `unique` \|\| `duplicate` |
//! | `service/scim_group_service.rs` | `unique` \|\| `duplicate` |
//! | `shared_store/local_store.rs` | `unique` \|\| `duplicate` \|\| `1062` |
//! | `integration_tests/write_guards.rs`（判据侧） | 只看 `unique` |
//!
//! 三方言的报错文本并不一致：
//!
//! - SQLite：`UNIQUE constraint failed: tbl.col`
//! - MySQL：`Duplicate entry 'x' for key 'tbl.uk_x'`（错误码 **1062**）
//! - PostgreSQL：`duplicate key value violates unique constraint "uk_x"`
//!
//! 于是"只判 `unique`"的那一份在 **MySQL 上会漏判**（MySQL 的文本只有
//! `Duplicate entry`，`unique` 只出现在 key 名里且不一定有），表现为
//! "约束冲突被当成 500"。`local_store` 那份多出来的 `1062` 正是为此打的补丁——
//! 但它只补在了自己那一处，其余三处照旧。
//!
//! 收敛后：任何需要"把约束冲突映射成 409/400"的地方都调这里，新增方言只改一处。
//!
//! # 为什么判定失败是安全的
//!
//! 本函数只用于**错误归类**（把 500 降级成 409/400 并给出更准确文案），
//! 误判的最坏后果是"该降级的没降级"——错误照常上抛成 500，不会把失败当成成功。

use sea_orm::DbErr;

/// 该错误是否是**唯一约束冲突**（SQLite / MySQL / PostgreSQL 三方言）。
///
/// 判据取"标记子串"而不是解析结构化信息：SeaORM 的 `DbErr::Query` 只保留
/// 驱动的原始文本，各驱动没有统一的 SQLSTATE 暴露面。子串匹配覆盖：
/// - `unique`（SQLite `UNIQUE constraint failed`、PG `duplicate key ... unique constraint`）
/// - `duplicate`（MySQL `Duplicate entry`、PG `duplicate key`）
/// - `1062`（MySQL ER_DUP_ENTRY 错误码，文本被截断时仍在）
pub fn is_unique_violation(e: &DbErr) -> bool {
    let text = e.to_string().to_ascii_lowercase();
    text.contains("unique") || text.contains("duplicate") || text.contains("1062")
}

/// `&str` / `String` 形态的判定（供只拿到错误文本的调用点使用，如共享态存储层
/// 把 `redis`/`sqlx` 错误折成字符串之后）。
///
/// 与 [`is_unique_violation`] 共用同一批标记子串——**不得各写一份**。
pub fn text_is_unique_violation(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    text.contains("unique") || text.contains("duplicate") || text.contains("1062")
}

/// 该错误是否是**外键约束冲突**（删除被引用行时）。
pub fn is_foreign_key_violation(e: &DbErr) -> bool {
    let text = e.to_string().to_ascii_lowercase();
    text.contains("foreign key")
        || text.contains("constraint failed: foreign")
        // MySQL ER_ROW_IS_REFERENCED_2 / ER_NO_REFERENCED_ROW_2
        || text.contains("1451")
        || text.contains("1452")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 三方言的真实报错样本都必须被认出——**逐条**判，不是"有个例子能过"。
    ///
    /// 这条判据的存在理由：改造前 4 份副本里有 1 份只判 `unique`，在 MySQL
    /// 文本上漏判。样本取自各驱动的实际输出格式（见模块文档的表格）。
    #[test]
    fn recognises_all_three_dialects() {
        let samples = [
            // SQLite
            "UNIQUE constraint failed: sys_user.user_name",
            // MySQL（文本里没有 "unique"，只有 Duplicate entry + 错误码）
            "Duplicate entry 'admin' for key 'sys_user.uk_sys_user_name'",
            "Error 1062 (23000): Duplicate entry 'x' for key 'uk_x'",
            // PostgreSQL
            "duplicate key value violates unique constraint \"uk_x\"",
            "error returned from database: duplicate key value violates unique constraint",
        ];
        for s in samples {
            assert!(
                text_is_unique_violation(s),
                "该方言样本未被认出（会在 MySQL/PG 上把约束冲突折成 500）: {s}"
            );
        }
    }

    /// 反方向：普通错误不得被误判成唯一冲突（否则会把真故障降级成"参数重复"）。
    #[test]
    fn does_not_misfire_on_ordinary_errors() {
        for s in [
            "no such table: sys_user",
            "connection timed out",
            "syntax error near \"SELEC\"",
            "database is locked",
        ] {
            assert!(
                !text_is_unique_violation(s),
                "普通错误被误判成唯一冲突（会把 500 说成 400）: {s}"
            );
        }
    }

    /// 外键冲突与唯一冲突必须分得开：两者映射的 HTTP 语义不同
    /// （唯一冲突 = 400"已存在"，外键冲突 = 409"仍被引用"）。
    #[test]
    fn distinguishes_foreign_key_from_unique() {
        for s in [
            "FOREIGN KEY constraint failed",
            "Cannot delete or update a parent row: a foreign key constraint fails",
            "Error 1451 (23000): Cannot delete or update a parent row",
        ] {
            let err = DbErr::Query(sea_orm::RuntimeErr::Internal(s.to_string()));
            assert!(is_foreign_key_violation(&err), "外键冲突未被认出: {s}");
            // 不含 unique/duplicate 文本 ⇒ 不得同时被判成唯一冲突
            if !s.to_ascii_lowercase().contains("unique") {
                assert!(
                    !is_unique_violation(&err),
                    "外键冲突被误判成唯一冲突（文案与状态码都会错）: {s}"
                );
            }
        }
    }
}
