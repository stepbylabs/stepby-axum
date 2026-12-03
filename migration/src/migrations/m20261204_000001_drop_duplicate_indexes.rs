// stepby-axum/migration/src/migrations/m20261204_000001_drop_duplicate_indexes.rs
//! 清理重复索引（b457）。
//!
//! ## 立案（真机取证，2026-12-03）
//!
//! 对运行库枚举 `sqlite_master` 里所有 `CREATE INDEX`，按 `(表, 列清单)` 分组，
//! 发现 **4 组同表同列的完全重复索引**：
//!
//! ```text
//! sys_oper_log(oper_time)       idx_sys_oper_log_ot        + idx_sys_oper_log_oper_time
//! sys_logininfor(login_time)    idx_sys_logininfor_lt      + idx_sys_logininfor_login_time
//! flow_demo_doc(tenant_id)      idx_flow_doc_tenant        + idx_flow_demo_doc_tid
//! sys_audit_change(tenant_id)   idx_audit_change_tenant    + idx_sys_audit_change_tid
//! ```
//!
//! ## 根因：`if_not_exists()` 检查的是**索引名**，不是**列**
//!
//! `m20260806_000001_add_log_time_indexes` 为"按时间倒序分页 + 范围清理"补索引时写了
//! `Index::create().if_not_exists().name("idx_sys_oper_log_oper_time")`——而
//! `m20250711_000001_init` 早就建过 `idx_sys_oper_log_ot ON sys_oper_log(oper_time)`。
//! 名字不同 ⇒ `if_not_exists` 无从感知 ⇒ 同一列上叠了第二棵 B 树。
//! 租户索引那一族（`idx_*_tid`）是同样的形状：更晚的"租户索引补齐"迁移
//! 不知道 `idx_flow_doc_tenant` / `idx_audit_change_tenant` 已经存在。
//!
//! ## 为什么这是缺陷而不是"多一个索引而已"
//!
//! 每次 INSERT/UPDATE/DELETE 都要维护**每一棵**索引的 B 树：
//! - `sys_oper_log` / `sys_logininfor` 是写最频繁的两张表（操作日志每请求一条、
//!   登录日志每次登录/失败一条），多一棵时间索引 = 每次写多一次随机 IO + 页分裂；
//! - 索引还占磁盘（`sys_oper_log` 6 千行时看不出，百万行时是实打实的 GB 级）；
//! - 更隐蔽的是**优化器可能选错**：两个等价索引并存时，不同版本/不同统计信息下
//!   选择的执行计划可能不同，于是"同一句 SQL 在两台机器上快慢差一倍"。
//!
//! ## 清理口径：留**更早**的那个
//!
//! 删除后建的（`_oper_time` / `_login_time` / `_tid` 族），保留 init 里的短名。
//! 理由：现存部署可能已有依赖短名的执行计划/监控；而长名是后来加的、
//! 只在这几个迁移里出现过（无代码引用 `use_index` 之类的绑定）。
//! **不按"名字更好看"选择**——删除是不可逆的，口径必须能一句话说清。
//!
//! ## 幂等与安全
//!
//! `DROP INDEX IF EXISTS` 天然幂等。MySQL 不支持 `DROP INDEX IF EXISTS`，
//! 故按方言分支。`down()` **不重建**：重建只会把浪费装回去，而"当初为什么加它"
//! 已在上面写明（是漏判，不是需求）。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 要删除的重复索引：`(索引名, 表名, 保留的同列索引名)`。
///
/// 第三项只用于**文档与判据**（说明保留谁），SQL 里不用它。
pub const DUPLICATE_INDEXES: &[(&str, &str, &str)] = &[
    (
        "idx_sys_oper_log_oper_time",
        "sys_oper_log",
        "idx_sys_oper_log_ot",
    ),
    (
        "idx_sys_logininfor_login_time",
        "sys_logininfor",
        "idx_sys_logininfor_lt",
    ),
    (
        "idx_flow_demo_doc_tid",
        "flow_demo_doc",
        "idx_flow_doc_tenant",
    ),
    (
        "idx_sys_audit_change_tid",
        "sys_audit_change",
        "idx_audit_change_tenant",
    ),
];

/// 清理目标清单：`(索引名, 表名)`。
///
/// 为什么不返回 SQL 字符串：删除动作走**既有的** [`crate::drop_index_idempotent`]
/// （b155 项 3 已收口的三方言唯一实现：SQLite/PG 直发 `IF EXISTS`，MySQL 先探测再
/// `DROP INDEX … ON …`）。**不得按错误文案判幂等** —— `integration_tests::
/// ddl_dialect_discipline` 的 R-11 判据正防这个：PG 事务里首错即 aborted，吞错等于
/// 废掉后续语句；而"哪个文案表示已存在"是方言且版本相关的实现细节。
///
/// 本轮首版在这里另写了一份 `drop_index_if_exists`，与 `drop_index_idempotent`
/// 完全重复 —— 被既有判据 `ddl_dialect_discipline` 当场抓出，已删除改为复用。
/// 教训：**动手写"方言分派 + 幂等"这类通用能力前，先在本仓 grep 一遍**。
pub fn drop_targets() -> Vec<(&'static str, &'static str)> {
    DUPLICATE_INDEXES
        .iter()
        .map(|(name, table, _kept)| (*name, *table))
        .collect()
}

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261204_000001_drop_duplicate_indexes"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let conn = manager.get_connection();
        // 走**既有**的三方言唯一实现（b155 项 3），不按错误文案判幂等。
        for (index, table) in drop_targets() {
            crate::drop_index_idempotent(conn, table, index).await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 有意不重建：重复索引是漏判的产物，重建等于把浪费装回去。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 清理目标清单：索引名与表名都必须是合法标识符（它们会进 SQL 标识符位）。
    ///
    /// 方言语法由 `crate::drop_index_plan` / `drop_index_idempotent` 负责
    /// （本 crate 已有 `drop_index_plan_两支的语句形状各自必须成立` 覆盖三方言）。
    /// 这里不重复造第二份生成器——两份判据必然漂，而漂移的表现是
    /// "MySQL 上语法错误、其它后端正常"。
    #[test]
    fn drop_targets_are_safe_identifiers() {
        let targets = drop_targets();
        assert_eq!(targets.len(), DUPLICATE_INDEXES.len());
        for (index, table) in targets {
            for id in [index, table] {
                assert!(
                    !id.is_empty()
                        && id
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                    "非法标识符 {id}"
                );
            }
        }
    }

    /// 清单自检：不得为空、不得有重复索引名（重复 = 清单腐化）。
    #[test]
    fn manifest_is_well_formed() {
        assert!(
            DUPLICATE_INDEXES.len() >= 4,
            "清单只剩 {} 条（真机实测 4 组）",
            DUPLICATE_INDEXES.len()
        );
        let mut seen = std::collections::BTreeSet::new();
        for (name, table, kept) in DUPLICATE_INDEXES {
            assert!(seen.insert(*name), "重复登记: {name}");
            assert_ne!(name, kept, "删除项与保留项不得同名: {name}");
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "非法标识符 {name}"
            );
            assert!(
                table
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "非法表名 {table}"
            );
        }
    }

    // 注：**防复发判据**（真实 schema 上不得有同表同列的普通索引）放在
    // `stepby-axum/src/initialize/tests.rs::no_duplicate_plain_indexes_after_migration`。
    // 理由：迁移 crate 没有 `test_support::migrated_db()`（那是 app crate 的夹具），
    // 在这里自己拼一套 `Migrator::up` 会引入第二份夹具实现——两份必然漂。
    // 那一侧还能直接复用"迁移库 + 初始化兜底"的完整链路。
}
