// stepby-axum/migration/src/migrations/m20261203_000001_oper_url_truncate.rs
//! `sys_oper_log.oper_url` 存量超列宽数据归一化（b450）。
//!
//! ## 立案（真机取证，2026-12-03）
//!
//! `db_state_audit.py` 报 CRIT：`sys_oper_log.oper_url` 有 2 行长度超过声明的 255。
//! 取样：
//! * `/system/post/1,2,3,…` → 2700 字符
//! * `/system/user/1,1,1,…` → 1212 字符
//!
//! 两条都是**批量删除**：URL 路径里是逗号分隔的 id 列表，几百个 id 就是上千字符。
//!
//! ## 为什么这是缺陷而不是"数据怪癖"
//!
//! `oper_url` 的列是 `varchar(255)`。SQLite 把 varchar 只当类型亲和性，超长照样写入，
//! 所以本仓默认部署（SQLite）**完全看不见**这个问题；换成 MySQL 抛 1406、PG 抛 22001，
//! 而失败点在"业务已执行完、只差记一笔审计"之后 ⇒ 操作成功但审计链静默丢条目。
//!
//! 写入侧的修复在 `common::redact::sanitize_oper_url`（加 `OPER_URL_MAX_CHARS` 截断
//! 并留可见标记）。本迁移补的是**存量**：已落库的长串如果不归一，判据会一直报 CRIT，
//! 而"永远红的判据"等于没有判据（团队会开始忽略它）。
//!
//! ## 归一化口径：与写入侧同一条规则
//!
//! 截到 254 字符再补 `…`，与 `redact::truncate_with_marker` 逐字一致——
//! 存量与新增在库里长得一样，才不会出现"老行像是被中间省略了"的第二种形态。
//! SQL 侧用 `substr(col, 1, 254) || '…'`（三方言都支持 `substr` 与 `||`）。
//!
//! ## 幂等与安全
//!
//! `WHERE length(oper_url) > 255` 天然幂等：重复执行影响 0 行；已合规的行一个字节都不动
//! （审计留痕要求"不得无谓改写"）。`down()` 有意不回滚：把超长串写回去只会让 1406 复现，
//! 且原值已无从恢复（这正是"不可逆归一化"该有的处理方式，与 b448 图标修正同款不对称）。

use sea_orm_migration::prelude::*;

pub struct Migration;

/// 与 `stepby_axum::common::redact::OPER_URL_MAX_CHARS` 同值（列宽 255）。
pub const OPER_URL_MAX_CHARS: usize = 255;

/// 归一化语句（供迁移与**启动兜底**共用）。
///
/// 保留 1 个字符位给 `…`，所以 `substr` 取 `MAX - 1`。三方言均支持
/// `substr(x, 1, n)` 与 `||` 拼接（SQLite / MySQL / PG）。
///
/// 为什么必须是 `pub fn` 而不是在 `up()` 里内联：本仓架构约定"存量库启动不跑
/// `Migrator::up`"，所以**数据迁移必须有等价的启动兜底**，否则老部署永远不执行。
/// 兜底与迁移共用这一条语句（单一事实源）——两处各写一份必然漂移，而漂移的表现是
/// "新库对了、老库还错"，最难发现（`initialize::tests::data_migrations_must_declare_a_startup_fallback`
/// 就是钉这条的）。
pub fn normalize_sql() -> String {
    let keep = OPER_URL_MAX_CHARS.saturating_sub(1);
    format!(
        "UPDATE sys_oper_log SET oper_url = substr(oper_url, 1, {keep}) || '…' \
         WHERE oper_url IS NOT NULL AND length(oper_url) > {OPER_URL_MAX_CHARS}"
    )
}

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261203_000001_oper_url_truncate"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(&normalize_sql())
            .await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        // 有意不回滚：原超长值已不可恢复，写回只会让 MySQL 1406 复现。
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只动超宽行：`WHERE` 必须带 `length(...) > 255`，否则合规行的审计留痕被无谓改写。
    #[test]
    fn normalize_only_touches_overflowing_rows() {
        let sql = normalize_sql();
        assert!(sql.starts_with("UPDATE sys_oper_log SET oper_url"), "{sql}");
        assert!(
            sql.contains(&format!("length(oper_url) > {OPER_URL_MAX_CHARS}")),
            "缺幂等阈值条件（会改写合规行、破坏审计留痕）: {sql}"
        );
        assert!(sql.contains("IS NOT NULL"), "NULL 不应进入表达式: {sql}");
    }

    /// 截断长度必须与列宽对齐：`substr` 取 `MAX-1` + 1 个 `…` = 恰好 `MAX`。
    #[test]
    fn truncation_length_matches_column_width() {
        let sql = normalize_sql();
        let keep = OPER_URL_MAX_CHARS - 1;
        assert!(
            sql.contains(&format!("substr(oper_url, 1, {keep})")),
            "substr 长度必须为 MAX-1: {sql}"
        );
        // 结果长度 = keep + 1（… 是单个 Unicode 字符）
        assert_eq!(keep + 1, OPER_URL_MAX_CHARS);
    }

    /// 与写入侧同一条规则：写入侧也留 1 位给 `…`（两处口径必须一致）。
    #[test]
    fn marker_matches_write_side_rule() {
        let sql = normalize_sql();
        assert!(sql.contains("|| '…'"), "必须补可见截断标记: {sql}");
        // 写入侧 `truncate_with_marker` 的 keep = max_chars - 1；这里同值
        assert_eq!(OPER_URL_MAX_CHARS, 255, "列宽口径");
    }

    /// down() 不得把长串写回（否则 MySQL 1406 复现，且原值本就不存在）。
    #[test]
    fn down_does_not_restore_oversized_values() {
        // 语义断言：本模块不存在任何"扩充 oper_url"的语句
        let sql = normalize_sql();
        assert!(!sql.contains("SET oper_url = oper_url ||"), "{sql}");
        // 迁移体里只有这一条语句
        assert_eq!(
            sql.matches("UPDATE ").count(),
            1,
            "只应有一条 UPDATE: {sql}"
        );
    }
}
