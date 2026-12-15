// stepby-axum/src/common/text_limit.rs
//! 有界文本列（`VARCHAR(n)`）写入的**唯一钳制实现**。
//!
//! # 为什么需要集中一处（b417 立案）
//!
//! 仓里有四张"日志/留痕"表把失败原因写进 `VARCHAR(1000)` 列：
//! `sys_task.result_msg`、`sys_msg_send_log.last_error`、`sys_web_hook_log.error_msg`、
//! `sys_backup_log.error_msg`。它们的内容来自 `format!("{e}")`、SMTP/HTTP 错误链、
//! CLI stderr —— **长度不受控**。
//!
//! SQLite 不校验 `VARCHAR(n)`，所以本仓测试环境永远看不见问题；MySQL 严格模式与
//! PostgreSQL 会拒绝超长写入（1406 / `value too long`），后果按站点不同：
//!
//! - 任务终态写失败 ⇒ 行永远停在 `running`（`sys_task` 的注释明确说这"不许发生"）；
//! - 消息失败留痕写失败 ⇒ 用户看不到失败原因、重试队列少一行；
//! - WebHook 回填失败 ⇒ 行卡在"投递中"（只靠每日收敛兜底）；
//! - 备份恢复失败原因写失败 ⇒ 恢复记录丢掉失败结论。
//!
//! b417 实测还发现同族第二层缺陷：`sys_backup_service::RESTORE_ERROR_MAX_CHARS`
//! 取 **4000**，比列宽（1000）还大 4 倍——钳制存在，但**钳制线本身越界**，等于没钳。
//!
//! # 口径
//!
//! - **按字符**截断，不按字节：按字节切会在 UTF-8 中间截断（`oper_log` 的
//!   `dto_sensitive_fields` 判据就踩过 `index 2 is not a char boundary` 的 panic）；
//! - 截断时补一个 `…` 且**计入上限**：结果字符数恒 ≤ `max_chars`（不是 ≤ max+1）；
//! - 不截断时原样返回，不做 trim（内容由调用方负责，这里只管长度）。
//!
//! # 接线
//!
//! 四个写入点各自调用本模块（见各 repository / service 的 `clamp_chars` 调用）；
//! 常量与 DDL 宽度的一致性由 `constants_never_exceed_column_widths` 直接读
//! migration 源文件核对——常量被调大而列没加宽时构建即红。

/// 日志类有界文本列的 DDL 宽度（`VARCHAR(1000)`，四表同宽）。
///
/// 改这个数字必须同时改四处 migration（`sys_task` / `sys_msg_send_log` /
/// `sys_web_hook_log` / `sys_backup_log`），否则 `constants_never_exceed_column_widths` 红。
pub const LOG_TEXT_COLUMN_MAX_CHARS: usize = 1000;

/// 编译期不变式：钳制线不得超过列宽（调大常量而列没加宽时构建即失败）。
const _: () = assert!(LOG_TEXT_COLUMN_MAX_CHARS <= 1000);

/// 按**字符**截断到 `max_chars`，截断时补 `…`（计入上限）。
///
/// 边界（见 tests）：
/// - `max_chars == 0` ⇒ 空串（调用方不该传 0，这里不 panic）；
/// - 恰好等于上限 ⇒ 原样返回（不补省略号，避免"看起来被截断"的误判）；
/// - 超限 ⇒ 取 `max_chars - 1` 个字符 + `…`，总字符数 = `max_chars`。
pub fn clamp_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    // 必须按字符数判断是否超限：字节数只做下界估计，多字节串字符数恰等于上限时
    // 字节数仍大于 max_chars，若据此进入截断分支会把最后一个完整字符换成省略号。
    let total_chars = s.chars().count();
    if total_chars <= max_chars {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut taken = 0usize;
    for ch in s.chars() {
        if taken + 1 >= max_chars {
            break;
        }
        out.push(ch);
        taken += 1;
    }
    if taken < total_chars {
        out.push('…');
    }
    out
}

/// `clamp_chars` 的 `Option` 形态：`None` 保持 `None`（"不写"与"写空"是两件事）。
pub fn clamp_opt_chars(s: Option<String>, max_chars: usize) -> Option<String> {
    s.map(|v| clamp_chars(&v, max_chars))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 边界三态：恰好 / 超一字符 / 空串。
    ///
    /// 可证伪：把实现改成 `s.chars().take(max).collect()`（不带省略号）后
    /// "超限必须补 …" 与 "总长恒 ≤ max" 两条同时红——那正是改造前的形态。
    #[test]
    fn clamp_keeps_exact_and_marks_truncation() {
        assert_eq!(clamp_chars("", 10), "");
        assert_eq!(clamp_chars("abc", 3), "abc", "恰好等于上限不得补省略号");
        assert_eq!(clamp_chars("abcd", 3), "ab…", "超限取 max-1 + 省略号");
        assert_eq!(clamp_chars("abcdef", 3).chars().count(), 3);
        assert_eq!(clamp_chars("abc", 0), "");
        // 多字节串字符数恰等于上限：字节数虽超上限，也必须原样返回（不得误截断）
        assert_eq!(clamp_chars("失败原因", 4), "失败原因");
        assert_eq!(clamp_chars("🙂🙂🙂", 3), "🙂🙂🙂");
        assert_eq!(clamp_chars("失败原因多", 4), "失败原…");
        let exact_1000 = "错".repeat(LOG_TEXT_COLUMN_MAX_CHARS);
        assert_eq!(
            clamp_chars(&exact_1000, LOG_TEXT_COLUMN_MAX_CHARS),
            exact_1000
        );
    }

    /// 多字节：汉字/emoji 都按**字符**计，绝不切在 UTF-8 中间。
    #[test]
    fn clamp_counts_chars_not_bytes() {
        let s = "失败原因".repeat(10); // 40 字符 / 120 字节
        let out = clamp_chars(&s, 10);
        assert_eq!(out.chars().count(), 10);
        assert!(out.ends_with('…'));
        // 每个字符都是完整的（能被正常切分即说明没有半字符）
        assert_eq!(out.chars().filter(|c| *c != '…').count(), 9);

        let emoji = "🙂".repeat(5);
        let out = clamp_chars(&emoji, 3);
        assert_eq!(out.chars().count(), 3);
        assert!(out.starts_with("🙂🙂"));
    }

    /// 长串（超过列宽一个量级）仍严格收敛到上限。
    #[test]
    fn clamp_bounds_long_error_strings() {
        let long = "x".repeat(50_000);
        assert_eq!(
            clamp_chars(&long, LOG_TEXT_COLUMN_MAX_CHARS)
                .chars()
                .count(),
            1000
        );
        assert_eq!(clamp_opt_chars(None, 1000), None);
        assert_eq!(
            clamp_opt_chars(Some("y".repeat(2000)), 1000)
                .expect("Some 保持 Some")
                .chars()
                .count(),
            1000
        );
    }

    /// 四个写入点必须仍然经本模块钳制——防止"某天有人把那一行删了"回潮。
    ///
    /// 与 `constants_never_exceed_column_widths` 互补：那条锁"钳制线不超过列宽"，
    /// 这条锁"写入路径上确实有钳制"。两条都读源码（真实文件），文件改名会响亮失败。
    #[test]
    fn every_bounded_text_writer_goes_through_the_clamp() {
        const WRITERS: &[(&str, &str)] = &[
            ("src/repository/sys_task.rs", "text_limit::clamp_chars"),
            (
                "src/repository/sys_msg_send_log.rs",
                "text_limit::clamp_chars",
            ),
            (
                "src/repository/sys_web_hook_log.rs",
                "text_limit::clamp_opt_chars",
            ),
            (
                "src/repository/sys_backup_log.rs",
                "text_limit::clamp_chars",
            ),
            (
                "src/service/sys_backup_service.rs",
                "text_limit::clamp_chars",
            ),
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for (rel, needle) in WRITERS {
            let src = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("读不到 {rel}：{e}"));
            // 生产视图：截到测试模块之前，避免"测试里调了一次"冒充写入侧接线
            let prod = src.split("#[cfg(test)]").next().unwrap_or_default();
            assert!(
                prod.contains(needle),
                "{rel} 的写入路径上找不到 `{needle}`——有界文本列的钳制被移除了？"
            );
        }
    }

    /// **常量与 DDL 同源**：四个 `VARCHAR(1000)` 列不许出现比列宽更大的钳制线。
    ///
    /// 这条锁直接读 migration 源文件：b417 实测 `RESTORE_ERROR_MAX_CHARS = 4000`
    /// 比 `sys_backup_log.error_msg VARCHAR(1000)` 大 4 倍——钳制存在但越界，
    /// 在 MySQL 严格模式/PG 上等于没钳。锁的输入非空 + 形状三重校验，
    /// 避免"文件改名/列改名"后锁静默变绿。
    #[test]
    fn constants_never_exceed_column_widths() {
        const MIGRATIONS: &[(&str, &str)] = &[
            (
                "migration/src/migrations/m20260721_000002_sys_task.rs",
                "result_msg   VARCHAR(1000)",
            ),
            (
                "migration/src/migrations/m20260818_000002_msg_module.rs",
                "last_error       VARCHAR(1000)",
            ),
            (
                "migration/src/migrations/m20260820_000002_web_hook_module.rs",
                "error_msg   VARCHAR(1000)",
            ),
            (
                "migration/src/migrations/m20260721_000001_sys_backup_log.rs",
                "error_msg    VARCHAR(1000)",
            ),
        ];
        // "常量不得大于列宽"由模块顶部的 `const _: () = assert!(..)` 在**编译期**保证
        // （运行期重复断言会被 clippy 判 assertions_on_constants，且编译期更早失败）。
        for (rel, needle) in MIGRATIONS {
            // `CARGO_MANIFEST_DIR` = `stepby-axum/`，migration crate 在其下
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
            let src = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("读不到 {rel}：{e}（迁移改名后本锁需同步）"));
            assert!(
                src.contains(needle),
                "{rel} 里找不到列定义 `{needle}`——列宽变了就必须同步 LOG_TEXT_COLUMN_MAX_CHARS"
            );
        }

        // b429：注释列（`gen_table.task_comment` / `gen_table_column.column_comment`）的
        // 钳制常量同样不得与 DDL 脱钩。它与上面四条不同源（不是日志列，500 而非 1000），
        // 但同样只有常量与迁移两侧，缺一边就静默越界——所以同一把尺一起量。
        const GEN_COMMENT_MIGRATION: &str =
            "migration/src/migrations/m20250716_000001_gen_and_notice_read.rs";
        let gen_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(GEN_COMMENT_MIGRATION),
        )
        .unwrap_or_else(|e| panic!("读不到 {GEN_COMMENT_MIGRATION}：{e}（迁移改名后本锁需同步）"));
        // 迁移里三张表都有这两列（初始建表 + 两次重建），出现次数不足说明结构变了
        let want_500 = format!(
            "VARCHAR({})",
            crate::service::gen_table_service::GEN_COMMENT_MAX_CHARS
        );
        let table_hits = gen_src
            .matches(&format!("table_comment     {want_500}"))
            .count();
        let column_hits = gen_src
            .matches(&format!("column_comment {want_500}"))
            .count();
        assert!(
            table_hits >= 1 && column_hits >= 1,
            "gen 表注释列的 DDL 宽度与 GEN_COMMENT_MAX_CHARS 脱钩：\
             期望 `table_comment     {want_500}` 与 `column_comment {want_500}` 各至少 1 处，\
             实际 {table_hits} / {column_hits}"
        );
    }
}
