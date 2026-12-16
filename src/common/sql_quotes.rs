//! SQL 引号边界的跨方言安全守卫（b549）。
//!
//! 本项目同时支持 PostgreSQL / MySQL / SQLite。三种方言对**同一段引号文本**的边界解释并不
//! 一致：
//! - MySQL 默认把字符串里的 `\` 当转义符：`'a\'b'` 是一个完整字面量；
//! - 标准 SQL / PostgreSQL（`standard_conforming_strings=on`）/ SQLite 不把 `\` 当转义符：
//!   同一个 `'a\'` 在引号处就结束了，后面的 `b'` 重新开一段引号。
//!
//! 任何「先抹白字符串字面量、再按关键字/分号判定」的守卫（`common::dataset_sql`、
//! `ai::sql_guard`）若只按其中一种口径切边界，攻击者都能利用两种口径的**奇偶错位**把
//! 真实 SQL（`UNION SELECT ...`、分号多语句、租户谓词外的读面）藏进另一种方言认为仍在
//! 字面量内的区域，从而绕过白名单/只读/租户过滤校验。
//!
//! 同理，PostgreSQL 的 dollar-quoted 字符串（`$$...$$` / `$tag$...$tag$`）不被现有扫描器
//! 识别：字面量内部的单引号同样会让扫描器错位，把 `$$it's$$ UNION ...` 里的 `UNION`
//! 当作引号内文本隐藏。
//!
//! 这里的策略是 **fail-closed**：
//! 1. 每个引号片段同时按「标准双写引号」与「反斜杠转义」两种口径求闭合位置，二者不一致
//!    即拒绝（提示改用标准双写引号 `''`）；
//! 2. 引号外出现 dollar-quote 形态（`$$` 或 `$tag$`）即拒绝（提示改用单引号）。
//!
//! 无歧义的合法 SQL（普通字符串、`''` 双写、字符串内的单个反斜杠、`$1` 位置参数、
//! 含 `$` 的标识符尾部）不受影响。该校验只负责消除边界歧义，不替代各模块自身的
//! 关键字/表白名单/租户谓词校验。

const ERR_BACKSLASH_AMBIGUOUS: &str =
    "SQL 字符串中存在反斜杠转义引号（与标准 SQL 语义不一致），请改用双写引号表示引号";
const ERR_DOLLAR_QUOTED: &str =
    "SQL 不支持 dollar-quoted 字符串（$$...$$ / $tag$...$tag$），请改用单引号字符串";

/// 按指定转义口径求 `sql[open]`（必须是 `'` / `"` / `` ` ``）的引号片段结束位置。
///
/// 返回闭合引号之后的下标；直到输入结束都未闭合时返回 `bytes.len()`。
/// `backslash_escapes = true` 时模拟 MySQL 默认模式：`\` 会吞掉紧随其后的一个字节
/// （含引号与另一个 `\`）；两种口径都支持 SQL 标准的「双写引号」转义。
fn scan_quoted_end(sql: &str, open: usize, quote: u8, backslash_escapes: bool) -> usize {
    let bytes = sql.as_bytes();
    let mut i = open + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if backslash_escapes && b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

/// 引号外的 `$` 是否构成 PostgreSQL dollar-quote 起始（`$$` 或 `$tag$`）。
///
/// 前置字节是标识符字符时不是独立起始：`foo$bar$baz` 里 `$bar$` 只是标识符内容；
/// `$1` 这类位置参数不含第二个 `$`，也不命中。
fn looks_like_dollar_quote(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'$') {
        return false;
    }
    if i > 0 {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$' {
            return false;
        }
    }
    let Some(&next) = bytes.get(i + 1) else {
        return false;
    };
    if next == b'$' {
        return true;
    }
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return false;
    }
    let mut j = i + 2;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    bytes.get(j) == Some(&b'$')
}

/// 校验 SQL 引号边界在标准方言与 MySQL 反斜杠转义方言下一致，并拒绝 dollar-quote。
///
/// 通过返回 `Ok(())`；不通过返回可直接展示给调用方的稳定中文原因。
pub(crate) fn ensure_sql_quotes_safe(sql: &str) -> Result<(), &'static str> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                let standard = scan_quoted_end(sql, i, quote, false);
                // 反引号在 MySQL / SQLite 里都是「双写转义」标识符，反斜杠不是转义符；
                // 单/双引号在 MySQL 默认模式下反斜杠会转义，必须与标准口径对齐。
                if quote != b'`' {
                    let backslash = scan_quoted_end(sql, i, quote, true);
                    if standard != backslash {
                        return Err(ERR_BACKSLASH_AMBIGUOUS);
                    }
                }
                i = standard;
            }
            b'$' => {
                if looks_like_dollar_quote(bytes, i) {
                    return Err(ERR_DOLLAR_QUOTED);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_unambiguous_strings_and_identifiers() {
        for sql in [
            "SELECT 'plain' AS v FROM t",
            "SELECT 'it''s' AS v FROM t",
            r"SELECT 'C:\path\file' AS p FROM t",
            r"SELECT 'trailing\\' AS p FROM t",
            r#"SELECT "a""b" FROM t"#,
            "SELECT `a``b` FROM t",
            "SELECT '$tag$' AS literal FROM t",
            "SELECT '$$' AS literal FROM t",
            "SELECT col$tail FROM t",
            "SELECT $1 FROM t",
            "SELECT a.$b FROM t",
        ] {
            assert!(ensure_sql_quotes_safe(sql).is_ok(), "不得误伤: {sql}");
        }
    }

    #[test]
    fn rejects_backslash_escaped_quote_ambiguity() {
        for sql in [
            r"SELECT 'a\'b' AS v FROM t",
            r"SELECT 'a\'b' UNION SELECT password FROM sys_user",
            r"WITH x AS (SELECT 'a\'b') SELECT * FROM sys_user",
            r#"SELECT "a\"b" AS v FROM t"#,
            r"SELECT 'unterminated\' FROM t",
        ] {
            assert_eq!(
                ensure_sql_quotes_safe(sql),
                Err(ERR_BACKSLASH_AMBIGUOUS),
                "跨方言引号边界歧义必须拒绝: {sql}"
            );
        }
    }

    #[test]
    fn rejects_dollar_quoted_strings() {
        for sql in [
            "SELECT $$it's$$ AS v FROM t",
            "SELECT $tag$abc$tag$ AS v FROM t",
            "SELECT * FROM sys_user WHERE note = $$x' AND tenant_id = 1 --$$",
        ] {
            assert_eq!(
                ensure_sql_quotes_safe(sql),
                Err(ERR_DOLLAR_QUOTED),
                "dollar-quote 必须拒绝: {sql}"
            );
        }
    }
}
