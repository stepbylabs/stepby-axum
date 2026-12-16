// stepby-axum/src/common/sql_funcs.rs
//! SQL 危险函数 / 危险子句的**单一事实源**
//!
//! 存在理由（b283）：同一份"这些函数在 SELECT 里也有副作用"的知识此前只写在
//! `ai::sql_guard` 里（NL2SQL 生成面）。报表数据集面（`common::dataset_sql`）是
//! **管理员手写模板**，走的是另一套校验器，两份清单互不相干 ⇒ 数据集面漏掉整类
//! 文件读写函数（`SELECT pg_read_file('/etc/passwd')` 能通过保存与试跑两道校验，
//! 默认部署的 PG 账号是超级用户，宿主机可读文件即泄露）。同类判据只写一份，
//! 新增函数名在这里加一次，两处校验器同时生效。
//!
//! 匹配口径：
//! - 函数名一律小写，比较时对 SQL 侧做 ASCII 小写化（SQL 标识符不区分大小写）；
//! - 只按**调用形状** `name(`（允许中间空白）判定，不做裸词匹配——列名恰好叫
//!   `sleep` 的普通查询不该被拒（AI 面用 token 判定，这里提供同一口径的文本版）；
//! - 调用前必须是标识符边界，`my_pg_read_file(` 不算命中。
//!
//! 残余风险如实登记：文本级守卫挡的是"常见越权形态"，不是数据库权限模型。
//! 真正的边界仍是**只读账号 + 行级安全**（部署文档级），本条只是把"写一条 SELECT
//! 就能读服务器文件"这条最低成本的路径关掉。

/// `SELECT` 里同样有副作用 / 放大器效果的函数名（小写）
pub const DANGEROUS_FUNCS: &[&str] = &[
    // 文件读写 / 目录枚举（PostgreSQL 超级用户与扩展）
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_ls_logdir",
    "pg_ls_waldir",
    "pg_ls_tmpdir",
    "pg_stat_file",
    "pg_logdir_ls",
    "pg_file_write",
    "pg_file_rename",
    "pg_file_unlink",
    "lo_import",
    "lo_export",
    "pg_lo_import",
    "pg_lo_export",
    // MySQL / MariaDB
    "load_file",
    // SQLite
    "readfile",
    "writefile",
    "load_extension",
    // SQL Server
    "openrowset",
    "opendatasource",
    "openquery",
    // 网络 / 扩展调用
    "dblink",
    "dblink_connect",
    "dblink_exec",
    // 进程 / CPU 停顿（试跑会占住连接与信号量许可）
    "pg_sleep",
    "pg_sleep_for",
    "pg_sleep_until",
    "pg_terminate_backend",
    "pg_cancel_backend",
    // 内存放大器
    "randomblob",
    "zeroblob",
    "benchmark",
    "sleep",
    "sys_eval",
    "sys_exec",
    "xp_cmdshell",
];

/// 只读查询里出现即代表"写出服务器文件"的子句关键字（小写）
///
/// `INTO` 同时覆盖 `SELECT … INTO OUTFILE` / `INTO DUMPFILE` / `INTO <新表>` /
/// `INTO @var`：数据集模板没有任何一种 `INTO` 是用得上的形态，一律拒绝。
pub const DANGEROUS_CLAUSES: &[&str] = &["into", "outfile", "dumpfile"];

/// 在**已剥字符串字面量**的 SQL 文本里按 `name(` 形状判定函数调用
///
/// 传入的文本必须已用 `dataset_sql::strip_string_literals`（或 AI 面的等价处理）
/// 去掉字符串字面量，否则 `'pg_read_file('` 这样的字面量会误伤。
pub fn contains_func_call(sql_without_literals: &str, name: &str) -> bool {
    // 危险函数名全为 ASCII ⇒ 用 bytes 扫描不会破坏 UTF-8 边界。
    let hay = sql_without_literals.to_ascii_lowercase();
    let hay = hay.as_bytes();
    let needle = name.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    while let Some(pos) = find_from(hay, needle, i) {
        let before_ok = pos == 0 || !is_ident_byte(hay[pos - 1]);
        if before_ok {
            let mut j = pos + needle.len();
            // 函数名可被双引号或反引号标识符包住（`"pg_read_file"(` / `` `load_file`( ``）；
            // 开引号在 pos 前不影响 before_ok，结束引号需与空白一并跳过。
            while j < hay.len()
                && (hay[j].is_ascii_whitespace() || hay[j] == b'"' || hay[j] == b'`')
            {
                j += 1;
            }
            if j < hay.len() && hay[j] == b'(' {
                return true;
            }
        }
        i = pos + 1;
    }
    false
}

/// 返回第一个命中的危险函数名（用于把函数名写进错误信息）
pub fn dangerous_func_called(sql_without_literals: &str) -> Option<&'static str> {
    DANGEROUS_FUNCS
        .iter()
        .find(|f| contains_func_call(sql_without_literals, f))
        .copied()
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_file_read_function_call() {
        assert!(contains_func_call(
            "SELECT pg_read_file('/etc/passwd')",
            "pg_read_file"
        ));
        // 大小写 / 空白 / schema 限定三种写法都要命中
        assert!(contains_func_call(
            "select PG_READ_FILE ('/x')",
            "pg_read_file"
        ));
        assert!(contains_func_call(
            "SELECT pg_catalog.pg_read_file('/x')",
            "pg_read_file"
        ));
    }

    #[test]
    fn case_and_whitespace_variants_of_every_listed_func() {
        for f in DANGEROUS_FUNCS {
            let sql = format!("SELECT {} ('/x')", f.to_ascii_uppercase());
            assert!(contains_func_call(&sql, f), "未命中：{f}");
        }
    }

    #[test]
    fn identifier_boundary_is_respected() {
        // 前缀相同的普通列/函数不得误伤
        assert!(!contains_func_call(
            "SELECT my_pg_read_file('/x')",
            "pg_read_file"
        ));
        assert!(!contains_func_call("SELECT dossier FROM t", "dossier"));
        // 无括号的裸列名不是函数调用
        assert!(!contains_func_call("SELECT sleep FROM t", "sleep"));
        assert!(!contains_func_call("SELECT sleep2 FROM t", "sleep"));
    }

    #[test]
    fn detects_quoted_function_names() {
        for sql in [
            "SELECT \"pg_read_file\"('/etc/passwd')",
            "SELECT `load_file`('/etc/passwd')",
            "SELECT pg_catalog.\"pg_read_file\"('/x')",
            "SELECT \"PG_READ_FILE\" ( '/x' )",
        ] {
            assert!(
                dangerous_func_called(sql).is_some(),
                "引号包裹的函数名不得漏检: {sql}"
            );
        }
        // 反例：引号列名未调用、前缀相同的普通函数不得误伤
        assert!(!contains_func_call(
            "SELECT \"pg_read_file\" FROM t",
            "pg_read_file"
        ));
        assert!(!contains_func_call(
            "SELECT \"my_pg_read_file\"('/x')",
            "pg_read_file"
        ));
    }

    #[test]
    fn dangerous_func_called_reports_first_hit() {
        assert_eq!(
            dangerous_func_called("SELECT load_file('/etc/passwd')"),
            Some("load_file")
        );
        assert_eq!(dangerous_func_called("SELECT count(*) FROM t"), None);
    }
}
