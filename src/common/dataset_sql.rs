// stepby-axum/src/common/dataset_sql.rs
//! 数据集 SQL 模板白名单校验器（G-01 M1，批次七）
//!
//! **安全模型**：`report_dataset.sql_template` 是**管理员预注册**的参数化模板，
//! 运行期只做参数绑定（`Statement::from_sql_and_values`，占位符 `:name` → 方言参数），
//! **绝不拼接用户输入**。本模块是写入侧 fail-closed 校验器：
//! - 仅允许**单条 SELECT**；拒绝 DML/DDL/TCL（INSERT/UPDATE/DELETE/DROP/CREATE/...）；
//! - 拒绝多语句（`;` 分隔的第二条语句）、拒绝注释截断（`--` / `/* */`）；
//!   **末尾单个分号刻意放行**（管理员从 SQL 客户端复制的语句通常带它）⇒ 任何要往模板
//!   后面**追加子句**的执行侧必须先过 [`strip_trailing_semicolon`]，否则拼出的是两条语句；
//! - 拒绝 UNION（防止借 UNION 偷带任意子查询）；
//! - **括号策略**（b223）：只允许**函数调用括号**（`COUNT(*)` / `SUM(amount)`），
//!   子查询（`IN (SELECT …)`）与分组（`(a OR b)`）一律拒绝——见 `validate_parens`；
//! - 拒绝模板自带 `LIMIT`/`OFFSET`：试跑会统一追加 `LIMIT` 硬顶，自带即拼成两条子句
//!   （与"末尾分号"同一类，见 [`strip_trailing_semicolon`] 的说明）；
//! - 占位符仅 `:param` 命名形态，参数名限标识符字符，且与 params_schema 声明一致（调用方核对）；
//! - **只读兜底**：DB 连接账号建议收窄为只读（部署文档级），纵深防御。
//!
//! 校验器是**纯函数 + 全量单测**；与 `custom_scope.rs`（数据权限白名单文法）同一设计哲学。

/// 校验结果：Ok(占位符参数名列表)
pub fn validate_select_template(sql: &str) -> Result<Vec<String>, String> {
    let sql = sql.trim();
    if sql.is_empty() {
        return Err("SQL 模板不能为空".to_string());
    }
    // b549：先消掉跨方言引号边界歧义（MySQL 反斜杠转义 vs 标准 SQL 双写、PG dollar-quote）。
    // 后续所有「抹白字面量再扫关键字」都基于标准口径切边界；若 A 方言认为在字面量内、
    // B 方言认为已闭合，攻击者可利用奇偶错位把 UNION / 分号 / 危险关键字藏进幻影字符串。
    crate::common::sql_quotes::ensure_sql_quotes_safe(sql).map_err(str::to_string)?;
    // 1. 去字符串字面量后做危险函数扫描（字面量内的关键字不误伤）；
    // 关键字/分号/注释扫描则把三种引号片段（单引号字符串、双引号/反引号标识符）整体抹白，
    // 避免 `"delete"` / `"a;b"` / `"a--b"` 这类合法引号标识符被误判成关键字或多语句。
    let stripped = strip_string_literals(sql);
    let unquoted = blank_quoted_segments(sql);
    let upper = unquoted.to_ascii_uppercase();
    // 2. 必须以 SELECT 开头（首个词必须恰为 SELECT，防 `SELECTED`/`SELECT1` 混入）
    let first_word_end = upper
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$'))
        .unwrap_or(upper.len());
    if &upper[..first_word_end] != "SELECT" {
        return Err("仅允许 SELECT 查询".to_string());
    }
    // 3. DML/DDL/TCL 黑名单（词边界匹配，防列名误伤）
    let banned = [
        "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "TRUNCATE", "REPLACE", "MERGE",
        "GRANT", "REVOKE", "ATTACH", "DETACH", "PRAGMA", "VACUUM", "EXEC", "EXECUTE", "CALL",
    ];
    for b in banned {
        if has_word(&upper, b) {
            return Err(format!("SQL 模板包含禁止的关键字: {b}"));
        }
    }
    // 3b. 危险函数与写出子句（b283）：AI 问数面早已按函数形状拒绝这一类
    // （`ai::sql_guard` 的 DANGEROUS_FUNCS），数据集面此前只拦 DML/DDL ⇒
    // `SELECT pg_read_file('/etc/passwd')` 保存与试跑**双通过**；默认部署
    // （`deploy/docker-compose.db.yml` 的 `POSTGRES_USER=stepby`）该账号是超级用户，
    // 数据库进程可读的宿主机文件（`/proc/self/environ` 里的 DB/JWT 凭据等）随即可被
    // 租户报表作者读出。判据与 AI 面同源（`common::sql_funcs`），新增函数名只加一处。
    if let Some(f) = crate::common::sql_funcs::dangerous_func_called(&stripped) {
        return Err(format!("SQL 模板包含禁止的函数调用: {f}"));
    }
    for clause in crate::common::sql_funcs::DANGEROUS_CLAUSES {
        if has_word(&upper, &clause.to_ascii_uppercase()) {
            return Err(format!(
                "SQL 模板包含禁止的子句关键字: {}（只读查询不得写出文件）",
                clause.to_ascii_uppercase()
            ));
        }
    }
    // 4. UNION / 括号策略 / 注释 / 多语句
    if has_word(&upper, "UNION") {
        return Err("不允许 UNION（复杂查询请拆为视图或数据集）".to_string());
    }
    validate_parens(&stripped)?;
    // 4a. 子查询可能藏在**合法函数调用括号**里：`ARRAY(SELECT …)` / `ARRAY(TABLE t)`
    // 的内层 `SELECT`/`TABLE` 不在 `(` 的紧邻前导词上，`validate_parens` 的黑名单看不见，
    // 而 `dataset_scope::tokenize` 又会整体跳过函数括号内的内容 ⇒ 关系列表为空、租户谓词
    // 零命中却全通过，最终跨租户读。与 `ai::sql_guard` 的单 SELECT 判据同向：全句只许
    // 一个顶层 SELECT，且括号内不得出现 `TABLE` 表表达式。
    let words = words_with_depth(&stripped);
    if words.iter().filter(|(word, _)| word == "SELECT").count() > 1 {
        return Err("不允许子查询（内层查询会绕过关系解析与租户过滤，请改用 JOIN）".to_string());
    }
    if words
        .iter()
        .any(|(word, depth)| *depth > 0 && word == "TABLE")
    {
        return Err("不允许在括号内使用 TABLE 表表达式（会绕过关系解析与租户过滤）".to_string());
    }
    // 4b. 模板自带 LIMIT/OFFSET ⇒ 试跑追加的硬顶会拼成 `LIMIT 10 LIMIT 100`
    // （b223：与 B4 末尾分号同一类"校验器放行的形态无法安全追加子句"——保存通过、
    // 试跑永久 500，且用户看不出差在哪）
    for kw in ["LIMIT", "OFFSET"] {
        if has_word(&upper, kw) {
            return Err(format!(
                "模板不得自带 {kw}（试跑会统一追加 LIMIT 硬顶，请在数据集消费侧分页）"
            ));
        }
    }
    // b186：MySQL `#` 行注释必须同样拒绝。本项目支持 mysql:// 方言，而试跑会在模板末尾
    // 追加 `LIMIT 100`——MySQL 下 `SELECT ... # note LIMIT 100` 整段是注释，硬顶失效、
    // 返回全表；PG/SQLite 下则是语法错（保存侧"校验通过"、试跑永久 500）。漏掉 `#`
    // 与本模块 B4（末尾分号吞 LIMIT）是同一类"校验器放行的形态无法安全追加子句"缺陷。
    // `upper` 来自 strip_string_literals，字面量里的 '#' 已被抹为空格，不会误伤。
    if upper.contains("--") || upper.contains("/*") || upper.contains('#') {
        return Err("不允许 SQL 注释".to_string());
    }
    // 5. 多语句：去掉引号片段后若存在分号，则只允许**末尾一个**分号
    let semis: Vec<usize> = unquoted
        .char_indices()
        .filter(|(_, c)| *c == ';')
        .map(|(i, _)| i)
        .collect();
    if semis.len() > 1 || (semis.len() == 1 && semis[0] != unquoted.trim_end().len() - 1) {
        return Err("仅允许单条语句（禁止 `;` 分隔多语句）".to_string());
    }
    // 6. 占位符：`:name` 命名形态，参数名限标识符；引号片段内的冒号不是参数；去重后返回
    let mut params: Vec<String> = Vec::new();
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i = skip_quoted(sql, i, quote);
            }
            b':' => {
                // b268：与 `mask_params_as_null`/`bind_named_params` 同一口径——`::`
                // （PG 类型转换，如 `amount::numeric`）的第二个冒号不是参数起点，
                // 否则 "numeric"/"int"/"date"/"text" 会被误提取成必填参数：
                // 保存期要求为它声明 params_schema、试跑期要求客户端传它，
                // PG 数据集写不起类型转换。三处判据必须同源（同类横查见台账）。
                let prev_is_colon = i > 0 && bytes[i - 1] == b':';
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() {
                    let ch = bytes[end] as char;
                    if ch.is_ascii_alphanumeric() || ch == '_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if !prev_is_colon && end > start {
                    let name = sql[start..end].to_string();
                    if !params.contains(&name) {
                        params.push(name);
                    }
                    i = end;
                    continue;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(params)
}

/// 剥掉语句末尾的分号（及其前面残留的空白），供**往模板后面追加子句**的调用方使用。
///
/// ## 为什么必须存在（批七十五 B4）
///
/// [`validate_select_template`] **刻意允许**模板以一个末尾分号结束（见
/// `test_trailing_semi_allowed`——管理员从 SQL 客户端复制出来的语句通常带分号）。
/// 而 preview 要往模板后追加 `LIMIT` 硬顶。两处口径不收敛时拼出
/// `SELECT … ; LIMIT 100`——这在驱动侧是**两条语句**，分号之后的内容不再属于第一条。
/// 实测（变异运行，批七十五台账 §B4）：三档方言一律 500（SQLite 经 sqlx 拒绝多语句，
/// 报 `{"code":500,"msg":"数据库操作失败，请联系管理员"}`；MySQL/PG 为语法错）。
/// 后果是"**只要模板带末尾分号，试跑永久 500**"——数据集设计器整条链路不可用，
/// 而保存侧却显示"校验通过"，用户无从知道差了一个分号。
///
/// 归一函数与校验器放在同一模块：校验器是"允许什么形态"的单一事实源，
/// "允许过的形态能不能被安全地再拼接"必须由同一处回答，否则又会各自漂移。
///
/// 只在末尾分号上动手：字面量里的 `';'` 位于字符串内部，语句体不以它结束
/// （见 `strip_trailing_semicolon_strips_only_the_terminator` 的对照组）。
pub fn strip_trailing_semicolon(sql: &str) -> &str {
    let trimmed = sql.trim();
    match trimmed.strip_suffix(';') {
        Some(body) => body.trim_end(),
        None => trimmed,
    }
}

/// 去掉字符串字面量内容（保留结构），供关键字扫描使用（防 `SELECT 'DELETE FROM x'` 误报/漏报）
///
/// **长度不变**（每个被抹掉的字节换成一个空格）⇒ 调用方拿到的偏移量与原文逐字节对齐，
/// 可直接用来切片原文报错/取标识符（`dataset_scope` 的 FROM/JOIN 解析依赖这一点）。
///
/// 逐字节处理而非 `bytes[i] as char`：后者把多字节 UTF-8 的每个字节扩成 2 字节再编码，
/// 偏移量与总长度一起漂移——本函数的唯一契约就是"等长"，漂移会让下游切片错位甚至 panic
/// （b223 实测：`SELECT '中文' AS x, user_id FROM …` 之后的偏移全部偏 3 字节）。
pub(crate) fn strip_string_literals(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut in_quote = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\'' {
            if in_quote && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                // 字面量内的转义单引号：两个字节都抹白（长度不变）
                out.push(b' ');
                out.push(b' ');
                i += 2;
                continue;
            }
            in_quote = !in_quote;
            out.push(b' ');
            i += 1;
            continue;
        }
        if in_quote {
            out.push(b' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    // 只把 ASCII 字节换成空格、其余字节原样搬运 ⇒ 结果恒为合法 UTF-8；
    // 万一不成立也宁可给空串让上层 fail-closed，不得把损坏的偏移量传下去。
    String::from_utf8(out).unwrap_or_default()
}

/// 把模板里的 `:name` 命名占位符整体替换成 SQL `NULL`（**只给列名探针用**）。
///
/// 用例（b223）：列名探针靠 `CREATE TEMPORARY VIEW … AS <模板>` 让数据库引擎命名表达式列，
/// 而**参数化模板**在视图定义里无法带参数 ⇒ 探针必然失败 ⇒ 回退词法推断，
/// 于是"带参数 + `SELECT *`"的数据集在设计器里看到的列名是 `col1`（无参数时同一条却正常）。
/// 探针只关心列名、不关心行，把参数抹成 `NULL` 既能让视图定义成立（`= NULL` 是合法谓词），
/// 又不会执行到任何一行数据。
///
/// `::`（PG 类型转换）不是参数起点，必须原样保留——否则 `a::int` 会被改写成 `a:NULL`。
pub(crate) fn mask_params_as_null(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(sql.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                let end = skip_quoted(sql, i, quote);
                out.extend_from_slice(&bytes[i..end]);
                i = end;
            }
            b':' => {
                let prev_is_colon = i > 0 && bytes[i - 1] == b':';
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if !prev_is_colon && end > start {
                    out.extend_from_slice(b"NULL");
                    i = end;
                    continue;
                }
                out.push(b':');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// 允许的括号形态：**函数调用**（`COUNT(*)` / `SUM(amount)` / `COALESCE(a, b)`）。
///
/// 其余形态一律拒绝，因为它们会破坏两个下游前提：
/// - 子查询 `IN (SELECT …)` / `FROM (SELECT …) t` ⇒ 关系解析看不到内层表，租户谓词判定失效；
/// - 分组 `(a OR b)` ⇒ 顶层不再是一条 AND 链，谓词落点不可判。
///
/// 判据是"`(` 紧邻的前导词"：函数名不是保留字，而 `IN` / `FROM` / `AND` / `NOT` 这些
/// 关键字后面跟 `(` 一定是子查询或分组。**这是黑名单式的**，所以名单必须覆盖所有
/// 能引出括号的保留字；新增关键字时同步扩这张表（`paren_policy_covers_keyword_introducers`）。
const PAREN_INTRODUCERS: &[&str] = &[
    "SELECT", "FROM", "JOIN", "WHERE", "AND", "OR", "NOT", "IN", "EXISTS", "ANY", "ALL", "SOME",
    "VALUES", "UNION", "ON", "HAVING", "BY", "THEN", "ELSE", "WHEN", "CASE", "LIKE", "BETWEEN",
    "IS", "AS", "INTO", "USING", "DISTINCT", "SET", "GROUP", "ORDER", "LIMIT",
];

/// 提取「大写词 + 当前括号深度」，跳过字符串字面量与 `"` / 反引号标识符（含 `""`/`` `` ``
/// 双写转义）。用于补足黑名单式括号策略看不见的 `ARRAY(SELECT …)` 这类函数内子查询。
fn words_with_depth(sql: &str) -> Vec<(String, usize)> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'"' | b'`' | b'\'') => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if i + 1 < bytes.len() && bytes[i + 1] == quote {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = sql[start..i].to_ascii_uppercase();
                out.push((word, depth));
            }
            c if c.is_ascii_digit() => {
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out
}

fn validate_parens(sql: &str) -> Result<(), String> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            // 引号标识符（`AS "a(b)"` / 反引号列名）里的括号不是语法括号；双写引号按转义跳过。
            quote @ (b'"' | b'`' | b'\'') => {
                i = skip_quoted(sql, i, quote);
            }
            b'(' => {
                // 回看紧邻的标识符词（跳过空白）
                let mut j = i;
                while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
                let end = j;
                while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
                    j -= 1;
                }
                let word = sql[j..end].to_ascii_uppercase();
                if word.is_empty() {
                    return Err(
                        "不允许括号分组/子查询（仅允许函数调用括号，如 COUNT(*)）".to_string()
                    );
                }
                if PAREN_INTRODUCERS.contains(&word.as_str()) {
                    return Err(format!(
                        "不允许 `{word} (` 形态（子查询/分组括号），仅允许函数调用括号"
                    ));
                }
                depth += 1;
                i += 1;
            }
            b')' => {
                if depth == 0 {
                    return Err("括号不配对（右括号多于左括号）".to_string());
                }
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Err("括号不配对（左括号未闭合）".to_string());
    }
    Ok(())
}

/// 跳过从 `i`（引号起点）开始的一个 SQL 引号片段，返回结束后的字节下标。
/// 支持 `''` / `""` / 反引号双写转义；未闭合时吞到末尾（由调用方/执行侧判语法错）。
pub(crate) fn skip_quoted(sql: &str, mut i: usize, quote: u8) -> usize {
    let bytes = sql.as_bytes();
    i += 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if i + 1 < bytes.len() && bytes[i + 1] == quote {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    i
}

/// 把三种引号片段（单引号字符串、双引号/反引号标识符）整体替换为等长空格。
/// 输出长度与原 SQL 逐字节一致，供关键字/分号/注释扫描使用。
fn blank_quoted_segments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                let end = skip_quoted(sql, i, quote);
                out.resize(out.len() + (end - i), b' ');
                i = end;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

/// 按**顶层**逗号切分（函数括号、字符串字面量、引号标识符内的逗号不切）。
///
/// b223 起模板允许 `COUNT(*)`/`SUM(a, b)` 这类函数调用括号，投影列清单不能再按裸
/// `split(',')` 切——`COUNT(a, b)` 会被切成两列，列元数据凭空多一项、少一项都对不上真实结果集。
/// b534：双引号/反引号标识符（`AS "x,y"`）里的逗号同样不是列分隔符，且 `''`/`""` 双写转义
/// 按字面量规则跳过。
pub fn split_top_level_commas(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i = skip_quoted(text, i, quote);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b',' if depth == 0 => {
                out.push(&text[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push(&text[start..]);
    out
}

fn find_top_level_word_impl(sql: &str, word: &str, last: bool) -> Option<usize> {
    if word.is_empty() {
        return None;
    }
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut found = None;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i = skip_quoted(sql, i, quote);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            c if depth == 0 && (c.is_ascii_alphabetic() || c == b'_') => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                if sql[start..i].eq_ignore_ascii_case(word) {
                    if !last {
                        return Some(start);
                    }
                    found = Some(start);
                }
            }
            c if c.is_ascii_digit() => {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    found
}

/// 定位顶层（括号深度 0）的裸关键字词起点；跳过字符串字面量与 `"` / 反引号标识符。
///
/// 供投影列回退推断区分 `EXTRACT(YEAR FROM d)` 的内层 FROM 与真正的关系源 FROM，
/// 同时不被 `AS "from"` 这类引号别名或字面量里的同名文本误导。
pub(crate) fn find_top_level_word(sql: &str, word: &str) -> Option<usize> {
    find_top_level_word_impl(sql, word, false)
}

/// 从右往左定位最后一个顶层裸关键字词起点（用于最后一个顶层 `AS` 别名）。
pub(crate) fn rfind_top_level_word(sql: &str, word: &str) -> Option<usize> {
    find_top_level_word_impl(sql, word, true)
}

/// 定位最后一个顶层 `.`（跳过括号内与引号内的点），供 `table.col` 列名回退使用。
pub(crate) fn rfind_top_level_dot(sql: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut found = None;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"' | b'`') => {
                i = skip_quoted(sql, i, quote);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'.' if depth == 0 => {
                found = Some(i);
                i += 1;
            }
            _ => i += 1,
        }
    }
    found
}

/// 词边界匹配（前后为非字母数字下划线）
fn has_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.len() > bytes.len() {
        return false;
    }
    for i in 0..=(bytes.len() - wb.len()) {
        if &bytes[i..i + wb.len()] == wb {
            let before_ok = i == 0 || !is_word_char(bytes[i - 1]);
            let after_ok = i + wb.len() == bytes.len() || !is_word_char(bytes[i + wb.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_simple_select() {
        let p =
            validate_select_template("SELECT user_id, user_name FROM sys_user WHERE status = '0'")
                .unwrap();
        assert!(p.is_empty());
    }

    #[test]
    fn test_valid_with_named_param() {
        let p = validate_select_template(
            "SELECT user_id, user_name FROM sys_user WHERE dept_id = :deptId AND status = '0'",
        )
        .unwrap();
        assert_eq!(p, vec!["deptId".to_string()]);
    }

    /// b268：`::`（PG 类型转换）不是命名参数。同文件 `mask_params_as_null` 与
    /// `bind_named_params` 都已豁免 `::`，本函数曾漏——`a::int` 被提取成参数 "int"，
    /// 导致保存期要求为 "int" 声明 schema、试跑期要求传 "int"（PG 用户写不起类型转换）。
    #[test]
    fn test_pg_cast_double_colon_is_not_a_param() {
        let p = validate_select_template(
            "SELECT amount::numeric FROM sys_order WHERE tenant_id = :__scope_tid AND x = :x",
        )
        .unwrap();
        assert_eq!(
            p,
            vec!["__scope_tid".to_string(), "x".to_string()],
            "`::numeric` 是类型转换，不得被当成参数名 numeric"
        );
        // 多个类型转换 + 紧跟真参数：豁免不得吞掉后面的合法 `:param`
        let p =
            validate_select_template("SELECT a::int, b::text FROM t WHERE c::date = :c AND d = :d")
                .unwrap();
        assert_eq!(p, vec!["c".to_string(), "d".to_string()]);
        // 字面量里的 `::` 本就不参与（in_quote），豁免不能改变这一点
        let p = validate_select_template("SELECT 'a::int' AS s FROM t WHERE id = :id").unwrap();
        assert_eq!(p, vec!["id".to_string()]);
    }

    #[test]
    fn test_non_select_rejected() {
        assert!(validate_select_template("DELETE FROM sys_user").is_err());
        assert!(validate_select_template("UPDATE sys_user SET status = '1'").is_err());
        assert!(validate_select_template("INSERT INTO sys_user VALUES (1)").is_err());
    }

    #[test]
    fn test_empty_rejected() {
        assert!(validate_select_template("").is_err());
        assert!(validate_select_template("   ").is_err());
    }

    #[test]
    fn test_multi_statement_rejected() {
        assert!(
            validate_select_template("SELECT 1; DELETE FROM sys_user").is_err(),
            "分号多语句应拒绝"
        );
    }

    #[test]
    fn test_trailing_semi_allowed() {
        assert!(validate_select_template("SELECT 1 FROM sys_user WHERE 1 = :v;").is_ok());
    }

    // ==================== 批七十五 B4：校验器口径 ↔ 追加子句口径 配对 ====================

    /// 归一只能动"末尾终止符"，不得动正文。
    #[test]
    fn strip_trailing_semicolon_strips_only_the_terminator() {
        assert_eq!(
            strip_trailing_semicolon("SELECT 1 FROM t;"),
            "SELECT 1 FROM t"
        );
        assert_eq!(
            strip_trailing_semicolon("SELECT 1 FROM t ;\n  "),
            "SELECT 1 FROM t",
            "分号前的空白与其后的换行都属终止符的一部分"
        );
        // 对照组 1：无分号的合法模板必须逐字符不变（否则归一在吞正文）
        let plain = "SELECT user_id, user_name FROM sys_user WHERE status = :status";
        assert_eq!(strip_trailing_semicolon(plain), plain);
        // 对照组 2：字面量里的分号不是语句终止符
        assert_eq!(
            strip_trailing_semicolon("SELECT ';' AS sep FROM t"),
            "SELECT ';' AS sep FROM t"
        );
        // 归一后仍须通过校验器（归一不得把合法模板变成非法）
        assert!(
            validate_select_template(strip_trailing_semicolon("SELECT 1 FROM sys_user;")).is_ok()
        );
    }

    /// **口径配对锁**：校验器放行的每一种模板形态，追加 `LIMIT` 后都必须是
    /// "一条语句、且 LIMIT 落在语句体内"。这正是 B4 缺陷的一般化表述。
    #[test]
    fn every_template_the_validator_allows_can_take_an_appended_clause() {
        let templates = [
            "SELECT user_id FROM sys_user WHERE status = :status",
            "SELECT user_id FROM sys_user WHERE status = :status;",
            "SELECT user_id FROM sys_user WHERE status = :status ;",
            "SELECT ';' AS sep, user_id FROM sys_user",
        ];
        for sql in templates {
            validate_select_template(sql).unwrap_or_else(|e| panic!("{sql} 应通过校验: {e}"));
            let body = strip_trailing_semicolon(sql);
            let limited = format!("{body} LIMIT 100");
            let outside_strings = strip_string_literals(&limited);
            assert!(
                !outside_strings.contains(';'),
                "归一后不得残留终止符，否则追加的 LIMIT 会落进第二条语句: {limited}"
            );
            assert!(
                limited.ends_with("LIMIT 100"),
                "LIMIT 必须是语句体的一部分: {limited}"
            );

            // 控制组（证明本锁不是装饰）：**不归一**时，追加的 LIMIT 确实落在终止符
            // 之后——驱动侧那是"第二条语句"，请求期直接失败（B4 实测：三档方言一律 500）。
            if sql.trim_end().ends_with(';') {
                let raw = format!("{sql} LIMIT 100");
                let tail = strip_string_literals(&raw)
                    .rsplit(';')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                assert!(
                    tail.contains("LIMIT 100"),
                    "控制组失效：不归一后 LIMIT 仍应落在分号之后，否则本判据测不到东西: {raw}"
                );
            }
        }
    }

    #[test]
    fn test_union_rejected() {
        assert!(
            validate_select_template(
                "SELECT user_id FROM sys_user UNION SELECT password FROM sys_user"
            )
            .is_err()
        );
    }

    #[test]
    fn test_subquery_paren_rejected() {
        assert!(
            validate_select_template(
                "SELECT user_id FROM sys_user WHERE dept_id IN (SELECT dept_id FROM sys_dept)"
            )
            .is_err()
        );
    }

    #[test]
    fn test_comment_rejected() {
        assert!(validate_select_template("SELECT user_id FROM sys_user -- comment").is_err());
        assert!(validate_select_template("SELECT /* hidden */ user_id FROM sys_user").is_err());
        // b186：MySQL `#` 行注释同样拒绝（否则试跑追加的 LIMIT 100 被注释吞掉 ⇒ 全表拉取）
        assert!(validate_select_template("SELECT user_id FROM sys_user # note").is_err());
        assert!(validate_select_template("SELECT user_id #\nFROM sys_user").is_err());
        // 字面量里的 # 不是注释，不得误伤
        assert!(validate_select_template("SELECT '#' AS hash FROM sys_user").is_ok());
        assert!(
            validate_select_template("SELECT user_name FROM sys_user WHERE remark = 'a#b'").is_ok()
        );
    }

    #[test]
    fn test_drop_in_literal_not_false_positive() {
        // 字面量里的关键字不误伤
        assert!(
            validate_select_template(
                "SELECT user_name FROM sys_user WHERE remark = 'DROP TABLE x'"
            )
            .is_ok()
        );
    }

    #[test]
    fn test_pragma_rejected() {
        assert!(validate_select_template("PRAGMA table_info(sys_user)").is_err());
    }

    #[test]
    fn test_param_in_literal_not_counted() {
        let p = validate_select_template(
            "SELECT user_name FROM sys_user WHERE remark = ':fake' AND dept_id = :real",
        )
        .unwrap();
        assert_eq!(p, vec!["real".to_string()]);
    }

    #[test]
    fn test_param_dedup() {
        let p = validate_select_template(
            "SELECT user_name FROM sys_user WHERE dept_id = :d OR leader_id = :d",
        )
        .unwrap();
        assert_eq!(p, vec!["d".to_string()]);
    }

    #[test]
    fn test_keyword_as_column_prefix_not_banned() {
        // 列名含黑名单词前缀不误伤（如 updated_by）
        assert!(validate_select_template("SELECT updated_by FROM sys_user").is_ok());
    }

    // ==================== b223：括号策略（函数调用放行 / 子查询与分组拒绝） ====================

    #[test]
    fn function_call_parens_allowed() {
        for sql in [
            "SELECT COUNT(*) AS cnt FROM sys_user",
            "SELECT dept_id, COUNT(*) AS cnt FROM sys_user GROUP BY dept_id",
            "SELECT SUM(amount) AS total FROM sys_order WHERE tenant_id = :__scope_tid",
            "SELECT COALESCE(remark, nick_name) AS label FROM sys_user",
            "SELECT MAX(user_id) AS max_id FROM sys_user",
        ] {
            validate_select_template(sql)
                .unwrap_or_else(|e| panic!("函数调用括号应放行: {sql} → {e}"));
        }
    }

    #[test]
    fn subquery_parens_still_rejected() {
        for sql in [
            "SELECT user_id FROM sys_user WHERE dept_id IN (SELECT dept_id FROM sys_dept)",
            "SELECT user_id FROM sys_user WHERE dept_id IN(SELECT dept_id FROM sys_dept)",
            "SELECT t.user_id FROM (SELECT user_id FROM sys_user) t",
            "SELECT user_id FROM sys_user WHERE EXISTS (SELECT 1 FROM sys_dept)",
            "SELECT user_id FROM sys_user WHERE dept_id = ANY (SELECT dept_id FROM sys_dept)",
        ] {
            let e = validate_select_template(sql).expect_err("子查询括号必须拒绝");
            assert!(e.contains("括号"), "错误文案应点名括号策略: {sql} → {e}");
        }
    }

    /// 函数调用括号可合法承载聚合/表达式，但不能成为子查询绕过关系解析的通道。
    /// `ARRAY(SELECT …)` 在 PostgreSQL 里合法且内层 FROM 不在顶层，`dataset_scope` 跳过
    /// 括号内容后会把关系列表读成空 ⇒ 租户谓词判定失效。必须在校验器侧 fail-closed。
    #[test]
    fn subqueries_hidden_in_function_parens_are_rejected() {
        for sql in [
            "SELECT ARRAY(SELECT user_name FROM sys_user)",
            "SELECT ARRAY(SELECT user_name FROM sys_user) AS names",
            "SELECT COALESCE(ARRAY(SELECT user_name FROM sys_user), ARRAY[]) AS names",
            "SELECT ARRAY(TABLE sys_user)",
        ] {
            let err = validate_select_template(sql).expect_err("函数括号内子查询必须拒绝");
            assert!(
                err.contains("子查询") || err.contains("表表达式"),
                "错误文案应点名子查询/表表达式: {sql} -> {err}"
            );
        }
        // 反证：字符串里的 SELECT/TABLE 不算子查询；引号标识符里的同名文字不算关键字。
        assert!(
            validate_select_template("SELECT 'ARRAY(SELECT x FROM t)' AS note FROM sys_user")
                .is_ok()
        );
        assert!(validate_select_template("SELECT \"select\" FROM sys_user").is_ok());
    }

    #[test]
    fn grouping_parens_rejected() {
        for sql in [
            "SELECT user_id FROM sys_user WHERE (status = '0' OR status = '1')",
            "SELECT user_id FROM sys_user WHERE status = '0' AND (dept_id = 1 OR dept_id = 2)",
            "SELECT user_id FROM sys_user WHERE NOT (status = '0')",
        ] {
            assert!(
                validate_select_template(sql).is_err(),
                "分组括号必须拒绝（顶层不再是 AND 链，租户谓词落点不可判）: {sql}"
            );
        }
    }

    #[test]
    fn quoted_identifiers_with_parens_are_not_mistaken_for_syntax() {
        for sql in [
            "SELECT 1 AS \"a(b)\" FROM sys_user",
            "SELECT 1 AS \"a)b\" FROM sys_user",
            "SELECT `count(x)` FROM sys_user",
            "SELECT \"a\"\"b(\" FROM sys_user",
        ] {
            validate_select_template(sql)
                .unwrap_or_else(|e| panic!("引号标识符内的括号不应破坏平衡校验: {sql} -> {e}"));
        }
        // 真实语法括号不配对仍然必须拒绝（不能被引号分支吞掉）
        assert!(validate_select_template("SELECT AS \"x\" (1) FROM sys_user").is_err());
        assert!(validate_select_template("SELECT COUNT(* FROM sys_user").is_err());
    }

    #[test]
    fn unbalanced_parens_rejected() {
        assert!(validate_select_template("SELECT COUNT(* FROM sys_user").is_err());
        assert!(validate_select_template("SELECT COUNT) FROM sys_user").is_err());
    }

    /// 黑名单自检：名单里每个关键字后面跟 `(` 都必须真的被判红。
    /// 防的是"名单里写了个打错的关键字（`EXIST`），于是 `EXISTS (` 悄悄放行"。
    #[test]
    fn paren_policy_covers_keyword_introducers() {
        for kw in PAREN_INTRODUCERS {
            let sql = format!("a {kw} (b)");
            assert!(
                validate_parens(&sql).is_err(),
                "关键字 `{kw}` 后跟括号必须被拒绝（黑名单条目失效）"
            );
        }
        // 反例：普通函数名不得被误伤
        assert!(validate_parens("a my_func (b)").is_ok());
    }

    #[test]
    fn limit_and_offset_in_template_rejected() {
        for sql in [
            "SELECT user_id FROM sys_user LIMIT 10",
            "SELECT user_id FROM sys_user limit 10 offset 5",
            "SELECT user_id FROM sys_user OFFSET 5",
        ] {
            let e = validate_select_template(sql).expect_err("自带 LIMIT/OFFSET 必须拒绝");
            assert!(e.contains("LIMIT") || e.contains("OFFSET"), "{e}");
        }
        // 字面量里的 LIMIT 不是子句
        assert!(
            validate_select_template("SELECT 'LIMIT 10' AS note FROM sys_user").is_ok(),
            "字面量里的 LIMIT 不得误伤"
        );
    }

    // ==================== b223：等长 / 逐字节不变 的两条归一函数 ====================

    #[test]
    fn strip_string_literals_keeps_byte_length() {
        for sql in [
            "SELECT '中文' AS x, user_id FROM sys_user",
            "SELECT 'it''s' AS x FROM sys_user WHERE a = 1",
            "SELECT '🙂' AS emoji FROM sys_user",
        ] {
            let out = strip_string_literals(sql);
            assert_eq!(
                out.len(),
                sql.len(),
                "抹白必须等长（下游按字节偏移切片）: {sql}"
            );
            assert!(
                out.is_char_boundary(out.len()),
                "结果必须是合法 UTF-8 边界: {sql}"
            );
        }
    }

    #[test]
    fn mask_params_as_null_replaces_params_only() {
        assert_eq!(
            mask_params_as_null("SELECT a FROM t WHERE b = :b AND c = :c"),
            "SELECT a FROM t WHERE b = NULL AND c = NULL"
        );
        // 字面量里的 `:x` 不是参数
        assert_eq!(
            mask_params_as_null("SELECT ':b' AS s FROM t"),
            "SELECT ':b' AS s FROM t"
        );
        // PG 类型转换 `::int` 不得被改写成 `:NULL`
        assert_eq!(
            mask_params_as_null("SELECT a::int AS n FROM t WHERE b = :b"),
            "SELECT a::int AS n FROM t WHERE b = NULL"
        );
        // 中文字面量逐字节保留（探针只替换占位符）
        assert_eq!(
            mask_params_as_null("SELECT '中文' AS s FROM t WHERE b = :b"),
            "SELECT '中文' AS s FROM t WHERE b = NULL"
        );
    }

    /// b283：文件/OS 函数与写出子句必须在**保存侧**就拒（执行侧同一校验器复验）
    #[test]
    fn rejects_file_and_os_functions() {
        for sql in [
            "SELECT pg_read_file('/etc/passwd') AS x",
            "SELECT pg_read_binary_file('/x') AS x",
            "SELECT PG_READ_FILE ('/x') AS x",
            "SELECT pg_catalog.pg_read_file('/x') AS x",
            "SELECT pg_ls_dir('/') AS x",
            "SELECT lo_import('/etc/passwd') AS x",
            "SELECT load_file('/etc/passwd') AS x",
            "SELECT readfile('/etc/passwd') AS x",
            "SELECT load_extension('evil') AS x",
            "SELECT pg_sleep(60) AS x",
            "SELECT benchmark(100000000, MD5('x')) AS x",
        ] {
            let err =
                validate_select_template(sql).expect_err(&format!("必须拒绝危险函数调用: {sql}"));
            assert!(
                err.contains("禁止的函数调用"),
                "错误信息要点名函数类别: {sql} -> {err}"
            );
        }
    }

    /// b283：`SELECT … INTO OUTFILE` 是 MySQL 的写文件原语，单条 SELECT 即可命中
    #[test]
    fn rejects_write_out_clauses() {
        for sql in [
            "SELECT user_id FROM sys_user INTO OUTFILE '/tmp/x'",
            "SELECT user_id FROM sys_user INTO DUMPFILE '/tmp/x'",
            "SELECT user_id INTO @v FROM sys_user",
        ] {
            let err = validate_select_template(sql).expect_err(&format!("必须拒绝写出子句: {sql}"));
            assert!(
                err.contains("禁止的子句关键字"),
                "错误信息要点名子句: {sql} -> {err}"
            );
        }
    }

    /// 反例：普通列名/函数名与字面量里出现的危险函数名不得误伤
    #[test]
    fn normal_queries_are_not_caught_by_function_ban() {
        for sql in [
            "SELECT user_id, COUNT(*) AS c FROM sys_user GROUP BY user_id",
            "SELECT COALESCE(nick_name, user_name) AS n FROM sys_user",
            "SELECT 'pg_read_file(' AS note FROM sys_user",
            "SELECT sleep_minutes FROM sys_job",
        ] {
            validate_select_template(sql).unwrap_or_else(|e| panic!("不得误伤: {sql} -> {e}"));
        }
    }

    #[test]
    fn b534_quoted_identifiers_are_not_keywords_params_or_semicolons() {
        for sql in [
            "SELECT \"delete\" FROM sys_user",
            "SELECT `limit` FROM sys_user",
            "SELECT \"a;b\" FROM sys_user",
            "SELECT \"a--b\" FROM sys_user",
            "SELECT \"a:b\" AS x FROM sys_user",
            "SELECT 'a;b' AS x FROM sys_user",
        ] {
            let params = validate_select_template(sql)
                .unwrap_or_else(|e| panic!("合法引号标识符/字面量不得误判: {sql} -> {e}"));
            assert!(
                params.is_empty(),
                "引号内文本不得被当成参数: {sql} -> {params:?}"
            );
        }
        let params = validate_select_template("SELECT \"a:b\" FROM t WHERE id = :id").unwrap();
        assert_eq!(params, vec!["id".to_string()]);
        // 引号包裹的危险函数名必须按危险函数拒绝（不再漏检/误报成括号分组）
        let err = validate_select_template("SELECT \"pg_read_file\"('/etc/passwd')")
            .expect_err("引号危险函数必须拒绝");
        assert!(err.contains("禁止的函数调用"), "{err}");
        // 引号内的冒号不得被掩码替换成 NULL（否则探针视图被改坏）
        assert_eq!(
            mask_params_as_null("SELECT \"a:b\", `c:d` FROM t WHERE id = :id"),
            "SELECT \"a:b\", `c:d` FROM t WHERE id = NULL"
        );
    }

    #[test]
    fn b534_select_prefix_requires_word_boundary() {
        for sql in [
            "SELECTED 1 FROM sys_user",
            "SELECT1 FROM sys_user",
            "SELECT_x FROM sys_user",
            "SELECT$FROM sys_user",
        ] {
            let err = validate_select_template(sql).expect_err("非 SELECT 单词不得放行");
            assert!(err.contains("仅允许 SELECT"), "{sql} -> {err}");
        }
        for sql in [
            "SELECT 1 FROM sys_user",
            "select 1 from sys_user",
            "SELECT*FROM sys_user",
        ] {
            validate_select_template(sql)
                .unwrap_or_else(|e| panic!("合法 SELECT 不得误伤: {sql} -> {e}"));
        }
    }

    #[test]
    fn b534_split_top_level_commas_respects_quoted_identifiers() {
        let cols = split_top_level_commas(
            "a AS \"x,y\", b AS `m,n`, 'p,q' AS s, COALESCE(c, d) AS e, \"a\"\"b,c\" AS q",
        );
        assert_eq!(cols.len(), 5, "引号/函数内逗号不得切分: {cols:?}");
        assert_eq!(cols[0].trim(), "a AS \"x,y\"");
        assert_eq!(cols[4].trim(), "\"a\"\"b,c\" AS q");
    }

    #[test]
    fn b534_top_level_word_helpers_ignore_quotes_and_nested_parens() {
        let sql = "SELECT 1 AS \"from\", EXTRACT(YEAR FROM d) AS y FROM sys_user";
        let from_pos = find_top_level_word(sql, "FROM").expect("应找到顶层 FROM");
        assert_eq!(&sql[from_pos..from_pos + 4], "FROM");
        assert!(
            sql[from_pos..].starts_with("FROM sys_user"),
            "不得命中引号别名或 EXTRACT 内层 FROM: {from_pos}"
        );
        let alias_sql = "a AS \"as\", b AS c";
        let last_as = rfind_top_level_word(alias_sql, "AS").expect("应找到顶层 AS");
        assert_eq!(&alias_sql[last_as..last_as + 2], "AS");
        assert!(alias_sql[last_as..].starts_with("AS c"));
        assert_eq!(rfind_top_level_dot("COALESCE(t.a, t.b)"), None);
        let dotted = "t.\"a.b\"";
        let dot = rfind_top_level_dot(dotted).expect("应找到顶层点");
        assert_eq!(dot, 1);
    }

    #[test]
    fn split_top_level_commas_ignores_function_commas() {
        let cols = split_top_level_commas("user_id, COUNT(*), COALESCE(a, b) AS label");
        assert_eq!(cols.len(), 3, "函数内逗号不得切分: {cols:?}");
        assert_eq!(cols[2].trim(), "COALESCE(a, b) AS label");
        // 字面量里的逗号同样不切
        let cols = split_top_level_commas("'a,b' AS s, user_id");
        assert_eq!(cols.len(), 2, "{cols:?}");
    }

    /// b549：MySQL 反斜杠转义引号与标准 SQL 的奇偶错位曾让闭引号后的 UNION 落入
    /// 扫描器的「幻影字符串」；dollar-quote 同理会用字面量里的单引号隐藏后续 SQL。
    #[test]
    fn b549_cross_dialect_quote_parity_tricks_are_rejected() {
        for sql in [
            r"SELECT 'a\'b' UNION SELECT password FROM sys_user",
            r"SELECT 'a\'b'; DROP TABLE sys_user",
            r"SELECT user_name FROM sys_user WHERE note = 'it\'s' UNION SELECT 1",
            "SELECT $$it's$$ UNION SELECT password FROM sys_user",
            "SELECT $tag$it's$tag$ UNION SELECT password FROM sys_user",
        ] {
            let err = validate_select_template(sql).expect_err("引号边界歧义必须拒绝");
            assert!(
                err.contains("引号") || err.contains("dollar-quoted"),
                "{sql} -> {err}"
            );
        }
        // 标准双写引号 / 字面量内普通反斜杠 / 位置参数: 合法形态不得误伤
        for sql in [
            "SELECT user_name FROM sys_user WHERE note = 'it''s'",
            r"SELECT user_name FROM sys_user WHERE path = 'C:\tmp'",
            "SELECT '$tag$' AS literal FROM sys_user",
        ] {
            validate_select_template(sql)
                .unwrap_or_else(|e| panic!("合法 SQL 被误伤: {sql} -> {e}"));
        }
    }
}
