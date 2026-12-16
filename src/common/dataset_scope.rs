// stepby-axum/src/common/dataset_scope.rs
//! 租户数据集的**行级作用域**强制（b223，解 b217 立案 / b220 定稿的 P1 跨租读）。
//!
//! ## 威胁模型
//!
//! `report_dataset.sql_template` 是设计器作者写的任意 SELECT；数据集行有 `tenant_id`，
//! 租户作者建的数据集以该租户身份执行。而模板**本身不含任何租户谓词**时，
//! `SELECT user_name, password FROM sys_user` 会把**所有租户**的行返回给租户作者
//! ——跨租户读，数据泄露级。校验器（[`crate::common::dataset_sql`]）只管"是不是一条
//! 只读 SELECT"，管不了行级作用域；用户矩阵（`TENANT_FILTER_MATRIX`）是**按 perms 前缀**
//! 登记"服务层接没接过滤"的，既不含任意自定义表、也不回答"这条 SQL 有没有过滤"。
//!
//! ## 判据（三条同时成立才算合规，缺一 fail-closed）
//!
//! 1. 租户数据集（`report_dataset.tenant_id != 0`）引用的**每个带 `tenant_id` 列的关系**
//!    都必须被 `tenant_id = :__scope_tid` 过滤；
//! 2. 过滤必须落在**对该行集生效的位置**：`FROM` 里的首个关系只能靠 `WHERE`，
//!    `JOIN` 进来的关系可靠 `WHERE` 或它自己那条 `ON`（`LEFT JOIN` 把谓词放 `ON`
//!    才不改变语义，放 `WHERE` 会把左表行也筛掉）；
//! 3. 模板里**不允许 `OR`**：校验器禁止分组括号 ⇒ `(a OR b) AND t` 无法表达，
//!    任何 `OR` 都可能让租户谓词只覆盖一个分支（`a OR b AND t` 的优先级是 `a OR (b AND t)`）。
//!
//! `:__scope_tid` 是**服务端保留参数**：执行期由服务端按数据集归属租户注入，
//! 客户端同名参数一律被覆盖——否则"过滤条件在、值由客户端给"等于没过滤。
//!
//! ## 关系分类取自**数据库元数据**，不是手维护的表名单
//!
//! 表有没有 `tenant_id` 列、是不是视图，一律问 `sqlite_master` / `information_schema`。
//! 手维护白名单会随建表漂移，而漂移方向恰好是"新表被当成全局表因而免过滤"——最坏的那种。
//! 视图：DDL 属部署侧可信输入 ⇒ 视图**带** `tenant_id` 列时按普通关系要求过滤；
//! **不带**时 fail-closed 拒绝（行级无法收窄的视图，租户数据集不得直接引用）。
//!
//! 平台数据集（`tenant_id = 0`）不在此判定范围：b183/b186/b206 裁决的跨租统计能力原样保留
//! （租户操作者本来就访问不到平台数据集——`tenant_allowed` 是单向的）。

use std::collections::HashMap;

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, Statement};

use crate::common::dataset_sql::strip_string_literals;

/// 服务端保留参数名：租户数据集的 `tenant_id` 过滤值单点由此注入。
pub const SCOPE_PARAM: &str = "__scope_tid";

/// 关系种类（只关心"能不能在行级收窄"）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationKind {
    Table,
    View,
}

/// 一条关系在数据库里的**事实**（来自元数据，不是登记表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelationFacts {
    pub exists: bool,
    pub kind: RelationKind,
    pub tenant_column: bool,
}

impl RelationFacts {
    #[cfg(test)]
    fn table(tenant_column: bool) -> Self {
        Self {
            exists: true,
            kind: RelationKind::Table,
            tenant_column,
        }
    }

    #[cfg(test)]
    fn view(tenant_column: bool) -> Self {
        Self {
            exists: true,
            kind: RelationKind::View,
            tenant_column,
        }
    }

    fn missing() -> Self {
        Self {
            exists: false,
            kind: RelationKind::Table,
            tenant_column: false,
        }
    }
}

/// 模板里被引用的一条关系。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relation {
    /// 原样写法（可能带 schema 前缀），只用于报错文案
    pub name: String,
    /// 元数据查询用的裸名（`schema.name` 取最后一段）
    pub lookup: String,
    pub alias: Option<String>,
    /// 由 `JOIN` 引入（只有它有 `ON` 可用）
    pub joined: bool,
}

/// `tenant_id = :__scope_tid` 形态的一处命中。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeTerm {
    /// 限定符（`u.tenant_id` 的 `u`），未限定为 `None`
    pub qualifier: Option<String>,
    /// 是否落在 `WHERE` 区间内
    pub in_where: bool,
    /// 落在哪条 JOIN 的 `ON` 区间内（关系下标）
    pub in_join_on: Option<usize>,
    /// 被 `NOT` 修饰（`NOT tenant_id = :x`）——形态命中但语义相反
    pub negated: bool,
}

/// 一次分析的结果（纯词法，不含 DB）。
#[derive(Debug, Clone)]
pub struct Analysis {
    pub relations: Vec<Relation>,
    pub terms: Vec<ScopeTerm>,
    /// 模板里 `:__scope_tid` 出现次数（含落在函数括号内、因而不进 `terms` 的那些）
    pub scope_param_uses: usize,
}

// ==================== 词法 ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokKind {
    Word,
    Comma,
    Dot,
    Eq,
    Colon,
    /// 非空白、非上述类别的单字符（运算符/标点）。b248 P0：`!`/`<`/`>`/`+`/`-` 等
    /// 旧实现一律 `_ => i += 1` 吞掉，导致 `tenant_id != :__scope_tid` 被洗成与
    /// `tenant_id = :__scope_tid` 同形的 token 序列、`analyze` 收为合法 scope 而放行
    /// ——执行期 `!=` 会返回**除本租户外的所有租户行**（跨租越权）。显式产 token 后，
    /// term 收集要求 `tenant_id` 后紧跟 `Eq`，遇 `Op` 即不匹配 ⇒ covered=false 拒绝。
    Op,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    start: usize,
    end: usize,
    /// 仅 `Word` 有值（大写，供关键字比对）
    upper: String,
}

impl Token {
    fn is_word(&self, w: &str) -> bool {
        self.kind == TokKind::Word && self.upper == w
    }

    fn is_any_word(&self, ws: &[&str]) -> bool {
        self.kind == TokKind::Word && ws.iter().any(|w| self.upper == *w)
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_body(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// **只产出深度 0 的 token**：函数调用括号内的内容整体跳过（租户谓词只可能出现在顶层），
/// 引号标识符整体当作一个 `Word`（`FROM "sys_user"` 也能解析）。
fn tokenize(text: &str) -> Vec<Token> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\'' => {
                // 正常路径上已被 strip_string_literals 抹白；稳妥起见仍跳过字面量
                i += 1;
                while i < b.len() {
                    if b[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'"' | b'`' => {
                let quote = c;
                let start = i + 1;
                i += 1;
                while i < b.len() && b[i] != quote {
                    i += 1;
                }
                let end = i.min(b.len());
                if depth == 0 {
                    out.push(Token {
                        kind: TokKind::Word,
                        start,
                        end,
                        upper: text[start..end].to_ascii_uppercase(),
                    });
                }
                i += 1;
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
                out.push(Token {
                    kind: TokKind::Comma,
                    start: i,
                    end: i + 1,
                    upper: String::new(),
                });
                i += 1;
            }
            b'.' if depth == 0 => {
                out.push(Token {
                    kind: TokKind::Dot,
                    start: i,
                    end: i + 1,
                    upper: String::new(),
                });
                i += 1;
            }
            b'=' if depth == 0 => {
                out.push(Token {
                    kind: TokKind::Eq,
                    start: i,
                    end: i + 1,
                    upper: String::new(),
                });
                i += 1;
            }
            b':' if depth == 0 => {
                out.push(Token {
                    kind: TokKind::Colon,
                    start: i,
                    end: i + 1,
                    upper: String::new(),
                });
                i += 1;
            }
            _ if depth == 0 && is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < b.len() && is_ident_body(b[i]) {
                    i += 1;
                }
                out.push(Token {
                    kind: TokKind::Word,
                    start,
                    end: i,
                    upper: text[start..i].to_ascii_uppercase(),
                });
            }
            // b248 P0：空白跳过；其余单字符（! < > + - * / % | & 等）显式产 Op。
            // 不产 Op 会让 `!=` 与 `=` 同形——见 TokKind::Op 的立案注释。
            _ if depth == 0 && !c.is_ascii_whitespace() => {
                out.push(Token {
                    kind: TokKind::Op,
                    start: i,
                    end: i + 1,
                    upper: String::new(),
                });
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// 关系列表之后、可能终止一个子句的关键字。
const CLAUSE_STOP: &[&str] = &[
    "JOIN", "WHERE", "GROUP", "ORDER", "LIMIT", "HAVING", "OFFSET", "UNION", "LEFT", "RIGHT",
    "INNER", "OUTER", "CROSS", "FULL",
];

fn is_alias_stop(t: &Token) -> bool {
    t.kind == TokKind::Word && (t.upper == "AS" || t.is_any_word(CLAUSE_STOP) || t.upper == "ON")
}

/// 一个独立合取项（`tenant_id = :__scope_tid`）之后允许出现的顶层 token。
///
/// 只认子句边界/逻辑连接词/末尾分号；`IS`、`=`、`+`、`)` 等一律不算——
/// 否则 `tenant_id = :__scope_tid IS NOT TRUE` / `... = 0` 这类形态虽然词法上
/// 含 `tenant_id = :__scope_tid`，执行语义却已不是租户等值过滤（跨租读绕过）。
const SCOPE_TERM_TAIL_STOP: &[&str] = &[
    "AND",
    "WHERE",
    "GROUP",
    "ORDER",
    "LIMIT",
    "HAVING",
    "OFFSET",
    "UNION",
    "EXCEPT",
    "INTERSECT",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "CROSS",
    "FULL",
    "NATURAL",
    "WINDOW",
    "FOR",
    "USING",
];

fn is_scope_term_prefix(t: &Token) -> bool {
    t.is_any_word(&["WHERE", "AND", "ON"])
}

/// 校验 scope 等值项的后缀边界：可选 PG 类型转换 `::type` 之后，必须是子句边界、
/// 末尾分号（仅一个且位于最末）或 token 结束；其余（`IS`/链式 `=`/算术等）都拒绝。
fn scope_term_suffix_ok(toks: &[Token], stripped: &str, mut idx: usize) -> bool {
    // 允许 `tenant_id = :__scope_tid::bigint` / `::pg_catalog.int8` 这类不改写等值
    // 语义的尾随转换，但转换后若再接 `= 0` / `IS NOT TRUE` 等仍会被下面的边界检查拒绝。
    while matches!(
        (toks.get(idx), toks.get(idx + 1), toks.get(idx + 2)),
        (Some(c1), Some(c2), Some(ty))
            if c1.kind == TokKind::Colon && c2.kind == TokKind::Colon && ty.kind == TokKind::Word
    ) {
        idx += 3;
        while toks.get(idx).map(|t| t.kind) == Some(TokKind::Dot)
            && toks.get(idx + 1).map(|t| t.kind) == Some(TokKind::Word)
        {
            idx += 2;
        }
    }
    match toks.get(idx) {
        None => true,
        Some(t) if t.kind == TokKind::Word && SCOPE_TERM_TAIL_STOP.contains(&t.upper.as_str()) => {
            true
        }
        Some(t)
            if t.kind == TokKind::Op
                && &stripped[t.start..t.end] == ";"
                && idx + 1 == toks.len() =>
        {
            true
        }
        _ => false,
    }
}

/// 从 `idx` 起解析一条关系（`name[.name] [AS] [alias]`），返回消耗到的下标。
fn parse_relation(text: &str, toks: &[Token], idx: usize) -> Result<(Relation, usize), String> {
    let mut i = idx;
    let Some(head) = toks.get(i).filter(|t| t.kind == TokKind::Word) else {
        return Err("FROM/JOIN 之后缺少表名".to_string());
    };
    let mut name = text[head.start..head.end].to_string();
    i += 1;
    // schema 前缀（`main.sys_user` / `public.sys_user`）：最多一层
    if toks.get(i).map(|t| t.kind) == Some(TokKind::Dot)
        && let Some(second) = toks.get(i + 1).filter(|t| t.kind == TokKind::Word)
    {
        name.push('.');
        name.push_str(&text[second.start..second.end]);
        i += 2;
    }
    let lookup = name.rsplit('.').next().unwrap_or(&name).to_string();
    let mut alias = None;
    if let Some(t) = toks.get(i) {
        if t.is_word("AS") {
            if let Some(a) = toks.get(i + 1).filter(|t| t.kind == TokKind::Word) {
                alias = Some(text[a.start..a.end].to_string());
                i += 2;
            }
        } else if t.kind == TokKind::Word && !is_alias_stop(t) {
            alias = Some(text[t.start..t.end].to_string());
            i += 1;
        }
    }
    Ok((
        Relation {
            name,
            lookup,
            alias,
            joined: false,
        },
        i,
    ))
}

/// 分析一条模板：拒绝 `OR`、解析被引用的关系、收集保留参数命中。
///
/// **纯函数**（不碰 DB）：关系分类由调用方用 [`violations`] 代入。
pub fn analyze(sql: &str) -> Result<Analysis, String> {
    // b549：关系/谓词解析同样建立在字面量抹白之上；直接调用 analyze（绕过
    // validate_select_template）时也必须先拒绝跨方言引号歧义与 dollar-quote。
    crate::common::sql_quotes::ensure_sql_quotes_safe(sql).map_err(str::to_string)?;
    let stripped = strip_string_literals(sql);
    let toks = tokenize(&stripped);
    if toks.iter().any(|t| t.is_word("OR")) {
        return Err(
            "租户数据集的 SQL 不允许 OR（校验器不支持分组括号，OR 会让 tenant_id 过滤只覆盖一个分支）"
                .to_string(),
        );
    }
    // 保留参数出现次数：`:__scope_tid`（按参数名的最大吞并规则，与绑定侧同口径）
    let mut uses = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if t.kind == TokKind::Colon
            && !(i > 0 && toks[i - 1].kind == TokKind::Colon) // PG 的 `::` 转换不是参数
            && let Some(w) = toks.get(i + 1)
            && w.kind == TokKind::Word
            && &stripped[w.start..w.end] == SCOPE_PARAM
        {
            uses += 1;
        }
    }
    let Some(from_idx) = toks.iter().position(|t| t.is_word("FROM")) else {
        // 无 FROM（`SELECT 1 AS one`）：没有行集可泄露
        return Ok(Analysis {
            relations: Vec::new(),
            terms: Vec::new(),
            scope_param_uses: uses,
        });
    };
    let mut relations: Vec<Relation> = Vec::new();
    let (rel, mut i) = parse_relation(&stripped, &toks, from_idx + 1)?;
    relations.push(rel);
    while toks.get(i).map(|t| t.kind) == Some(TokKind::Comma) {
        let (rel, next) = parse_relation(&stripped, &toks, i + 1)?;
        relations.push(rel);
        i = next;
    }
    // WHERE 区间
    let where_range = toks.iter().position(|t| t.is_word("WHERE")).map(|start| {
        let mut end = toks.len();
        for (j, t) in toks.iter().enumerate().skip(start + 1) {
            if t.is_any_word(&["GROUP", "ORDER", "LIMIT", "HAVING", "OFFSET"]) {
                end = j;
                break;
            }
        }
        (start + 1, end)
    });
    // JOIN 关系 + 各自的 ON 区间（元组第一项是关系下标，避免"同序对齐"这种隐式假设）
    let mut join_ons: Vec<(usize, (usize, usize))> = Vec::new();
    let mut idx = i;
    while idx < toks.len() {
        if toks[idx].is_word("JOIN") {
            let (mut rel, next) = parse_relation(&stripped, &toks, idx + 1)?;
            rel.joined = true;
            relations.push(rel);
            let rel_idx = relations.len() - 1;
            idx = next;
            if toks.get(idx).map(|t| t.is_word("ON")).unwrap_or(false) {
                let start = idx + 1;
                let mut end = toks.len();
                for (j, t) in toks.iter().enumerate().skip(start) {
                    if t.is_any_word(CLAUSE_STOP) || t.is_word("ON") {
                        end = j;
                        break;
                    }
                }
                join_ons.push((rel_idx, (start, end)));
                idx = end;
            }
            continue;
        }
        idx += 1;
    }
    // `:__scope_tid` 命中 + 落点
    let mut terms = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if !(t.kind == TokKind::Word && t.upper == "TENANT_ID") {
            continue;
        }
        if toks.get(i + 1).map(|t| t.kind) != Some(TokKind::Eq) {
            continue;
        }
        if toks.get(i + 2).map(|t| t.kind) != Some(TokKind::Colon) {
            continue;
        }
        let Some(name_tok) = toks.get(i + 3) else {
            continue;
        };
        if name_tok.kind != TokKind::Word || &stripped[name_tok.start..name_tok.end] != SCOPE_PARAM
        {
            continue;
        }
        let mut qualifier = None;
        let mut head = i;
        if i >= 2 && toks[i - 1].kind == TokKind::Dot && toks[i - 2].kind == TokKind::Word {
            qualifier = Some(stripped[toks[i - 2].start..toks[i - 2].end].to_string());
            head = i - 2;
        }
        // 谓词必须处在合取项位置：前一个顶层 token 只能是 WHERE/AND/ON，
        // 或 `WHERE/AND/ON NOT`（后者保留为 negated 以输出既有 NOT 专属报错）。
        // 缺此前缀检查会让 `CASE WHEN tenant_id = :__scope_tid THEN ...`、算术表达式
        // 等非过滤位置被当成合法覆盖；缺后缀边界检查则会让 `IS NOT TRUE`、链式 `= 0`
        // 把等值比较变成恒真表达式，造成跨租户读。
        let negated = if head > 0 && toks[head - 1].is_word("NOT") {
            if head < 2 || !is_scope_term_prefix(&toks[head - 2]) {
                continue;
            }
            true
        } else if head > 0 && is_scope_term_prefix(&toks[head - 1]) {
            false
        } else {
            continue;
        };
        if !scope_term_suffix_ok(&toks, &stripped, i + 4) {
            continue;
        }
        let in_where = where_range.map(|(s, e)| i >= s && i < e).unwrap_or(false);
        let in_join_on = join_ons
            .iter()
            .find(|(_, (s, e))| i >= *s && i < *e)
            .map(|(rel_idx, _)| *rel_idx);
        terms.push(ScopeTerm {
            qualifier,
            in_where,
            in_join_on,
            negated,
        });
    }
    Ok(Analysis {
        relations,
        terms,
        scope_param_uses: uses,
    })
}

/// 逐关系判定（把 DB 事实代入后得到的**可证伪结论**）。
///
/// `facts` 以 [`Relation::lookup`] 为键。
pub fn violations(a: &Analysis, facts: &HashMap<String, RelationFacts>) -> Vec<String> {
    let mut out = Vec::new();
    if a.scope_param_uses != a.terms.len() {
        out.push(
            "保留参数 :__scope_tid 只能出现在 `tenant_id = :__scope_tid` 等值过滤中".to_string(),
        );
    }
    if a.terms.iter().any(|t| t.negated) {
        out.push("保留参数 :__scope_tid 不允许被 NOT 修饰（取反即放行他租行）".to_string());
    }
    for (idx, rel) in a.relations.iter().enumerate() {
        let Some(f) = facts.get(&rel.lookup) else {
            out.push(format!("无法确认 `{}` 的表结构", rel.name));
            continue;
        };
        if !f.exists {
            out.push(format!("表或视图不存在：{}", rel.name));
            continue;
        }
        if f.kind == RelationKind::View && !f.tenant_column {
            out.push(format!(
                "租户数据集不可直接引用视图 `{}`（该视图不含 tenant_id 列，无法做行级收窄；\
                 请由平台发布数据集或改用基表）",
                rel.name
            ));
            continue;
        }
        if !f.tenant_column {
            continue; // 全局表（sys_menu / sys_dict_data 等）无需过滤
        }
        let covered = a.terms.iter().any(|t| {
            if t.negated {
                return false;
            }
            let place_ok = t.in_where || t.in_join_on == Some(idx);
            if !place_ok {
                return false;
            }
            match (&t.qualifier, &rel.alias) {
                // 有别名 ⇒ 必须用别名限定（用原表名在 SQL 里本来就非法）
                (Some(q), Some(al)) => q.eq_ignore_ascii_case(al),
                // 无别名 ⇒ 允许裸名或原表名限定
                (Some(q), None) => {
                    q.eq_ignore_ascii_case(&rel.name) || q.eq_ignore_ascii_case(&rel.lookup)
                }
                // 未限定：只有**单关系**模板才无歧义
                (None, _) => a.relations.len() == 1,
            }
        });
        if !covered {
            let hint = if rel.alias.is_some() {
                "（该表有别名，谓词须用别名限定：<别名>.tenant_id = :__scope_tid）"
            } else {
                ""
            };
            out.push(format!(
                "租户数据集必须对 `{}` 加 `tenant_id = :__scope_tid` 过滤（WHERE 或该表的 JOIN ON）{hint}",
                rel.name
            ));
        }
    }
    out
}

/// 读一条关系的事实（`sqlite_master` / `information_schema`，**不是**手维护名单）。
pub async fn describe_relation(
    db: &DatabaseConnection,
    lookup: &str,
) -> Result<RelationFacts, String> {
    if lookup.is_empty()
        || lookup.len() > 128
        || !lookup
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("表名不合法：{lookup}"));
    }
    let backend = db.get_database_backend();
    let (kind_sql, col_sql) = match backend {
        DatabaseBackend::Sqlite => (
            "SELECT type AS t FROM sqlite_master \
             WHERE lower(name) = lower(?) AND type IN ('table','view') LIMIT 1",
            "SELECT name FROM pragma_table_info(?) WHERE lower(name) = 'tenant_id' LIMIT 1",
        ),
        DatabaseBackend::MySql => (
            "SELECT table_type AS t FROM information_schema.tables \
             WHERE table_schema = DATABASE() AND lower(table_name) = lower(?) LIMIT 1",
            "SELECT column_name FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND lower(table_name) = lower(?) \
             AND lower(column_name) = 'tenant_id' LIMIT 1",
        ),
        DatabaseBackend::Postgres => (
            "SELECT table_type AS t FROM information_schema.tables \
             WHERE table_schema = current_schema() AND lower(table_name) = lower($1) LIMIT 1",
            "SELECT column_name FROM information_schema.columns \
             WHERE table_schema = current_schema() AND lower(table_name) = lower($1) \
             AND lower(column_name) = 'tenant_id' LIMIT 1",
        ),
        // `DatabaseBackend` 是 non_exhaustive：未知方言一律 fail-closed（不得读成"无需过滤"）
        _ => return Err("不支持的数据库方言，无法校验数据集行级作用域".to_string()),
    };
    let kind_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            kind_sql,
            [lookup.into()],
        ))
        .await
        .map_err(|e| format!("读取 `{lookup}` 的表元数据失败: {e}"))?;
    let Some(row) = kind_rows.first() else {
        return Ok(RelationFacts::missing());
    };
    let table_type = crate::common::raw_cell::optional_str(row, "t")
        .map_err(|e| format!("读取 `{lookup}` 的表类型失败: {e}"))?
        .unwrap_or_default()
        .to_ascii_uppercase();
    let kind = if table_type.contains("VIEW") {
        RelationKind::View
    } else {
        RelationKind::Table
    };
    let col_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            col_sql,
            [lookup.into()],
        ))
        .await
        .map_err(|e| format!("读取 `{lookup}` 的列元数据失败: {e}"))?;
    let tenant_column = !col_rows.is_empty();
    Ok(RelationFacts {
        exists: true,
        kind,
        tenant_column,
    })
}

/// 执行前/保存前的**唯一**入口：`owner_tid != 0` 时强制行级作用域。
///
/// 返回 `Err(明细)` = 该模板不得在租户数据集上使用（调用方转 400，fail-closed）。
pub async fn enforce(db: &DatabaseConnection, sql: &str, owner_tid: i64) -> Result<(), String> {
    if owner_tid == 0 {
        return Ok(());
    }
    let analysis = analyze(sql)?;
    if analysis.relations.is_empty() {
        return Ok(());
    }
    let mut facts = HashMap::new();
    for rel in &analysis.relations {
        if facts.contains_key(&rel.lookup) {
            continue;
        }
        let f = describe_relation(db, &rel.lookup).await?;
        facts.insert(rel.lookup.clone(), f);
    }
    let problems = violations(&analysis, &facts);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(pairs: &[(&str, RelationFacts)]) -> HashMap<String, RelationFacts> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
    }

    fn check(sql: &str, f: &[(&str, RelationFacts)]) -> Vec<String> {
        let a = analyze(sql).unwrap_or_else(|e| panic!("分析应成功: {e}"));
        violations(&a, &facts(f))
    }

    #[test]
    fn scoped_single_table_passes() {
        let p = check(
            "SELECT user_id, user_name FROM sys_user WHERE tenant_id = :__scope_tid",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(p.is_empty(), "带 scope 的单表模板应合规: {p:?}");
    }

    #[test]
    fn unscoped_single_table_rejected() {
        let p = check(
            "SELECT user_id, user_name FROM sys_user WHERE status = :status",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert_eq!(p.len(), 1, "缺 scope 必须点名: {p:?}");
        assert!(p[0].contains("sys_user"), "{p:?}");
    }

    #[test]
    fn global_table_needs_no_scope() {
        let p = check(
            "SELECT menu_id, menu_name FROM sys_menu",
            &[("sys_menu", RelationFacts::table(false))],
        );
        assert!(p.is_empty(), "全局表不需要过滤: {p:?}");
    }

    #[test]
    fn alias_qualified_scope_passes_and_unqualified_is_ambiguous() {
        // 单表 + 别名：必须用别名
        let p = check(
            "SELECT u.user_name FROM sys_user u WHERE u.tenant_id = :__scope_tid",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(p.is_empty(), "{p:?}");
        // 两表：未限定谓词有歧义，不算覆盖
        let p = check(
            "SELECT u.user_name, d.dept_name FROM sys_user u JOIN sys_dept d ON u.dept_id = d.dept_id \
             WHERE tenant_id = :__scope_tid",
            &[
                ("sys_user", RelationFacts::table(true)),
                ("sys_dept", RelationFacts::table(true)),
            ],
        );
        assert!(!p.is_empty(), "多表未限定必须拒绝: {p:?}");
    }

    #[test]
    fn join_on_covers_joined_relation() {
        let p = check(
            "SELECT u.user_name, o.title FROM sys_user u \
             LEFT JOIN sys_oper_log o ON u.user_id = o.oper_user_id AND o.tenant_id = :__scope_tid \
             WHERE u.tenant_id = :__scope_tid",
            &[
                ("sys_user", RelationFacts::table(true)),
                ("sys_oper_log", RelationFacts::table(true)),
            ],
        );
        assert!(
            p.is_empty(),
            "LEFT JOIN 的 ON 谓词应覆盖被 join 的表: {p:?}"
        );
    }

    #[test]
    fn join_predicate_in_on_does_not_cover_driving_table() {
        let p = check(
            "SELECT u.user_name, o.title FROM sys_user u \
             JOIN sys_oper_log o ON u.user_id = o.oper_user_id AND o.tenant_id = :__scope_tid",
            &[
                ("sys_user", RelationFacts::table(true)),
                ("sys_oper_log", RelationFacts::table(true)),
            ],
        );
        assert!(
            p.iter().any(|m| m.contains("sys_user")),
            "FROM 里的表只能靠 WHERE，ON 不算: {p:?}"
        );
    }

    #[test]
    fn or_is_rejected_outright() {
        let e = analyze("SELECT 1 FROM sys_user WHERE tenant_id = :__scope_tid OR 1 = 1")
            .expect_err("含 OR 必须拒绝");
        assert!(e.contains("OR"), "{e}");
    }

    #[test]
    fn negated_or_misplaced_scope_param_rejected() {
        // NOT 取反
        let p = check(
            "SELECT user_id FROM sys_user WHERE NOT tenant_id = :__scope_tid",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(p.iter().any(|m| m.contains("NOT")), "{p:?}");
        // 保留参数用在别处：出现次数与命中数不等
        let p = check(
            "SELECT user_id FROM sys_user WHERE status = :__scope_tid",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(
            p.iter().any(|m| m.contains("只能出现在")),
            "错位使用保留参数必须点名: {p:?}"
        );
    }

    #[test]
    fn b534_scope_term_requires_conjunct_prefix_and_clause_boundary() {
        // 高危绕过面：等值成立后追加布尔/算术操作，执行语义不再是租户过滤。
        for (label, sql) in [
            (
                "is_not_true",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid IS NOT TRUE",
            ),
            (
                "is_false",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid IS FALSE",
            ),
            (
                "is_null",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid IS NULL",
            ),
            (
                "chained_eq",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid = 0",
            ),
            (
                "arithmetic_suffix",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid + 100",
            ),
            (
                "non_conjunct_prefix",
                "SELECT user_id FROM sys_user WHERE CASE WHEN tenant_id = :__scope_tid THEN 1 ELSE 1 END = 1",
            ),
            (
                "after_and_bad_suffix",
                "SELECT user_id FROM sys_user WHERE status = '0' AND tenant_id = :__scope_tid IS NOT TRUE",
            ),
        ] {
            let p = check(sql, &[("sys_user", RelationFacts::table(true))]);
            assert!(
                !p.is_empty(),
                "{label} 不得当作合法租户过滤（跨租越权）: {p:?}"
            );
        }
        // 对照正控：子句边界（AND / ORDER BY / 末尾分号）与合法 PG 类型转换仍须合规。
        for (label, sql) in [
            (
                "and_boundary",
                "SELECT user_id FROM sys_user WHERE status = '0' AND tenant_id = :__scope_tid AND user_name = 'x'",
            ),
            (
                "order_boundary",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid ORDER BY user_id",
            ),
            (
                "trailing_semicolon",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid;",
            ),
            (
                "pg_cast_suffix",
                "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid::bigint",
            ),
        ] {
            let p = check(sql, &[("sys_user", RelationFacts::table(true))]);
            assert!(p.is_empty(), "{label} 应保持合规: {p:?}");
        }
    }

    #[test]
    fn b248_comparison_operators_never_pass_as_scope() {
        // b248 P0：`!=` 旧实现被 tokenizer 吞掉 `!` 后与 `=` 同形 ⇒ analyze 收为合法
        // scope、violations 为空 ⇒ 模板保存通过，执行期 `tenant_id != :__scope_tid`
        // 返回除本租户外的所有行（跨租越权）。所有非等值比较运算符都必须被拒绝。
        for (label, sql) in [
            (
                "ne",
                "SELECT user_id FROM sys_user WHERE tenant_id != :__scope_tid",
            ),
            (
                "lt",
                "SELECT user_id FROM sys_user WHERE tenant_id < :__scope_tid",
            ),
            (
                "gt",
                "SELECT user_id FROM sys_user WHERE tenant_id > :__scope_tid",
            ),
            (
                "le",
                "SELECT user_id FROM sys_user WHERE tenant_id <= :__scope_tid",
            ),
            (
                "ge",
                "SELECT user_id FROM sys_user WHERE tenant_id >= :__scope_tid",
            ),
        ] {
            let p = check(sql, &[("sys_user", RelationFacts::table(true))]);
            assert!(
                !p.is_empty(),
                "{label} 比较运算符不得当作合法 scope 放行（跨租越权）: {p:?}"
            );
            assert!(
                p.iter()
                    .any(|m| m.contains("sys_user") || m.contains("只能出现在")),
                "{label} 必须点名缺过滤或参数错位: {p:?}"
            );
        }
        // 对照正控：等值 `=` 仍必须合规（防止把合法形态一并误伤）
        let p = check(
            "SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(p.is_empty(), "等值 scope 必须仍合规: {p:?}");
    }

    #[test]
    fn view_without_tenant_column_rejected() {
        let p = check(
            "SELECT * FROM v_user_summary",
            &[("v_user_summary", RelationFacts::view(false))],
        );
        assert!(p.iter().any(|m| m.contains("视图")), "{p:?}");
    }

    #[test]
    fn missing_relation_rejected() {
        let p = check(
            "SELECT user_id FROM sys_usre WHERE tenant_id = :__scope_tid",
            &[("sys_usre", RelationFacts::missing())],
        );
        assert!(p.iter().any(|m| m.contains("不存在")), "{p:?}");
    }

    #[test]
    fn select_without_from_passes() {
        let a = analyze("SELECT 1 AS one").expect("应能分析");
        assert!(a.relations.is_empty());
        assert!(violations(&a, &facts(&[])).is_empty());
    }

    #[test]
    fn schema_prefix_and_comma_join_supported() {
        let p = check(
            "SELECT u.user_name, d.dept_name FROM main.sys_user u, sys_dept d \
             WHERE u.tenant_id = :__scope_tid AND d.tenant_id = :__scope_tid",
            &[
                ("sys_user", RelationFacts::table(true)),
                ("sys_dept", RelationFacts::table(true)),
            ],
        );
        assert!(p.is_empty(), "schema 前缀 + 逗号连接应被解析: {p:?}");
    }

    #[test]
    fn aggregate_parens_do_not_confuse_relation_parsing() {
        let p = check(
            "SELECT dept_id, COUNT(*) AS cnt FROM sys_user WHERE tenant_id = :__scope_tid GROUP BY dept_id",
            &[("sys_user", RelationFacts::table(true))],
        );
        assert!(p.is_empty(), "函数括号内的逗号不应被当成关系分隔: {p:?}");
    }

    #[test]
    fn three_valued_bind_flows() {
        // 关系事实缺失（读不到）与不存在必须区分：前者报"无法确认"，后者报"不存在"
        let a = analyze("SELECT user_id FROM sys_user WHERE tenant_id = :__scope_tid")
            .expect("应能分析");
        let p = violations(&a, &facts(&[]));
        assert!(p.iter().any(|m| m.contains("无法确认")), "{p:?}");
    }
}
