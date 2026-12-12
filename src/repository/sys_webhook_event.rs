// stepby-axum/src/repository/sys_webhook_event.rs
//! WebHook 事件目录（sys_webhook_event 表）数据访问层
//!
//! 提供事件目录分页（过滤 + 动态排序白名单）、按 event_key 存在性校验
//! （订阅字段写入前的合法性闸门）。

use sea_orm::sea_query::Expr;
use sea_orm::*;

use crate::common::like_contains;
use crate::common::sort::SortOrder;
use crate::entity::sys_webhook_event::{Column, Entity as SysWebhookEvent, Model};

/// 事件目录 Repository
#[derive(Clone)]
pub struct SysWebhookEventRepository {
    db: DatabaseConnection,
}

impl SysWebhookEventRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// 底层连接（b478：审计需要同事务读 before / 写 audit_change）
    pub fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// 按主键查询目录事件（b478：审计 before 快照）
    pub async fn find_by_id(&self, id: i64) -> Result<Option<Model>, DbErr> {
        SysWebhookEvent::find_by_id(id).one(&self.db).await
    }

    /// 按主键查询（**走调用方传入的连接/事务**）。
    ///
    /// b478：审计要求 before 在**同一事务内**读——用 `&self.db` 会另开一条连接，
    /// 既读不到未提交状态，也会在事务持有期间额外占一条池连接（实测把连接池
    /// 打满后本条链路直接 503 `Connection pool timed out`）。
    pub async fn find_by_id_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        id: i64,
    ) -> Result<Option<Model>, DbErr> {
        SysWebhookEvent::find_by_id(id).one(conn).await
    }

    /// 更新 enabled（**走调用方传入的连接/事务**，与 `update_enabled` 同语义）。
    pub async fn update_enabled_conn<C: ConnectionTrait>(
        &self,
        conn: &C,
        id: i64,
        enabled: &str,
    ) -> Result<u64, DbErr> {
        let res = SysWebhookEvent::update_many()
            .col_expr(Column::Enabled, Expr::value(enabled.to_string()))
            .filter(Column::Id.eq(id))
            .exec(conn)
            .await?;
        Ok(res.rows_affected)
    }

    /// 分页查询事件目录（可选 event_key 模糊 / name 模糊 / enabled 精确过滤 + 动态排序）
    pub async fn find_page_filtered(
        &self,
        offset: u64,
        limit: u64,
        event_key: Option<&str>,
        name: Option<&str>,
        enabled: Option<&str>,
        sort: Option<SortOrder<Column>>,
    ) -> Result<(Vec<Model>, u64), DbErr> {
        let mut query = SysWebhookEvent::find();
        // b132：与全仓 28 个 repository 同口径——模糊匹配必须走 like_escape。
        // 原 `.contains()` 把用户输入原样拼进 LIKE：搜一个 `%` 就命中整张表
        // （`%%%`），计数与分页跟着失真；这里统一转义（`_` 的取舍见 like_escape 文档）。
        if let Some(k) = event_key.filter(|s| !s.trim().is_empty()) {
            query = query.filter(Column::EventKey.like(like_contains(k.trim())));
        }
        if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
            query = query.filter(Column::Name.like(like_contains(n.trim())));
        }
        if let Some(e) = enabled.filter(|s| !s.trim().is_empty()) {
            query = query.filter(Column::Enabled.eq(e.trim()));
        }
        let total = query.clone().count(&self.db).await?;
        let query = match sort {
            Some(s) => query.order_by(s.column, s.dir).order_by_asc(Column::Id),
            None => query.order_by_asc(Column::Id),
        };
        let rows = query.offset(offset).limit(limit).all(&self.db).await?;
        Ok((rows, total))
    }

    /// 按 event_key 查询目录事件（存在性校验 / 样例构造）
    pub async fn find_by_event_key(&self, event_key: &str) -> Result<Option<Model>, DbErr> {
        SysWebhookEvent::find()
            .filter(Column::EventKey.eq(event_key))
            .one(&self.db)
            .await
    }

    /// 按 event_key 批量查询目录事件（订阅写入前的批量合法性闸门）
    ///
    /// 订阅校验一次最多 `MAX_SUBSCRIBED_EVENT_KEYS` 个键，逐键查询会把一次保存变成
    /// N 次往返；目录键是精确匹配，`is_in` 与逐键 `eq` 结果集合相同。
    pub async fn find_by_event_keys(&self, event_keys: &[String]) -> Result<Vec<Model>, DbErr> {
        if event_keys.is_empty() {
            return Ok(Vec::new());
        }
        SysWebhookEvent::find()
            .filter(Column::EventKey.is_in(event_keys.to_vec()))
            .all(&self.db)
            .await
    }

    /// 更新目录事件 enabled（目录下架展示并拒绝新订阅；派发链不查目录，存量 hook 不中断）
    ///
    /// 返回影响行数（0 = 事件不存在，由调用方转 404）。
    pub async fn update_enabled(&self, id: i64, enabled: &str) -> Result<u64, DbErr> {
        let res = SysWebhookEvent::update_many()
            .col_expr(Column::Enabled, Expr::value(enabled.to_string()))
            .filter(Column::Id.eq(id))
            .exec(&self.db)
            .await?;
        Ok(res.rows_affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::prod_scan::{self, Comments, Scan};
    use crate::entity::sys_webhook_event::ActiveModel;
    use crate::repository::test_support::migrated_db;

    async fn seeded_repo() -> SysWebhookEventRepository {
        let db = migrated_db().await.unwrap();
        let repo = SysWebhookEventRepository::new(db.clone());
        for (key, name) in [
            ("b132probe.alpha", "b132 探针甲"),
            ("b132probe.beta", "b132 探针乙"),
            ("b132probe.gamma", "b132 探针丙"),
        ] {
            SysWebhookEvent::insert(ActiveModel {
                event_key: Set(key.to_string()),
                name: Set(name.to_string()),
                description: Set(None),
                payload_example: Set(None),
                enabled: Set("1".to_string()),
                created_at: Set(None),
                updated_at: Set(None),
                ..Default::default()
            })
            .exec(&db)
            .await
            .unwrap();
        }
        repo
    }

    /// 通配符注入：`%` 搜索不得枚举全表（缺陷形状的活体对照 + 修复后的两条通道）
    #[tokio::test]
    async fn wildcard_search_cannot_enumerate_the_whole_table() {
        let repo = seeded_repo().await;
        let total_rows = SysWebhookEvent::find().count(&repo.db).await.unwrap();
        assert!(
            total_rows >= 3,
            "夹具必须真的有多行（种子事件 + 3 条探针），否则「没有匹配」证明不了任何事"
        );

        // 缺陷形状的活体对照：未转义的 LIKE 会被一个 `%` 命中整表。
        // 没有这一条，被测路径返回 0 行也可能是「表本来就空」或「条件写坏了」。
        let unescaped = SysWebhookEvent::find()
            .filter(Column::EventKey.contains("%"))
            .count(&repo.db)
            .await
            .unwrap();
        assert_eq!(unescaped, total_rows, "未转义 `%` 必须命中整表");

        // 修复后的仓库路径：event_key / name 两条通道都不得被通配符放大。
        let (rows, total) = repo
            .find_page_filtered(0, 20, Some("%"), None, None, None)
            .await
            .unwrap();
        assert_eq!(
            (rows.len() as u64, total),
            (0, 0),
            "event_key 通道被 `%` 枚举"
        );
        let (rows, total) = repo
            .find_page_filtered(0, 20, None, Some("%"), None, None)
            .await
            .unwrap();
        assert_eq!((rows.len() as u64, total), (0, 0), "name 通道被 `%` 枚举");
    }

    /// 正常关键字搜索照常可用（转义不得把真结果一起挡掉）
    #[tokio::test]
    async fn normal_keyword_search_still_returns_matching_rows() {
        let repo = seeded_repo().await;
        let (rows, total) = repo
            .find_page_filtered(0, 20, Some("b132probe."), None, None, None)
            .await
            .unwrap();
        assert_eq!(total, 3, "前缀搜索应命中 3 条探针");
        assert_eq!(
            rows.len() as u64,
            total,
            "total 与实际行数必须一致（分页契约）"
        );

        let (rows, total) = repo
            .find_page_filtered(0, 20, None, Some("探针乙"), None, None)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].event_key, "b132probe.beta");

        // 组合条件（精确 event_key + enabled）不受转义改动影响
        let (_, total) = repo
            .find_page_filtered(0, 20, Some("b132probe.alpha"), Some("1"), None, None)
            .await
            .unwrap();
        assert_eq!(total, 1);
    }

    /// 判据：一行归一化文本里有哪些「Repository 模糊搜索未走 like_contains」的违规
    ///
    /// 三条腿：① `Column::*.contains(`（SeaORM 自带 `%value%` 拼接，无法转义）；
    /// ② `.like(...)` 的实参里出现 `format!` 却没有 `like_contains`；
    /// ③ 裸 SQL 里用反斜杠当转义符（`ESCAPE '\'` 在 MySQL 下是语法错误）。
    /// `.like` 按**括号配对**取整段实参，所以 rustfmt 折行不会让它失效（行级判据会被排版骗过）。
    ///
    /// b309：判据从「用了 `like_escape`」升级为「用了 `like_contains`」。旧判据只要看见
    /// `like_escape(` 就放行，于是全仓 62 处「转义了模式却从不声明 ESCAPE」全部通过——
    /// 而 SQLite（默认部署档）的 LIKE 没有默认转义符，`!%` 会被当成"字面 `!` + 任意串"，
    /// 比不转义更糟。**转义与 ESCAPE 必须成对，判据就该钉在成对的那个函数上**。
    fn fuzzy_violations(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        // 第一版把 needle 写成 `Column::` 紧跟 `.contains(`（漏了列名本身）
        // ⇒ 结构上永远打不中，而真实树照样全绿。判据必须先被自己的正控抓到。
        let contains_re = regex::Regex::new(r"Column::[A-Za-z0-9_]+\s*\.\s*contains\s*\(").unwrap();
        for m in contains_re.find_iter(text) {
            let start = text[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let end = text[m.end()..]
                .find('\n')
                .map(|i| m.end() + i)
                .unwrap_or(text.len());
            out.push(format!("Column::*.contains: {}", text[start..end].trim()));
        }
        let mut from = 0usize;
        while let Some(pos) = text[from..].find(".like(").map(|i| from + i) {
            let open = pos + ".like".len();
            let mut depth = 0i32;
            let mut close = None;
            for (off, ch) in text[open..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(open + off);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(close) = close else {
                out.push(format!(
                    ".like( 实参括号未闭合（采集面坏了）: {}",
                    text[pos..(pos + 80).min(text.len())].trim()
                ));
                break;
            };
            let arg = &text[open + 1..close];
            if arg.contains("format!(") && !arg.contains("like_contains(") {
                out.push(format!(
                    ".like(format! 未走 like_contains（转义与 ESCAPE 必须成对）: {}",
                    &text[pos..(close + 1).min(text.len())]
                ));
            }
            from = close + 1;
        }
        out
    }

    /// 模糊匹配契约的**有意例外**（逐条带理由 + 登记后必须命中）。
    ///
    /// 只有"同一契约下的明确取舍"才配进这张表；登记项在真实语料里若已不存在，
    /// 下方用例会判红（语料变了而登记留在表里 = 给未来同类缺陷留了后门）。
    const FUZZY_ALLOWLIST: &[(&str, &str, &str)] = &[(
        "src/service/data_rule_service.rs",
        // 判据报出的违规串从 `.like(` 起算（不含接收者 `field_expr.`），
        // 登记串必须与那个形状逐字对齐，否则"登记了却永远不命中"。
        r#".like(format!("%{}%", r.rule_value.as_deref().unwrap_or("")))"#,
        "b74 B2：数据规则 like 的 rule_value 由管理员编写，`%` 是**有意**的通配符；\
         且 like_escape 的 100 字符兜底会砍掉 500 字符规则能力（写入侧另有 RULE_VALUE_MAX 上限）",
    )];

    /// 裸 SQL 用反斜杠当 LIKE 转义符的形态：源码里 `ESCAPE '\\'`（普通字符串两个字面反斜杠）
    /// 或 `ESCAPE '\'`（raw string）。两种都判违规——MySQL 把 `\'` 当转义引号，
    /// 字面量未终止 ⇒ 语句语法错误；SQLite/PG 又各自不同。只有 `!` 三方言同字节。
    fn has_backslash_escape(text: &str) -> bool {
        text.contains(r"ESCAPE '\\'") || text.contains(r"ESCAPE '\'")
    }

    /// 形状锁：模糊搜索必须走 `like_contains`（转义 + ESCAPE 成对）
    ///
    /// 采集面 = `src` 生产码视图（剥 `#[cfg(test)]`、注释置空）里的 **`src/repository/*.rs`
    /// ∪ `src/service/*.rs`**。真实树必须 0 违规；`fuzzy_violation_detector_is_falsifiable`
    /// 钉住判据本身能转红。
    ///
    /// b239：此前只扫 repository，service 层 3 处 `Column::*.contains()`（报表数据集/看板
    /// 的 name/code 搜索）从未进面——同一契约在另一层有 3 份副本却零守卫。
    /// b309：判据从 `like_escape` 收紧到 `like_contains`（只转义不声明 ESCAPE 在 SQLite
    /// 档下等于搜索失效），并新增裸 SQL 转义符判据（见下方 `raw_escape_sites`）。
    #[test]
    fn fuzzy_search_must_go_through_like_contains_across_layers() {
        let cfg = Scan::default();
        let repos: Vec<prod_scan::ProdFile> = prod_scan::prod_files(&cfg)
            .into_iter()
            .filter(|f| f.rel.starts_with("src/repository/") || f.rel.starts_with("src/service/"))
            .collect();
        // 采集面自证：少扫了文件与「扫完是干净的」在报告里同形。
        prod_scan::require_volume(&repos, 95, 30_000, "repository+service 模糊搜索形状锁");

        let mut violations = Vec::new();
        let mut allow_hits = vec![0usize; FUZZY_ALLOWLIST.len()];
        let mut like_sites = 0usize;
        for f in &repos {
            let text = f.text();
            like_sites += text.matches(".like(").count() + text.matches(".contains(").count();
            for v in fuzzy_violations(&text) {
                match FUZZY_ALLOWLIST
                    .iter()
                    .position(|(rel, needle, _)| f.rel == *rel && v.contains(needle))
                {
                    Some(i) => allow_hits[i] += 1,
                    None => violations.push(format!("{}: {}", f.rel, v)),
                }
            }
        }
        assert!(
            like_sites >= 40,
            "LIKE/CONTAINS 调用点只数到 {like_sites} 处（下限 40）⇒ 判据的采集面坏了，不是「没有违规」"
        );
        for (i, (rel, _, why)) in FUZZY_ALLOWLIST.iter().enumerate() {
            assert!(
                allow_hits[i] > 0,
                "白名单登记未命中（{rel}）：{why} —— 语料已变，请复核后删除或更新登记"
            );
        }
        assert!(
            violations.is_empty(),
            "Repository/Service 模糊搜索必须走 like_contains（{} 处）:\n{}",
            violations.len(),
            violations.join("\n")
        );

        // ④ 裸 SQL 的转义符：源码里出现 `ESCAPE '\\'`（Rust 字面量 ⇒ SQL 里是单反斜杠）
        // 在 MySQL 档下是**语法错误**——`\'` 被当成转义引号，字面量未终止。
        // 采集面故意扩到**全部生产文件**：裸 SQL 不只在 repository/service（迁移、备份、
        // 报表 SQL 都可能有），只扫两层会留下同一判据的第三份副本。
        let all = prod_scan::prod_files(&cfg);
        let mut raw_escape: Vec<String> = Vec::new();
        for f in &all {
            let text = f.text();
            if has_backslash_escape(&text) {
                raw_escape.push(f.rel.clone());
            }
        }
        assert!(
            raw_escape.is_empty(),
            "裸 SQL 的 LIKE 转义符必须用 '!'（反斜杠在 MySQL 下是语法错误）：{raw_escape:?}"
        );
    }

    /// 形状锁自检：双向 + 排版无关 + 注释/集合 `contains` 不误报
    #[test]
    fn fuzzy_violation_detector_is_falsifiable() {
        let cfg = Scan {
            comments: Comments::Blank,
            ..Scan::default()
        };
        // 缺陷形状（第二条故意折行）必须被抓
        let bad = r#"fn f() {
    let a = Column::Name.contains(k);
    let b = Column::EventKey
        .like(format!("%{}%", raw));
}
"#;
        let hits = fuzzy_violations(&prod_scan::normalize(bad, &cfg).join("\n"));
        assert_eq!(hits.len(), 2, "两类违规各一条，实测 {hits:?}");
        assert!(hits[0].contains("Column::*.contains"));
        assert!(hits[1].contains(".like(format! 未走 like_contains"));

        // 合规反例：转义后 / 集合 contains / 注释里的字面量都不得报
        let good = r#"fn f() {
    // 历史写法 Column::Name.contains(k) 已废弃
    let a = Column::Name.like(like_contains(k));
    let b = held.contains(&id);
    let c = format!("%{}%", like_escape(name));
    let d = Column::Name.eq(k);
}
"#;
        let text = prod_scan::normalize(good, &cfg).join("\n");
        assert_eq!(fuzzy_violations(&text), Vec::<String>::new());

        // 同一行从注释改成代码就必须红（证明上面「不误报」不是把整类形态一起关了）
        let same_line_as_code = "fn f() {\n    let a = Column::Name.contains(k);\n}\n";
        assert_eq!(
            fuzzy_violations(&prod_scan::normalize(same_line_as_code, &cfg).join("\n")).len(),
            1
        );

        // ④ 裸 SQL 转义符：两种源码写法都要被抓，`!` 必须放行（双向自证）
        assert!(
            has_backslash_escape(r#"q.push_str(" AND name LIKE ? ESCAPE '\\'");"#),
            "普通字符串形态（两个字面反斜杠）必须被抓"
        );
        assert!(
            has_backslash_escape(r#"q.push_str(r" AND name LIKE ? ESCAPE '\'");"#),
            "raw string 形态（单反斜杠）必须被抓"
        );
        assert!(
            !has_backslash_escape(r#"q.push_str(" AND name LIKE ? ESCAPE '!'");"#),
            "`!` 是合规形态，不得误报"
        );
    }

    /// b311：对**转义过用户输入**的裸 SQL LIKE（同上下文出现 `like_escape(`），
    /// 占位符与 ESCAPE 必须在同字面量成对。
    ///
    /// b309 的 fuzzy_violations 只认链式 `.like(`（LikeExpr 自带 escape），裸 SQL 整族
    /// 从采集面逃逸：`sys_notice_read` 把 `like_escape(sv)` 生成的 pattern 拼进 `LIKE {}`，
    /// 却没配对 ESCAPE —— SQLite（默认部署档） LIKE 没有默认转义符，`sys!_user` 匹配不到
    /// `sys_user`，比不转义更糟。
    ///
    /// 判据刻意**不**覆盖"没转义输入"的 LIKE（如 `perms LIKE {}` 前缀匹配、审计关键词
    /// 查询）——它们没有 `!` 转义符需要声明，强求 ESCAPE 是误报。故只对含 `like_escape(`
    /// 调用的文件检查其裸 SQL LIKE 字面量；与转义符取值（LIKE_ESCAPE_CHAR 单源）解耦，
    /// 不写死 `'!'`。
    #[test]
    fn raw_sql_like_placeholders_declare_escape() {
        /// 返回缺失 ESCAPE 的裸 SQL LIKE 字面量。按每个 LIKE 分别判定：ESCAPE 必须出现在
        /// 该 LIKE 之后、下一个 LIKE 之前（多谓词共用一个字符串时不能"一处声明替另一处"）。
        fn missing<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
            let mut out = Vec::new();
            for line in lines {
                let mut rest = line;
                while let Some(a) = rest.find('"') {
                    let after = &rest[a + 1..];
                    let Some(b) = after.find('"') else {
                        break;
                    };
                    let lit = &after[..b];
                    let mut from = 0usize;
                    while let Some(rel) = lit[from..].find("LIKE ") {
                        let p = from + rel;
                        let tail = lit[p + 5..].trim_start();
                        let parameterized =
                            tail.starts_with('?') || tail.starts_with('{') || tail.starts_with('$');
                        let next_like = lit[p + 5..]
                            .find("LIKE ")
                            .map(|i| p + 5 + i)
                            .unwrap_or(lit.len());
                        let has_escape = lit[p + 5..next_like].contains("ESCAPE");
                        if parameterized && !has_escape {
                            out.push(lit.trim().to_string());
                        }
                        from = p + 5;
                        if from >= lit.len() {
                            break;
                        }
                    }
                    rest = &after[b + 1..];
                }
            }
            out
        }

        // 合成双向（变异实证）：去掉 ESCAPE 必须判红，保留不得误报；多谓词逐个判。
        let bad = missing(std::iter::once(
            r#"format!("AND (u.user_name LIKE {} OR u.nick_name LIKE {}) ", ph(a), ph(b))"#,
        ));
        assert!(!bad.is_empty(), "缺 ESCAPE 的裸 SQL LIKE 必须判红: {bad:?}");
        let good = missing(std::iter::once(
            r#"format!("AND (u.user_name LIKE {} ESCAPE '!' OR u.nick_name LIKE {} ESCAPE '!') ", ph(a), ph(b))"#,
        ));
        assert!(
            good.is_empty(),
            "声明 ESCAPE 的裸 SQL LIKE 不得误报: {good:?}"
        );
        // 一处声明替不了另一处（两个 LIKE 只有一个 ESCAPE ⇒ 仍报）
        let half = missing(std::iter::once(
            r#"format!("u LIKE {} ESCAPE '!' OR n LIKE {} ", ph(a), ph(b))"#,
        ));
        assert_eq!(half.len(), 1, "多谓词只有一个 ESCAPE 仍须判红: {half:?}");

        // 真树：全仓生产码（剥注释）必须 0 违规；采集面下限防空扫描。
        let cfg = Scan {
            comments: Comments::Blank,
            ..Scan::default()
        };
        let mut violations = Vec::new();
        let mut face = 0usize;
        let mut escaped_files = 0usize;
        for f in prod_scan::prod_files(&cfg) {
            let lines = prod_scan::normalize(&f.text(), &cfg);
            face += lines.len();
            // 只检查"转义过输入"的文件：没 like_escape 的 LIKE 无需 ESCAPE（前缀匹配等）。
            let text = lines.join("\n");
            if !text.contains("like_escape(") {
                continue;
            }
            escaped_files += 1;
            for lit in missing(lines.iter().map(|s| s.as_str())) {
                violations.push(format!("{}: {lit}", f.rel));
            }
        }
        assert!(face > 30_000, "生产码采集面塌了（{face} 行）");
        assert!(
            escaped_files >= 3,
            "含 like_escape 的生产文件只有 {escaped_files} 个（应 ≥3：notice_read/gen_table/global_search），采集面坏了"
        );
        assert!(
            violations.is_empty(),
            "转义输入的裸 SQL LIKE 占位符必须配对 ESCAPE: {violations:?}"
        );
    }
}
