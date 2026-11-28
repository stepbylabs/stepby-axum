//! DTO 长度上限的**计数口径**锁（b368）。
//!
//! ## 立案
//!
//! `garde` 的 `length` 规则默认走 `Simple` 模式，而 `String` 的 `Simple` 长度是**字节数**
//! （`garde-0.23.0/src/rules/length/simple.rs:3-4`："the length of a `String` is defined as
//! the number of _bytes_ it stores"）。本仓 199 处 DTO 长度上限用的都是默认模式，于是：
//!
//! ```text
//! 列宽     sys_dept.dept_name VARCHAR(30)      → 数据库按**字符**数收 30 个
//! 前端     <el-input :maxlength="30" show-word-limit>  → 计数器按**字符**数显示 12/30
//! 后端     #[garde(length(min = 2, max = 30))] → 按**字节**数判，30 字节 = 10 个汉字
//! 文案     "长度不能超过 30"
//! ```
//!
//! 用户看到的是自相矛盾的三件事：计数器说 12/30（没超）、提交被拒、提示说"超过 30"。
//! 这不是理论推演——同仓 `data_rule_service` 的批七十四 B2 注释早已把这个道理写下：
//! "按字节会把 167 个汉字当超限拒掉（过严）"。但那一次只修了 `rule_value` **一处**，
//! 没有做同类横向检索，于是这条口径在全仓 199 个字段上继续按字节生效。
//!
//! ## 判据
//!
//! ① **上限按字符**：任何含 `max` 的 `length` 规则必须显式声明 `chars` 模式；
//!    出现无模式（默认字节）或 `bytes` 模式 ⇒ 立红。`chars` 与 `VARCHAR(N)` 的列语义、
//!    前端 `maxlength` 的计数器、错误文案里的 N 三者同源。
//! ② **凭据的下限按字节**（唯一例外，逐字段登记）：`password` / `old_password` /
//!    `new_password` / `username` / `user_name` 的 `min` 保持字节模式。原因是**存量可用性**：
//!    字节下限对 CJK 更宽（"密码" = 2 字 = 6 字节），改成字符下限会让这类历史凭据/账号
//!    在**登录校验**这一步就被拒 ⇒ 用户永久锁死，且没有任何自助恢复路径。
//!    上限仍必须是 `chars`（放宽安全），所以这些字段写成两条规则：
//!    `#[garde(length(chars, max = N), length(min = M))]`。
//!
//! 登记表按**字段名 + 期望次数**记，两个方向都判：漏登记（新增凭据字段没进表）与
//! 登记腐化（表里写着但代码里没了，说明有人把下限也改成了字符而没意识到锁死风险）。
//!
//! 两条腿都配**合成控制组**：证明扫描器真的能分辨"默认字节"与"chars"，
//! 而不是一直返回 0。口径与同目录 `json_id_list_cap_guard` / `dead_face_guard` 一致。

#[cfg(test)]
mod dto_length_chars_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/dto_length_chars_guard.rs";

    /// 采集口径：只看生产码（测试里的 DTO 不面向用户），注释置空保行号
    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 登记表：允许 `min` 走字节模式的字段 = `(字段名, 期望的"无模式 min 规则"条数)`
    ///
    /// 次数写死是为了抓两个方向：少一条（有人顺手改成 chars ⇒ 存量短凭据锁死）与
    /// 多一条（新增凭据字段没进表或没按本口径写）。
    const BYTE_MIN_FIELDS: &[(&str, usize)] = &[
        ("password", 5),
        ("old_password", 2),
        ("new_password", 2),
        ("username", 2),
        ("user_name", 1),
    ];

    /// 一条 `length(...)` 规则的解析结果
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Rule {
        mode: Option<String>,
        has_min: bool,
        has_max: bool,
        /// `min` 的数值（表达式解析不出时为 `None`，按"需登记"处理）
        min_value: Option<usize>,
    }

    /// 从 `length(...)` 的内层文本解析出模式与上下限。
    ///
    /// 模式是**位置**语义（`length(chars, min = 1)`），所以只认第一个逗号前的裸标识符——
    /// 用 `contains("chars")` 会把 `max = CHARS_MAX` 这类常量名当成模式声明，
    /// 那是"判据方向对、测量对象错"的经典形态。
    fn parse_rule(inner: &str) -> Rule {
        let mut parts = inner.split(',');
        let first = parts.next().unwrap_or("").trim();
        let mode = if matches!(first, "chars" | "bytes" | "graphemes" | "utf16") {
            Some(first.to_string())
        } else {
            None
        };
        let rest = inner;
        let has_max = rest
            .split(',')
            .any(|p| p.trim().starts_with("max") && p.contains('='));
        let min_part = rest
            .split(',')
            .map(str::trim)
            .find(|p| p.starts_with("min") && p.contains('='));
        let has_min = min_part.is_some();
        let min_value = min_part
            .and_then(|p| p.split('=').nth(1))
            .and_then(|v| v.trim().parse::<usize>().ok());
        Rule {
            mode,
            has_min,
            has_max,
            min_value,
        }
    }

    /// 抽取一行属性里的所有 `length(...)` 规则（括号配平，允许 `crate::X::Y()` 这类嵌套）。
    fn rules_of(attr_body: &str) -> Vec<String> {
        let mut out = Vec::new();
        let bytes = attr_body.as_bytes();
        let mut i = 0usize;
        while let Some(pos) = attr_body[i..].find("length(") {
            let start = i + pos;
            let mut depth = 0i32;
            let mut end = None;
            for (k, b) in bytes.iter().enumerate().skip(start + "length".len()) {
                match *b {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(e) = end else { break };
            out.push(attr_body[start + "length(".len()..e].to_string());
            i = e;
        }
        out
    }

    /// 一条违规：`(文件, 行号, 字段, 说明)`
    type Violation = (String, usize, String, String);

    /// 核心判据（纯函数，供控制组直接喂合成源码）。
    ///
    /// 返回 `(违规列表, 字段 → 无模式 min 规则条数)`。第二个返回值用于登记表对账，
    /// 与违规列表分开是因为"没违规"和"例外仍按登记在生效"是两件事。
    fn inspect(rel: &str, lines: &[String]) -> (Vec<Violation>, Vec<(String, usize)>) {
        let mut bad = Vec::new();
        let mut byte_min: Vec<(String, usize)> = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            let Some(rest) = t.strip_prefix("#[garde(") else {
                continue;
            };
            let Some(body) = rest.strip_suffix(")]") else {
                continue;
            };
            // 集合/容器的长度（`dive` + `length(max = …)`）不是字符串口径，不属本锁判据
            if body.split(',').any(|p| p.trim() == "dive") {
                continue;
            }
            let rules = rules_of(body);
            if rules.is_empty() {
                continue;
            }
            // 字段名与类型在属性之后（可能还有其它属性行，最多看 6 行）
            let mut field = String::new();
            let mut ty = String::new();
            for follow in lines.iter().skip(idx + 1).take(6) {
                let fl = follow.trim();
                if let Some(after) = fl.strip_prefix("pub ")
                    && let Some(colon) = after.find(':')
                {
                    field = after[..colon].trim().to_string();
                    ty = after[colon + 1..].trim().trim_end_matches(',').to_string();
                    break;
                }
            }
            // 只判字符串字段：`Vec<String>` 的长度上限是"列表里几项"，与字符/字节无关
            if !matches!(ty.as_str(), "String" | "Option<String>") {
                continue;
            }
            for raw in rules {
                let r = parse_rule(&raw);
                if r.has_max {
                    match r.mode.as_deref() {
                        Some("chars") => {}
                        Some(other) => bad.push((
                            rel.to_string(),
                            idx + 1,
                            field.clone(),
                            format!("上限用 `{other}` 计数（只能是 chars）：{raw}"),
                        )),
                        None => bad.push((
                            rel.to_string(),
                            idx + 1,
                            field.clone(),
                            format!(
                                "上限未声明计数口径 ⇒ 默认按字节（中文只能填到名义值的 1/3）：{raw}"
                            ),
                        )),
                    }
                } else if r.has_min
                    && r.mode.is_none()
                    && !field.is_empty()
                    // `min = 1` 在两种模式下语义相同（都是"非空"）⇒ 不构成口径分歧，
                    // 不需要登记；只有 `min >= 2` 的字节下限才需要理由（见模块文档）。
                    && r.min_value != Some(1)
                {
                    match byte_min.iter_mut().find(|(f, _)| *f == field) {
                        Some((_, n)) => *n += 1,
                        None => byte_min.push((field.clone(), 1)),
                    }
                }
            }
        }
        (bad, byte_min)
    }

    #[test]
    fn every_dto_length_cap_counts_characters() {
        let files = prod_scan::prod_files(&scan_cfg());
        prod_scan::require_volume(&files, 120, 20_000, "dto_length_chars_guard");

        let mut violations: Vec<Violation> = Vec::new();
        let mut byte_min: Vec<(String, usize)> = Vec::new();
        let mut scanned = 0usize;
        for f in &files {
            if f.rel.starts_with("src/integration_tests/") {
                continue;
            }
            let (mut v, mut m) = inspect(&f.rel, &f.lines);
            violations.append(&mut v);
            for (field, n) in m.drain(..) {
                match byte_min.iter_mut().find(|(f, _)| *f == field) {
                    Some((_, total)) => *total += n,
                    None => byte_min.push((field, n)),
                }
            }
            scanned += 1;
        }
        assert!(scanned > 0, "采集面塌了：一个文件都没进判据");

        assert!(
            violations.is_empty(),
            "DTO 长度上限必须按字符计数（列宽 / 前端 maxlength / 文案里的 N 都是字符）：\n{}",
            violations
                .iter()
                .map(|(f, l, fld, why)| format!("  {f}:{l}  {fld} —— {why}"))
                .collect::<Vec<_>>()
                .join("\n")
        );

        // 登记表对账（两个方向）
        let mut problems: Vec<String> = Vec::new();
        for (field, expected) in BYTE_MIN_FIELDS {
            let actual = byte_min
                .iter()
                .find(|(f, _)| f == field)
                .map(|(_, n)| *n)
                .unwrap_or(0);
            if actual != *expected {
                problems.push(format!(
                    "  {field}: 登记 {expected} 条字节下限，实际 {actual} 条"
                ));
            }
        }
        for (field, n) in &byte_min {
            if !BYTE_MIN_FIELDS.iter().any(|(f, _)| f == field) {
                problems.push(format!(
                    "  {field}: 出现 {n} 条无模式下限，但未登记（新增凭据字段？先读模块文档的锁死风险）"
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "字节下限例外表与代码不一致：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 控制组：判据真的在看模式 ====================

    fn collect(text: &str) -> (Vec<Violation>, Vec<(String, usize)>) {
        inspect(
            "src/demo.rs",
            &text.lines().map(str::to_string).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn control_group_rejects_default_bytes_mode() {
        let (bad, _) = collect(
            "#[garde(length(min = 1, max = 30))]\npub name: String,\n\
             #[garde(length(max = 500))]\npub remark: Option<String>,\n",
        );
        assert_eq!(bad.len(), 2, "两条无模式上限都必须判红，实际: {bad:?}");
        assert!(bad[0].3.contains("默认按字节"), "{}", bad[0].3);
    }

    #[test]
    fn control_group_accepts_chars_mode() {
        let (bad, byte_min) = collect(
            "#[garde(length(chars, min = 2, max = 30))]\npub dept_name: String,\n\
             #[garde(length(chars, max = 500))]\npub remark: Option<String>,\n",
        );
        assert!(bad.is_empty(), "chars 模式不得判红，实际: {bad:?}");
        assert!(byte_min.is_empty(), "chars 规则不该被记进字节下限表");
    }

    #[test]
    fn control_group_separates_min_only_rules() {
        // 凭据形态：上限 chars + 下限无模式 ⇒ 不违规，且计入字节下限账
        let (bad, byte_min) =
            collect("#[garde(length(chars, max = 20), length(min = 5))]\npub password: String,\n");
        assert!(bad.is_empty(), "凭据双规则不得判红，实际: {bad:?}");
        assert_eq!(byte_min, vec![("password".to_string(), 1)]);
    }

    #[test]
    fn control_group_ignores_collection_length() {
        // `dive` + `length(max = …)` 是"列表几项"，不是字符串口径
        let (bad, _) = collect(
            "#[garde(dive, length(max = 500))]\npub columns: Vec<ColumnDto>,\n\
             #[garde(length(max = 8))]\npub rows: Vec<String>,\n",
        );
        assert!(bad.is_empty(), "集合长度不得判红，实际: {bad:?}");
    }

    #[test]
    fn control_group_does_not_mistake_constant_for_mode() {
        // `max = CHARS_MAX` 不是模式声明：位置语义要求模式是第一个裸标识符
        let (bad, _) = collect("#[garde(length(max = CHARS_MAX))]\npub name: String,\n");
        assert_eq!(bad.len(), 1, "常量名不得被当成 chars 模式，实际: {bad:?}");
    }

    // ==================== 行为面：判据落在**真实 DTO** 上 ====================

    /// 修前形态：`dept_name` 列宽 `VARCHAR(30)`、前端计数器 `maxlength=30`、
    /// 后端 `length(max = 30)` 按字节 ⇒ 15 个汉字（45 字节）被拒，而三处都在说"30 个字"。
    ///
    /// 这条例用**真实 DTO** 而不是合成结构体：形状锁证明"声明都带 chars"，
    /// 这条证明"声明真的改变了验收"，两者缺一，锁都可能是"绿得没有意义"。
    #[test]
    fn real_dept_dto_counts_characters_not_bytes() {
        use crate::service::sys_dept_service::DeptAddDto;
        let mk = |name: String| DeptAddDto {
            parent_id: None,
            dept_name: name,
            order_num: None,
            leader: None,
            phone: None,
            email: None,
            status: None,
        };
        assert!(
            crate::common::i18n::validate(&mk("华".repeat(15))).is_ok(),
            "15 个汉字（45 字节）必须通过——列宽与前端计数器都按字符"
        );
        assert!(
            crate::common::i18n::validate(&mk("华".repeat(30))).is_ok(),
            "正好 30 个汉字 = 列宽上限，必须通过"
        );
        let err = crate::common::i18n::validate(&mk("华".repeat(31))).expect_err("31 个汉字必须拒");
        let msg = format!("{err}");
        assert!(msg.contains("30"), "拒绝文案必须点名 30：{msg}");
    }

    /// 凭据下限仍是字节：**有意的例外**（存量可用性），在此钉死防"顺手统一"。
    ///
    /// 字节下限对 CJK 更宽（"密码12" = 4 字符 = 8 字节）。若改成字符下限，
    /// 这类历史凭据会在**登录校验**这一步被拒 ⇒ 用户永久锁死且无自助恢复路径。
    /// 上限侧没有这个风险（放宽安全），所以已按字符修好。
    #[test]
    fn credential_min_stays_byte_based_but_max_is_chars() {
        use crate::service::auth_service::UnlockScreenDto;
        let mk = |pw: &str| UnlockScreenDto {
            password: pw.to_string(),
        };
        assert!(
            crate::common::i18n::validate(&mk("密码12")).is_ok(),
            "字节下限 5 必须放行 4 字符 / 8 字节的存量形态（改字符下限 = 锁死）"
        );
        assert!(
            crate::common::i18n::validate(&mk(&"密".repeat(20))).is_ok(),
            "20 个汉字（60 字节）必须通过——上限已按字符"
        );
        assert!(
            crate::common::i18n::validate(&mk(&"密".repeat(21))).is_err(),
            "21 个汉字必须按上限拒绝"
        );
    }
}
