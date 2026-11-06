//! 生产代码防 panic 守卫（批六十六）。
//!
//! 背景：handler 是请求路径的终点——一旦 panic，axum 会中断整条连接（无 HTTP 状态码、
//! 无 `code/msg` 契约、无审计留痕），属"错误响应契约统一"硬基线（AGENTS.md C-8）的破坏。
//! 实证：`sso_handler` 的 `serde_json::to_value(result).unwrap()`、`gen_table_service`
//! 的 `models.pop().unwrap()` 均为"理论上不可能"但语义错误的 panic；
//! 批六十六已改为统一错误响应。
//!
//! 本测试把已治理完成的不变量**锁死**：生产码（`#[cfg(test)]` 之前）不得出现 `.unwrap()`。
//! `expect(...)` 带明确不变量说明、且有对应的错误分级，另行评审放行。
//!
//! 批八十八把扫描面从 `src/handler/**` **扩到全 `src` 生产码**（集成测试树仍由
//! `prod_scan` 的默认口径排除）。动手前先量了存量：全 `src` 含测试码共 98 处 `unwrap()`，
//! 其中 **96 处在 `src/integration_tests/**`**（测试里 unwrap 是合法表达），生产码只剩两处，
//! 且都在请求路径上——`common::sql_dialect::to_pg_placeholders` 的 `chars.next().unwrap()`
//! 与 `common::custom_scope` 分隔符识别的 `s.chars().next().unwrap()`。两处本批改为
//! `Peekable::next_if_eq` / `Option::is_some_and` 吃掉，"取不到"这条路从类型上不存在了。
//!
//! 同批删掉了 `MATCH_GUARD_DIRS` 那份目录豁免清单，理由逐条实测而非推断：
//! ① 它**一条都不生效**——唯一的调用点只扫 `src/handler/`，清单里五个目录都在树下之外；
//! ② 它**没有必要**——那五个目录（initialize/repository/middleware/scheduler/bin）的
//! 生产码视图里 `unwrap()` 实测 0 处，它们当初被豁免是因为含"穷尽匹配守卫"型 `unreachable!`，
//! 而本锁的needle从来只有 `unwrap()`。把"结构上不可到达"的 panic 与"取一下 Option"的 panic
//! 混在同一张豁免表里，正是让后者在 4 个目录里静默长回来的通道。
//! `unreachable!` 那一族的正当性另立新锁（[`backend_fallback_arms_must_name_the_backend`]）。

#[cfg(test)]
mod no_panic_mod {
    use crate::common::prod_scan::{
        Comments, ProdFile, Scan, normalize, prod_file, prod_files, require_volume,
    };

    #[test]
    fn production_code_must_not_use_unwrap() {
        let files = prod_surface();
        require_volume(&files, 80, 20_000, "生产码 unwrap 守卫采集面");
        let violations = collect_unwrap_violations(&files);
        println!(
            "[no_panic] 生产码采集面 {} 个文件 / unwrap() 命中 {} 处",
            files.len(),
            violations.len()
        );
        assert!(
            violations.is_empty(),
            "生产代码禁止 .unwrap()（命中 panic 守卫）——panic 会中断整条请求连接，\
             无 HTTP 状态码、无 `code/msg` 契约、无审计留痕：\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn gen_table_service_must_not_panic_on_empty_import_result() {
        // 批六十六回归锁：`import_table` 不得以 panic 表达"契约不满足"
        let prod = prod_file("src/service/gen_table_service.rs", &Scan::default());
        assert!(
            !prod.text().contains("models.pop().unwrap()"),
            "gen_table_service::import_table 仍使用 models.pop().unwrap() —— panic 会中断 request task"
        );
    }

    // ============================ 后端兜底臂归因（批八十八 项 A）============================

    /// sea-orm 的 `DatabaseBackend`（`DbBackend` 只是别名）带 `#[non_exhaustive]`
    /// （`db_connection.rs:100-112`），跨 crate 的 match 不写兜底臂直接
    /// `E0004: non-exhaustive patterns: _ not covered`——本批用 rustc 最小双 crate 探针实测过。
    /// 所以这一族 `unreachable!` **消不掉**，属上游强加的形态。
    ///
    /// ⚠ 这同时**订正**了原 `MATCH_GUARD_DIRS` 注释里的说法。原话是"该类 panic 属**编译期
    /// 可发现**的穷尽性检查，新增 DB 后端变体时会立即暴露"——恰好反了：**有**兜底臂时新增
    /// 变体不会编译失败，而是走到 panic。"立即暴露"是这条注释承诺了却没有的那一半。
    ///
    /// 于是保留 panic 的唯一正当理由只剩"结构上不可能到达，且到达时必须响亮"；
    /// 而它原本的代价（不点名是哪个后端）由本锁消掉：兜底臂必须绑定变量并以 Debug 内插
    /// 点名后端名，让"上游被迫的兜底"仍然可归因。
    /// 模式串用 `concat!` 拼装，免得本判据在自己的源码里看到被禁形态（同 b85 `env_discipline`）。
    const ARM_MARK: &str = concat!("unreachable!(", "\"unknown backend");

    /// 行集里的兜底臂（1-based 行号 + 已 trim 的文本）。
    ///
    /// 输入必须来自 [`prod_scan`] 的归一视图：注释行被置空但**保留行号**，
    /// 于是"文档里写了一句兜底臂示例"不会被当成代码，而上报的行号仍指得到真实文件。
    fn find_fallback_arms(lines: &[String]) -> Vec<(usize, String)> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains(ARM_MARK))
            .map(|(i, l)| (i + 1, l.trim().to_string()))
            .collect()
    }

    /// 单条兜底臂的归因判据（纯函数：真实树与合成夹具共用同一份实现）。
    /// 返回 `Some(说明)` 即"到达了却说不出是谁"。
    fn fallback_arm_violation(arm: &str) -> Option<String> {
        let arm = arm.trim();
        let (pat, body) = match arm.split_once("=>") {
            Some(parts) => parts,
            None => {
                return Some(format!(
                    "兜底臂没写成 `<绑定名> => unreachable!(…)` 形态，无从确定它绑了谁: {arm}"
                ));
            }
        };
        let binding = pat.trim();
        if binding.is_empty() || binding == "_" {
            return Some(format!(
                "兜底臂用通配 `_`（或空模式）而不绑定后端 ⇒ panic 永远说不出是哪个后端: {arm}"
            ));
        }
        if !is_plain_ident(binding) {
            return Some(format!(
                "兜底臂的模式 `{binding}` 不是单个标识符 ⇒ 判据认不出它点名了谁（要放行请先在这里讨论形态，不要放宽本判据）: {arm}"
            ));
        }
        let needle = format!("{{{binding}");
        let Some(at) = body.find(&needle) else {
            return Some(format!(
                "兜底臂的 panic 文案没有内插它绑定的后端变量 `{binding}`（应写成 {{{binding}:?}}）: {arm}"
            ));
        };
        let rest = &body[at + needle.len()..];
        match rest.chars().next() {
            Some('}') | Some(':') => {}
            _ => {
                return Some(format!(
                    "文案里的 `{needle}…` 是**另一个名字**（比 `{binding}` 长），不是它绑定的后端 ⇒ 归因指向了错变量: {arm}"
                ));
            }
        }
        let Some(spec_end) = rest.find('}') else {
            return Some(format!("文案里的 `{{{binding}` 没有闭合的 `}}`: {arm}"));
        };
        if !rest[..spec_end].contains('?') {
            return Some(format!(
                "兜底臂必须用 Debug 内插（`{{{binding}:?}}`）——`DbBackend` 没有 Display，`{{{binding}}}` 既编译不过也读不出变体名: {arm}"
            ));
        }
        None
    }

    fn is_plain_ident(s: &str) -> bool {
        let mut chars = s.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    /// **每一处**后端兜底臂都必须点名它拒绝的后端。
    ///
    /// 立案依据（本批取证）：兜底臂因 `#[non_exhaustive]` 不可避免，而
    /// "有兜底臂 ⇒ 新增变体不会编译失败，而是走到 panic"——所以唯一还能保住的是**可归因性**。
    /// 采集面与条数由本测试自己打印（文档不抄数），低于地板即红：
    /// 兜底臂"消失"到 20 处以下只可能是采集面塌了，不可能是有人把 26 处 match 全改完了。
    #[test]
    fn backend_fallback_arms_must_name_the_backend() {
        let files = prod_surface();
        require_volume(&files, 80, 20_000, "后端兜底臂归因锁采集面");
        let mut arms = 0usize;
        let mut violations = Vec::new();
        for f in &files {
            for (ln, text) in find_fallback_arms(&f.lines) {
                arms += 1;
                if let Some(why) = fallback_arm_violation(&text) {
                    violations.push(format!("  {}:{ln}  {why}", f.rel));
                }
            }
        }
        println!(
            "[backend_arm] 采集面 {} 个文件 / 兜底臂 {arms} 处 / 不可归因 {} 处",
            files.len(),
            violations.len()
        );
        assert!(
            arms >= 20,
            "后端兜底臂只数到 {arms} 处（地板 20）——本批实测真实树 26 处（不含集成测试）。 \
             这个数字掉下来只能是采集面腐化（目录改名/口径变更），不是\"兜底臂被消灭了\""
        );
        assert!(
            violations.is_empty(),
            "后端兜底臂必须绑定并以 Debug 点名后端，否则到达时只留下\"unknown backend\"一句空话：\n{}",
            violations.join("\n")
        );
    }

    /// 判据自身的双向证明：合规形态必须放行（否则 26 处真码会一起红，说明刀钝在了错误的一侧），
    /// 四种不可归因形态必须各自被抓。正控条数也进断言——"期望值全是 0 的用例行"
    /// 本身打印通过的形状，AGENTS 门禁表前言 ㉖ 立过案。
    #[test]
    fn backend_arm_judge_is_falsifiable() {
        let cases: &[(&str, bool)] = &[
            // 真实树在用的形态（含 `#?` 变体）⇒ 必须放行
            (
                r#"backend => unreachable!("unknown backend: {backend:?}"),"#,
                true,
            ),
            (r#"b => unreachable!("unknown backend: {b:#?}"),"#, true),
            // 四种"到达了却说不出是谁"⇒ 必须各自被抓
            (r#"backend => unreachable!("unknown backend"),"#, false),
            (
                r#"b => unreachable!("unknown backend: {backend:?}"),"#,
                false,
            ),
            (r#"_ => unreachable!("unknown backend"),"#, false),
            (r#"unreachable!("unknown backend: {backend:?}"),"#, false),
            (
                r#"backend => unreachable!("unknown backend: {backend}"),"#,
                false,
            ),
            (
                r#"b => unreachable!("unknown backend: {backend_longer:?}"),"#,
                false,
            ),
        ];
        let mut ok = 0usize;
        let mut caught = 0usize;
        let mut misses = Vec::new();
        for (arm, compliant) in cases {
            let violation = fallback_arm_violation(arm);
            match (*compliant, violation) {
                (true, None) => ok += 1,
                (true, Some(why)) => misses.push(format!("合规形态被误判: {arm} ⇒ {why}")),
                (false, None) => misses.push(format!("不可归因形态没被抓: {arm}")),
                (false, Some(_)) => caught += 1,
            }
        }
        println!(
            "[backend_arm] 合成夹具 {}/{} 通过（正控 {ok} / 反证 {caught}）",
            ok + caught,
            cases.len()
        );
        assert!(misses.is_empty(), "判据自身判错：\n{}", misses.join("\n"));
        assert!(ok >= 2, "正控（必须放行的合规形态）只剩 {ok} 条，低于 2");
        assert!(
            caught >= 6,
            "反证（必须被抓的形态）只剩 {caught} 条，低于 6"
        );

        // 注释里的示例串不得当成代码（口径由 prod_scan 保证，这里钉的是本锁真的吃这个口径）
        let src = "// 例：backend => unreachable!(\"unknown backend\") 是不允许的写法\nbackend => unreachable!(\"unknown backend: {backend:?}\"),\n";
        let view = normalize(
            src,
            &Scan {
                strip_test_code: false,
                comments: Comments::Blank,
                ..Default::default()
            },
        );
        let arms = find_fallback_arms(&view);
        assert_eq!(
            arms.len(),
            1,
            "注释里的那句示例必须被置空，真实那行必须被数到（两条同时成立才说明口径没退化）"
        );
        assert_eq!(arms[0].0, 2, "上报行号必须指到真实文件的第 2 行");
        assert_eq!(
            fallback_arm_violation(&arms[0].1),
            None,
            "真实树上在用的这一形态必须被判合规"
        );
    }

    // ==================== 非后端族的 unreachable! 归因（批八十九 项 5）====================

    /// `unreachable!(…)` 的整体标记（用 `concat!` 拼装，免得本判据在自己的源码里看到被禁形态）。
    const ANY_ARM_MARK: &str = concat!("unreachable!", "(");

    /// 行集里的**非后端族**兜底臂（后端族由 [`ARM_MARK`] 那一把管，两条互不重叠）。
    fn find_generic_arms(lines: &[String]) -> Vec<(usize, String)> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains(ANY_ARM_MARK) && !l.contains("unknown backend"))
            .map(|(i, l)| (i + 1, l.trim().to_string()))
            .collect()
    }

    /// prelude 里的**单元常量模式**：写成裸标识符，但 Rust 把它们解析成路径模式，
    /// 既不引入绑定、也不携带运行时值。
    ///
    /// 立案（b157）：本批新写的 `src/utils/crypto.rs` 兜底臂是
    /// `None => unreachable!("Conflicting 判定要求槽位已有值：{name}")`，而旧 `arm_binding`
    /// 只看"是不是裸标识符"，于是把 `None` 当成绑定并要求内插 `{None:?}`——打印一个
    /// **编译期唯一的字面量**，零信息。更坏的是同一族的 `CacheMode::Auto =>` 走的是另一支
    /// （报"模式没有绑定名字"），于是**同一类模式有两种相反的报错**，正是本仓立过多次的
    /// "同一件事两把尺"。现按"到达时能不能说出到达的是什么"重分成三档。
    const UNIT_CONST_PATTERNS: &[&str] = &["None", "true", "false"];

    /// 模式里**真正引入绑定**的名字。三条判据是语法事实，不是"看起来像变量名"的启发式：
    /// 紧邻 `::` 任一侧的段是路径；后面紧跟 `(` 的是构造器名；[`UNIT_CONST_PATTERNS`] 里的名字
    /// 是单元常量。三者都不是绑定。
    ///
    /// 保守方向刻意取"宁可多要求内插"：结构体模式 `Sys { a }` 里的 `Sys` 会被当成绑定
    /// （它后面是 `{` 而非 `(`），于是那一档要求文案内插 `{Sys:?}`——**更严而不是更松**，
    /// 而本仓生产码没有该形态（真树断面见 [`every_production_unreachable_names_its_value`] 的打印）。
    fn arm_bindings(pat: &str) -> Vec<String> {
        let cs: Vec<char> = pat.chars().collect();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < cs.len() {
            if !(cs[i].is_ascii_alphabetic() || cs[i] == '_') {
                i += 1;
                continue;
            }
            let mut j = i;
            while j < cs.len() && (cs[j].is_ascii_alphanumeric() || cs[j] == '_') {
                j += 1;
            }
            let tok: String = cs[i..j].iter().collect();
            let mut k = j;
            while k < cs.len() && cs[k] == ' ' {
                k += 1;
            }
            let mut p = i;
            while p > 0 && cs[p - 1] == ' ' {
                p -= 1;
            }
            let next_is_path = k + 1 < cs.len() && cs[k] == ':' && cs[k + 1] == ':';
            let prev_is_path = p >= 2 && cs[p - 2] == ':' && cs[p - 1] == ':';
            let next_is_ctor = k < cs.len() && cs[k] == '(';
            let is_binding = !next_is_path
                && !prev_is_path
                && !next_is_ctor
                && tok != "_"
                && !UNIT_CONST_PATTERNS.contains(&tok.as_str());
            if is_binding && !out.contains(&tok) {
                out.push(tok);
            }
            i = j;
        }
        out
    }

    /// `unreachable!(…)` 是否带了消息（`unreachable!()` 与 `unreachable!("…")` 的区别）。
    fn unreachable_has_message(body: &str) -> bool {
        let Some(idx) = body.find(ANY_ARM_MARK) else {
            return false;
        };
        !body[idx + ANY_ARM_MARK.len()..]
            .trim_start()
            .starts_with(')')
    }

    /// 单条非后端族兜底臂的归因判据（与后端族同一取向：**到达时必须说得出到达的是什么**）。
    ///
    /// 三档方向**刻意不同**，因为"能说什么"由模式形状决定，不是风格差异：
    /// ① 有绑定的臂 ⇒ 值域由运行时决定，必须内插那个绑定；
    /// ② 无绑定但点名了具体形态的臂（`None`、`true`、`CacheMode::Auto`）⇒ "是什么"编译期已定，
    ///    要求的是**凭什么说它到不了**（消息非空）；
    /// ③ `_` 与根本没有臂的裸调用 ⇒ 既不指向具体形态也无值可打印 ⇒ 一律不可归因。
    fn generic_unreachable_violation(arm: &str) -> Option<String> {
        let arm = arm.trim();
        let Some((pat, body)) = arm.split_once("=>") else {
            return Some(format!(
                "裸 `unreachable!(…)` 不在带绑定的臂上 ⇒ 到达时只留下一句 internal error，说不出是哪个变体: {arm}"
            ));
        };
        let bindings = arm_bindings(pat);
        if !bindings.is_empty() {
            let named = bindings.iter().any(|b| {
                body.contains(&format!("{{{b}:?}}")) || body.contains(&format!("{{{b}:#?}}"))
            });
            if named {
                return None;
            }
            let hint = format!("{{{}:?}}", bindings[0]);
            return Some(format!(
                "panic 文案没有以 Debug 内插它绑定的 {}（应写成 {hint}）: {arm}",
                bindings.join(" / ")
            ));
        }
        let pat = pat.trim();
        if pat == "_" {
            return Some(format!(
                "兜底臂的模式 `_` 既无绑定也不指向具体形态 ⇒ panic 说不出到达的是谁: {arm}"
            ));
        }
        if !unreachable_has_message(body) {
            return Some(format!(
                "模式 `{pat}` 不携带运行时值（到达的是谁由编译期唯一确定），但消息为空 ⇒ 它凭什么到不了没人说: {arm}"
            ));
        }
        None
    }

    /// **每一处**生产码 `unreachable!` 都必须点名它拒绝的值。
    ///
    /// 立案（b89 项 5）：`initialize/mod.rs` 的两条 `[cache].mode` 兜底臂原先写的是
    /// `unreachable!("resolve_mode 已裁决")` 与裸 `unreachable!()`——文案那句"已裁决"
    /// 不含任何变量，真到达时（比如日后新增一档 `mixed`）日志里只有
    /// `internal error: entered unreachable code`，归因等于零。b88 给后端族立的
    /// "不可消除的 panic 至少必须可归因"这条纪律，词汇表当时只覆盖 `unknown backend` 一族，
    /// 于是**同一形状的另外两处一直是绿的**——同一件事两把尺，正是本仓反复立案的形状。
    /// 现把两族并成一把：后端族走 [`fallback_arm_violation`]，其余走 [`generic_unreachable_violation`]，
    /// 两条**互不重叠**（按 `unknown backend` 分流），所以合起来就是"全部"。
    #[test]
    fn every_production_unreachable_names_its_value() {
        let files = prod_surface();
        require_volume(&files, 80, 20_000, "非后端族 unreachable 归因锁采集面");
        let mut arms = 0usize;
        let mut backend_arms = 0usize;
        let mut violations = Vec::new();
        for f in &files {
            for (ln, text) in find_generic_arms(&f.lines) {
                arms += 1;
                if let Some(why) = generic_unreachable_violation(&text) {
                    violations.push(format!("  {}:{ln}  {why}", f.rel));
                }
            }
            backend_arms += find_fallback_arms(&f.lines).len();
        }
        println!(
            "[unreachable] 生产码兜底臂：后端族 {backend_arms} 处 / 其他族 {arms} 处 / 不可归因 {} 处",
            violations.len()
        );
        assert!(
            backend_arms >= 20,
            "后端族只数到 {backend_arms} 处（地板 20）——与 [`backend_fallback_arms_must_name_the_backend`] \
             同一把尺；掉下来只能是采集面腐化"
        );
        assert!(
            arms >= 2,
            "非后端族兜底臂只数到 {arms} 处（地板 2）——本轮真实树有 2 处（`initialize/mod.rs` 两条档位臂）。 \
             数到 0 只能是采集面塌了，不是\"panic 被消灭了\"（前言 ⑥）"
        );
        assert!(
            violations.is_empty(),
            "生产码里每一处 unreachable! 都必须以 Debug 内插它绑定的值：\n{}",
            violations.join("\n")
        );
    }

    /// 判据自身双向：合规形态放行、四种不可归因形态各自被抓，正控与反证条数都进断言。
    #[test]
    fn generic_unreachable_judge_is_falsifiable() {
        let cases: &[(&str, bool)] = &[
            // 真实树在用（本批改后）⇒ 必须放行
            (
                r#"mode @ CacheMode::Auto => unreachable!("auto 已裁决: {mode:?}"),"#,
                true,
            ),
            (r#"m => unreachable!("不该到这里: {m:#?}"),"#, true),
            // b157 新增的三档：单元常量模式与具名变体**不携带值**，要求的是"凭什么到不了"（消息非空）
            (
                r#"None => unreachable!("Conflicting 判定要求槽位已有值：{name}"),"#,
                true,
            ),
            (
                r#"CacheMode::Auto => unreachable!("上一档已被 resolve_mode 归一"),"#,
                true,
            ),
            (
                r#"Some(None) => unreachable!("槽位集合里不该出现 None 的 None"),"#,
                true,
            ),
            // 四种"到达了却说不出是谁"⇒ 必须各自被抓
            (r#"unreachable!(),"#, false),
            (r#"CacheMode::Auto => unreachable!(),"#, false),
            (r#"_ => unreachable!("不可能的档位"),"#, false),
            // 单元模式而消息为空：这一支原先被"没有绑定名字"顺带抓住，
            // 现在必须自己成立——否则②档退化成"任何非 `_` 模式一律放行"（⑯ 的放宽形状）
            (r#"None => unreachable!(),"#, false),
            // 带绑定的构造器臂而文案只讲理由：②档不得把它顺带放行（②与①的分界承重腿）
            (r#"Some(live) => unreachable!("槽位已有值"),"#, false),
            (
                r#"mode @ CacheMode::Auto => unreachable!("auto 已裁决"),"#,
                false,
            ),
            // 名字写错（内插了没绑定的变量）也必须被抓
            (
                r#"mode @ CacheMode::Auto => unreachable!("auto 已裁决: {other:?}"),"#,
                false,
            ),
        ];
        let mut ok = 0usize;
        let mut caught = 0usize;
        let mut misses = Vec::new();
        for (arm, compliant) in cases {
            let violation = generic_unreachable_violation(arm);
            match (*compliant, violation) {
                (true, None) => ok += 1,
                (true, Some(why)) => misses.push(format!("合规形态被误判: {arm} ⇒ {why}")),
                (false, None) => misses.push(format!("不可归因形态没被抓: {arm}")),
                (false, Some(_)) => caught += 1,
            }
        }
        println!(
            "[unreachable] 合成夹具 {}/{} 通过（正控 {ok} / 反证 {caught}）",
            ok + caught,
            cases.len()
        );
        assert!(misses.is_empty(), "判据自身判错：\n{}", misses.join("\n"));
        assert!(ok >= 2, "正控（必须放行）只剩 {ok} 条，低于 2");
        assert!(caught >= 5, "反证（必须被抓）只剩 {caught} 条，低于 5");
        // 两条尺的分流必须互斥：后端族那条文案不得被本判据重复点名（重复计数会让地板失真）
        let backend_arm = r#"backend => unreachable!("unknown backend: {backend:?}"),"#;
        assert!(
            !backend_arm_contains_generic(backend_arm),
            "分流判据坏了：后端族形态同时被两把尺数到 ⇒ 总数与违规数都会失真"
        );
    }

    /// 分流判据（与 [`find_generic_arms`] 同一条件，抽出来供自检直接对撞一条后端族文本）。
    fn backend_arm_contains_generic(arm: &str) -> bool {
        arm.contains(ANY_ARM_MARK) && !arm.contains("unknown backend")
    }

    /// 全 `src` 生产码视图（`unwrap()` 守卫与兜底臂归因**共用同一份采集口径**——
    /// 两份实现必漂，这是本仓立过至少四次的案）。
    ///
    /// 批八十八把这里从"自写遍历 + 在整份原文上找那个字面量当刀口"迁到共用的 `prod_scan`：
    /// 那句 naive 刀口正是 b82 前言 ⑬ 的成因（本文件的模块文档里就写着那个字面量，
    /// 于是一度只看得到前 8 行）。迁移只换采集管道，判据不变。
    /// 豁免本文件：下面那批合成夹具里的被禁形态不是违规。
    fn prod_surface() -> Vec<ProdFile> {
        prod_files(&Scan {
            exclude: &["src/handler/no_panic_guard.rs"],
            ..Default::default()
        })
    }

    /** 行集里命中 `unwrap()` 的行（1-based 行号 + 文本）；输入已是生产码归一视图 */
    fn find_unwrap_lines(lines: &[String]) -> Vec<(usize, String)> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("unwrap()"))
            .map(|(i, l)| (i + 1, l.trim().to_string()))
            .collect()
    }

    /// 违规清单：与兜底臂那条共用 [`find_unwrap_lines`]，只是把行号换成 `文件:行` 形态上报。
    fn collect_unwrap_violations(files: &[ProdFile]) -> Vec<String> {
        files
            .iter()
            .flat_map(|f| {
                find_unwrap_lines(&f.lines)
                    .into_iter()
                    .map(move |(ln, text)| format!("  {}:{ln}  {text}", f.rel))
            })
            .collect()
    }

    /// 控制组：采集口径必须真的在"截断测试码"与"豁免本文件"两侧都生效。
    /// 没有这条，"扫到 0 处违规"与"一条都没扫"在数据集里逐字节同形（前言 ⑥）。
    #[test]
    fn scan_surface_cuts_test_code_and_skips_itself() {
        let files = prod_surface();
        require_volume(&files, 80, 20_000, "unwrap 守卫采集面控制组");
        assert!(
            !files
                .iter()
                .any(|f| f.rel == "src/handler/no_panic_guard.rs"),
            "本文件必须被豁免：夹具里的被禁形态不是违规"
        );
        // 反向对照：默认口径确实**不含**集成测试树，但开关一开就必须看得见（否则两向皆可过）
        assert!(
            !files
                .iter()
                .any(|f| f.rel.starts_with("src/integration_tests/")),
            "默认口径不得把集成测试树算进生产码——那里实测有 96 处 `unwrap()`，混进来会让守卫恒红"
        );
        let with_it = prod_files(&Scan {
            include_integration_tests: true,
            exclude: &["src/handler/no_panic_guard.rs"],
            ..Default::default()
        });
        assert!(
            with_it
                .iter()
                .any(|f| f.rel.starts_with("src/integration_tests/")),
            "`include_integration_tests` 必须真的生效"
        );
        // 合成违规证明刀是快的：生产行必须点名、属性之后的不得混进来
        let synthetic = normalize(
            "fn h() { value.unwrap() }\n#[cfg(test)]\nmod t { fn g() { other.unwrap() } }\n",
            &Scan::default(),
        );
        let hit = find_unwrap_lines(&synthetic);
        assert_eq!(
            hit,
            vec![(1usize, "fn h() { value.unwrap() }".to_string())],
            "生产码里的 unwrap 必须被点名，`#[cfg(test)]` 之后的不得混进来"
        );
    }
}
