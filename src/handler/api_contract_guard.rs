//! API 出口契约总锁（批七十四 轮 27，§一.4/§一.5/§一.16）
//!
//! 五族判据，全部是**反向**判据（问"该做的都做了吗"，不是"做了的对吗"）：
//!
//! 1. **错误/成功体契约**（C.8）：handler 不得手搓 `{"code":200,"msg":"ok"}`，
//!    也不得把返回类型写成 `Result<Json<serde_json::Value>, _>`。手搓体绕过 i18n、
//!    绕过 `trace_id`，而且让"契约守卫"永远看不见这一族端点（`data_rule_handler` 两处即此形）。
//! 2. **凭据列不得进无关链路**（§一.16）：`sys_user` 的 `Entity::find()` 未接投影
//!    就把**列表行**取出来，会把整行读进内存——含 `password` 的 argon2 摘要。群发/搜索/仪表盘三类聚合只需要两三个字段，
//!    凭据摘要出现在这些链路里没有任何功能理由，只有泄露理由（将来加一行日志或一次序列化就是事故）。
//!    接收者**由导入行派生**（`Entity as SysUser` 这一形态旧实现结构上打不中，b140 补面当天
//!    抓到 3 处真实未投影读）；取列表的形态含 `.all(` / `.paginate(` / 仓储的 `find_many(`·
//!    `find_many_conn(`（第三种把执行藏在别人的调用里）。整行读唯一的合法宿主是
//!    `src/repository/**` 里签名声明 `-> …Model…` 的查询 API——那是它声明的契约，不是豁免名单。
//! 3. **绝对路径折叠只许有『一处实现 + 一处刻意独立的出口探针』**（C.9）：正则实现只能住在
//!    `common::redact`；`/health` 出口侧允许一条**故意不复用** sanitizer 的独立断言
//!    （复用会让"sanitizer 失效"与"探针通过"同时成立＝自证清白的虚锁）。
//!    出现第三处就是复制实现 ⇒ 红。两处各写一遍必然漂移，而漂移的方向通常是"新出口没人管"。
//! 4. **garde 规则必须真的被执行**（批七十四 B2）：`#[derive(Validate)]` + `#[garde(..)]`
//!    写在一个从未校验的 DTO 上，视觉效果与"已校验"完全相同，测试也照样绿——它是**静默的死规则**。
//!    实测本批抓到 4 条（`BindOauthDto.handoff` / `ReportStatusDto.status` / `SubStatusDto.status` /
//!    `FlowGraphSubmitDto.{flow_code,title}`），全部已改为 `ValidatedJson`。
//! 5. **裸 SQL 的解码失败不得被折成默认值**（批一百五十 项 34）：`QueryResult::try_get` 返回
//!    `Result`，而 `Result` 有三种事实——读到值、值本身是 NULL、**这一列定不了位**。
//!    `.unwrap_or(0)` / `.ok()` 折叠掉的正是第三种：SCIM 列表把 `COUNT(*)` 读失败折成
//!    `totalResults = 0` 而 `resources` 非空 ⇒ 违反分页契约，IdP 据此**漏建**同步对象；
//!    逐行折 0 再 `filter(!= 0)` ⇒ 整行静默丢弃、响应照常 200 且零留痕。
//!    唯一合法来路是 [`crate::common::raw_cell`]（`Err` 带列名上抛）。判据两条腿方向不同：
//!    **承诺面**（本批关掉的两份 SCIM 文件 0 处 + 接线点数达标）与**全生产码棘轮**
//!    （这一族还有历史欠账，按实登记，所以判"新增即红 / 减少必须同批刷新"而不是"存在即红"——
//!    后者唯一的结局是被放宽，前言 ⑯(c)）。同步腿的存在理由见 `fold_scan::sync_shape_hits`：
//!    `try_get` 没有 `.await`，要求它的那一把对它结构性打不中。
//!
//! 口径与同目录 [`fail_closed_guard`] / [`no_panic_guard`] 一致：只扫 `#[cfg(test)]` 之前的生产码，
//! 并剔除 `//` 行（治理点的注释会引用被禁写法作为说明）。
//! 每条判据都配**合成违规控制组**——证明扫描器真的能抓到，而不是一直返回 0。

#[cfg(test)]
mod api_contract_mod {
    use crate::common::prod_scan::{self, Comments, ProdFile, Scan};

    /// 本锁的采集口径：生产码 + **剔除**注释行（判据按语句序列匹配，注释会引用被禁形态）。
    /// 行号定位由另一把锁（`dead_face_guard`）负责，那边用 `Comments::Blank`。
    fn scan_cfg(exclude: &'static [&'static str], roots: &'static [&'static str]) -> Scan<'static> {
        Scan {
            comments: Comments::Drop,
            exclude,
            roots,
            ..Default::default()
        }
    }

    const SELF_EXCLUDE: &[&str] = &["src/handler/api_contract_guard.rs"];

    /// 生产码语句：`#[cfg(test)]` 之前 + 剔除 `//` 行注释
    fn prod_src(rel: &str) -> String {
        prod_scan::prod_file(rel, &scan_cfg(SELF_EXCLUDE, &["src"])).text()
    }

    fn to_rel_pairs(files: Vec<ProdFile>) -> Vec<(String, String)> {
        files
            .into_iter()
            .map(|f| (f.rel.clone(), f.text()))
            .collect()
    }

    // ==================== 判据本体（纯函数，供真实码与控制组共用） ====================

    /// 收集本文件里 `serde_json::Value` 的别名（b665：补 alias 盲区）。
    /// 兼容 `use serde_json::Value as JsonValue;` 与 `use serde_json::{Value as V, json};`。
    fn serde_json_value_aliases(text: &str) -> Vec<String> {
        let mut aliases = vec!["Value".to_string(), "serde_json::Value".to_string()];
        for line in text.lines() {
            let t = line.trim();
            if !t.starts_with("use ") || !t.contains("serde_json") {
                continue;
            }
            let body = t.trim_start_matches("use ").trim_end_matches(';').trim();
            let body = body.strip_prefix("serde_json::").unwrap_or(body);
            let body = body.trim_matches(|c| c == '{' || c == '}');
            for part in body.split(',') {
                let part = part.trim();
                if let Some((src, alias)) = part.split_once(" as ")
                    && src.trim() == "Value"
                    && !alias.trim().is_empty()
                {
                    aliases.push(alias.trim().to_string());
                }
            }
        }
        aliases
    }

    /// 该行是否声明了裸 `Result<Json<Value>, _>`（含 `Value` 的导入别名与限定名）。
    fn line_returns_raw_json_value(line: &str, aliases: &[String]) -> bool {
        let t = line.replace(' ', "");
        let Some(pos) = t.find("Result<") else {
            return false;
        };
        let rest = &t[pos..];
        let Some(json_at) = rest.find("Json<") else {
            return false;
        };
        let inner = &rest[json_at + "Json<".len()..];
        aliases
            .iter()
            .any(|alias| inner.starts_with(&format!("{alias}>")))
    }

    /// 判据 1：返回**手搓契约体**的位置（字面 `"code": 200` / 裸 `Json<Value>` 成功体）
    ///
    /// b665：原实现只认字面 `Result<Json<serde_json::Value>`，漏掉 AI handler 那种
    /// `use serde_json::Value` 后的 `Json<Value>`（以及任意 `as` 别名）。现在按本文件
    /// 的 `serde_json::Value` 别名集合判定，采集面不再依赖书写形态。
    fn contract_hits(text: &str) -> Vec<String> {
        let aliases = serde_json_value_aliases(text);
        let mut hits = Vec::new();
        for line in text.lines() {
            let t = line.replace(' ', "");
            if t.contains("\"code\":200") {
                hits.push(format!("手搓 code=200 体: {}", line.trim()));
            }
            if line_returns_raw_json_value(line, &aliases) {
                hits.push(format!("裸 Json<Value> 成功体: {}", line.trim()));
            }
        }
        hits
    }

    /// 本文件里所有"指向 `sys_user` 的 `Entity`"的接收者写法。
    ///
    /// **为什么需要这一层**（b140 立案）：判据 2 原先只匹配字面 `sys_user::Entity::find()`，
    /// 而仓里普遍写 `use crate::entity::sys_user::{Column as UserColumn, Entity as SysUser}`
    /// ⇒ `SysUser::find()` 这种形态**结构上永远打不中**。报表看板的"用户增长"数据源就是这样
    /// 把 sys_user 整行（含 `password` 的 argon2 摘要）读进内存、而门禁一路绿灯的——
    /// 与 AGENTS「字符串形状锁看不见 `format!` 模板」是同一条纪律的别名面。
    fn sys_user_entity_receivers(text: &str) -> Vec<String> {
        let mut names = vec!["sys_user::Entity".to_string()];
        // needle 之后必须**不是标识符字符**：`entity::sys_user` 是 `entity::sys_user_role`
        // / `entity::sys_user_dept` / `entity::sys_user_credential` 的**前缀**，按子串扫会把
        // 别家实体的别名登记成本判据的接收者 —— 实测一次产出 6 处假违规（sys_role.rs 的
        // `SysUserRole::find()` 首当其冲）。方向是"宁可少认别名"也不得多认：多认会把
        // 无关读路径判成凭据面缺陷，人照着提示去投影列就是改错地方的产品码。
        const NEEDLE: &str = "entity::sys_user";
        let is_ident_start =
            |c: Option<char>| matches!(c, Some(ch) if ch.is_ascii_alphanumeric() || ch == '_');
        let mut rest = text;
        while let Some(pos) = rest.find(NEEDLE) {
            let after = &rest[pos + NEEDLE.len()..];
            if is_ident_start(after.chars().next()) {
                rest = after;
                continue;
            }
            let tail = after;
            // 只在本条 use 语句的范围内找花括号（越过 `;` 就是下一条语句了）
            let stmt_end = tail.find(';').unwrap_or(tail.len());
            let stmt = &tail[..stmt_end];
            if let Some(open) = stmt.find('{') {
                // 闭括号只能在**开括号之后**找：在整条语句里找 `}` 会命中上一条语句留下的
                // 那个（`rest` 是从分号之后继续扫的，起点前可能还有未配平的 `}`），
                // 于是 `start > end` ⇒ panic「byte range starts at 189 but ends at 82」。
                // 判据源里 panic 的症状是"整把锁不再产出结论"，比误报更坏。
                let body = &stmt[open + 1..];
                let inner = &body[..body.find('}').unwrap_or(body.len())];
                for item in inner.split(',') {
                    let item = item.trim();
                    let Some((src, alias)) = item.split_once(" as ") else {
                        continue;
                    };
                    if src.trim() == "Entity" && !alias.trim().is_empty() {
                        names.push(alias.trim().to_string());
                    }
                }
            } else if let Some(single) = stmt.strip_prefix("::Entity") {
                // `use crate::entity::sys_user::Entity as SysUser;` / `::Entity;`
                let head = single.split(';').next().unwrap_or("");
                if let Some((_, alias)) = head.split_once(" as ") {
                    if !alias.trim().is_empty() {
                        names.push(alias.trim().to_string());
                    }
                } else {
                    names.push("Entity".to_string());
                }
            }
            rest = &tail[stmt_end..];
        }
        names.sort();
        names.dedup();
        names
    }

    /// 判据 2：`sys_user` 的 `Entity::find()` 在**取列表行**前未接投影
    ///
    /// 取列表行的形态有三种（实测全集）：`.all(..)` / `.paginate(..)` / 仓储的
    /// `find_many(..)`·`find_many_conn(..)`——第三种最隐蔽，因为它把执行写在了
    /// **另一个人的调用**里（`sys_dept_service` 部门删除前的用户计数即此形）。
    /// 只 `.one(..)`/`.count(..)`/`.exists(..)` 的语句不取列表 ⇒ 不算违规。
    ///
    /// **作用域边界（必须是结构事实，不是字符串白名单）**：整行读只有一个合法宿主——
    /// `src/repository/**` 里那些**签名把 `Model` 交给调用方**的查询 API。那是它声明的契约
    /// （消费方随后映射成 Vo），而 service/handler 侧的临时聚合取数没有这个理由。
    /// 两个条件同时成立才豁免，缺一个照旧红：只按签名 exempt 会让任何文件写 `-> Vec<Model>`
    /// 就绕过判据；只按目录 exempt 会让仓储里不返回 Model 的聚合读（本批实测 2 处）被藏起来。
    ///
    /// 推进必须逐条走到"本条 find 的终结调用"再继续：遇到 count 就 `break` 会把同文件后面
    /// 所有未投影取行**整体吞掉**（控制组 ④ 正是为这条路径而存在——初版就是这么漏的，
    /// 被自己的控制组抓回，同 §测试门禁"回归锁必须变异证伪"）。
    /// 区间还必须停在**下一个 `::find(`** 之前：同一个函数里常有第二条查询（dashboard 的
    /// `join!` 五个 `async {}` 块），越过它去找终结调用会把别人的 `.all(` 算成本条的结局。
    fn unprojected_user_loads(rel: &str, text: &str) -> Vec<String> {
        /// 取列表行的终结形态
        const ROW_LIST_FORMS: &[&str] = &[".all(", ".paginate(", "find_many(", "find_many_conn("];
        /// 投影形态（本仓实测用到的全部四种 + `select_only` 前置）
        const PROJECTION_FORMS: &[&str] = &[
            "select_only",
            "into_tuple",
            "into_model",
            "into_json",
            ".column(",
            ".select(",
        ];
        let receivers = sys_user_entity_receivers(text);
        let items = fn_item_ranges(text);
        // 所有实体的 `::find(` 出现位置（升序）：用作**区间终点**。
        // 不切"到下一个 sys_user 的 find"，因为中间可能夹着别的实体的链——
        // 那半条链里的 `select_only` 会把本条的未投影洗成"已投影"（假绿方向，比误报坏）。
        let mut find_marks: Vec<usize> = Vec::new();
        {
            let mut from = 0usize;
            while let Some(p) = text[from..].find("::find(") {
                find_marks.push(from + p);
                from = from + p + 1;
            }
        }
        let mut hits = Vec::new();
        for pat in receivers {
            let needle = format!("{pat}::find()");
            let mut sites: Vec<usize> = Vec::new();
            {
                let mut from = 0usize;
                while let Some(p) = text[from..].find(&needle) {
                    sites.push(from + p);
                    from = from + p + 1;
                }
            }
            for abs in sites {
                let line_no = text[..abs].matches('\n').count() + 1;
                let after = abs + needle.len();
                let tail = &text[after..];
                let next_mark = find_marks
                    .iter()
                    .find(|m| **m >= after)
                    .map(|m| m - after)
                    .unwrap_or(tail.len());
                let item = items.iter().find(|(s, e, _)| *s <= abs && abs < *e);
                let fn_end = item
                    .map(|(_, e, _)| (*e).saturating_sub(after))
                    .unwrap_or(tail.len());
                let region_end = next_mark.min(fn_end).min(tail.len());
                let region = &tail[..region_end];
                let term = ROW_LIST_FORMS
                    .iter()
                    .filter_map(|f| region.find(*f).map(|p| (p, *f)))
                    .min_by_key(|(p, _)| *p);
                if let Some((n, form)) = term {
                    let between = &region[..n];
                    if !PROJECTION_FORMS.iter().any(|p| between.contains(p)) {
                        // 豁免条件：仓储层 + 本条所在函数的签名声明把 Model 交给调用方
                        let in_repo = rel.starts_with("src/repository/");
                        let model_contract = item.is_some_and(|(_, _, sig)| sig.contains("Model"));
                        if !(in_repo && model_contract) {
                            let (file_line, excerpt) = real_line_of(rel, text, line_no);
                            hits.push(format!(
                                "{file_line} 行 `{needle}` 未投影就取列表行（{form}）⇒ \
                                 加 select_only/column/into_tuple，或把存在性判定下推 SQL\
                                 [视图行 {line_no}｜原文 `{excerpt}`｜豁免仅限仓储的 Model \
                                 契约函数：in_repo={in_repo} model_contract={model_contract}]"
                            ));
                        }
                    }
                }
                // 无终结形态 = 单行读 / 只计数 / builder 在本文件内不取行 ⇒ 本判据不管
            }
        }
        hits.sort();
        hits
    }

    /// 按"顶层 item 边界"切出的函数区间：`(函数头字节偏移, 区间末尾字节偏移, 签名字节串)`。
    ///
    /// 边界取 `fn_def_name` 认定的函数头 + 花括号配平（与 `fn_body` 同一把尺，不另写一份），
    /// 而不是"到下一个 `;`"：本仓把查询 builder 存进变量的写法（`let mut query = X::find();`）
    /// 其后还有若干条 `query = query.filter(..);`，用 `;` 截断会把合法形态判成"终结调用
    /// 静态判不到"（实测 10 处噪声，全是 dashboard 的 count 聚合——那是每轮产出噪声的负资产）。
    fn fn_item_ranges(text: &str) -> Vec<(usize, usize, String)> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        let mut starts: Vec<usize> = Vec::new();
        for line in text.split_inclusive('\n') {
            if fn_def_name(line).is_some() {
                starts.push(offset);
            }
            offset += line.len();
        }
        for start in starts {
            // 花括号配平求函数体末尾
            let bytes = &text[start..];
            let mut depth = 0i32;
            let mut opened = false;
            let mut end = bytes.len();
            for (k, ch) in bytes.char_indices() {
                match ch {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => {
                        depth -= 1;
                        if opened && depth <= 0 {
                            end = k + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let stop = start + end;
            // 签名 = 头行到第一个 `{`（返回类型就在这一段里）
            let head = &text[start..stop];
            let sig = match head.find('{') {
                Some(c) => head[..c].to_string(),
                None => head.to_string(),
            };
            out.push((start, stop, sig));
        }
        out
    }

    /// 把"注释行不计"的视图行号换算成**真实文件行号**，并带上该行的原文片段。
    ///
    /// 本锁用 `Comments::Drop`（判据按语句序列匹配，注释会引用被禁写法），于是视图行号必然
    /// 早于文件行号——实测偏差 0～105 行不等。文案里的行号若不换算，人照着改就会改到别处
    /// （§测试门禁 ⑨"错误提示把人支使去把事实签反"在**定位**面上的形状）。
    /// 换算尺：视图里那一行的**去空白原文**去真实文件按序匹配（同第 k 次出现对第 k 次），
    /// 匹配不到（合成夹具、行被折行）⇒ 退回视图行号并在片段里给出原文，不假装精确。
    fn real_line_of(rel: &str, text: &str, view_line: usize) -> (usize, String) {
        let view = text
            .split('\n')
            .nth(view_line.saturating_sub(1))
            .unwrap_or("");
        let probe = view.trim().to_string();
        let excerpt: String = probe.chars().take(72).collect();
        if probe.is_empty() {
            return (view_line, excerpt);
        }
        let rank = text
            .split('\n')
            .take(view_line - 1)
            .filter(|l| l.trim() == probe)
            .count();
        let raw = match std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel),
        ) {
            Ok(raw) => raw,
            Err(_) => return (view_line, excerpt),
        };
        let hit = raw
            .lines()
            .enumerate()
            .filter(|(_, l)| l.trim() == probe)
            .nth(rank)
            .map(|(i, _)| i + 1);
        (hit.unwrap_or(view_line), excerpt)
    }

    /// 判据 3：绝对路径正则的实现点计数（盘符字符类是这类正则的必经形态，
    /// 用它做锚比"整条正则字面量"稳——正则本体随口径演进（b74 轮 27 就从"任意 ≥3 段"
    /// 改成"已知文件系统根"），锚却不该跟着改）
    fn abs_path_impl_files(files: &[(String, String)]) -> Vec<String> {
        files
            .iter()
            .filter(|(_, text)| text.contains("[A-Za-z]:["))
            .map(|(rel, _)| rel.clone())
            .collect()
    }

    fn handler_files() -> Vec<(String, String)> {
        // 本守卫自身含判据字面量，必须排除（同 b74 轮 24 的"扫描器抓到自己"教训）
        to_rel_pairs(prod_scan::prod_files(&scan_cfg(
            SELF_EXCLUDE,
            &["src/handler"],
        )))
    }

    fn data_layer_files() -> Vec<(String, String)> {
        to_rel_pairs(prod_scan::prod_files(&scan_cfg(
            SELF_EXCLUDE,
            &["src/service", "src/repository", "src/handler"],
        )))
    }

    // ==================== 判据 4 的扫描器（纯函数，真实码与控制组共用） ====================

    /// 生产码**行**视图（`#[cfg(test)]` 之前；注释行置空而不是丢弃，以保持真实行号）
    ///
    /// 采集口径来自 [`crate::common::prod_scan`]（批七十五 B9）——同一份源码在 garde 锁、
    /// i18n 锁、死面锁里必须是**同一种形态**，否则一个锁红一个锁绿只是实现差异。
    /// 保留本包装函数：控制组要能直接喂合成源码，而合成源码不需要走文件系统。
    fn prod_lines(text: &str) -> Vec<String> {
        prod_scan::normalize(text, &Scan::default())
    }

    /// 全 `src` 生产码行视图（排除本守卫自身：判据字面量会命中自己的扫描器）
    fn src_line_files() -> Vec<(String, Vec<String>)> {
        let files = prod_scan::prod_files(&Scan {
            exclude: SELF_EXCLUDE,
            include_integration_tests: true,
            ..Default::default()
        });
        assert!(
            files.len() > 200,
            "扫描面必须覆盖全仓（实际 {} 个 .rs，过小说明遍历坏了）",
            files.len()
        );
        files.into_iter().map(|f| (f.rel, f.lines)).collect()
    }

    /// 把**跨行书写的属性**折成一条逻辑行（返回 `(首个物理行下标, 折叠后文本)`）。
    ///
    /// 存在的理由（批七十五 B5）：`derives_validate` / `garde_args` 原是按"一行写完"识别的，
    /// 于是把 `#[derive(...)]` 或 `#[garde(...)]` 换行写，整个 DTO 就**静默退出判据面**——
    /// 属性格式不该决定一条校验规则是否被检查。折叠后判据与书写格式无关。
    /// 只折以 `#[` 开头的行（属性），函数签名等保持原样；配不平或超过 12 行则原样返回，
    /// 避免把畸形片段并进下一段代码。
    fn logical_lines(lines: &[String]) -> Vec<(usize, String)> {
        let mut out: Vec<(usize, String)> = Vec::new();
        let mut i = 0usize;
        while i < lines.len() {
            let t = lines[i].trim_start();
            if t.starts_with("#[") {
                let mut acc = lines[i].clone();
                let mut j = i;
                while balance_delta(&acc) > 0 && j + 1 < lines.len() && j - i < 12 {
                    j += 1;
                    acc.push(' ');
                    acc.push_str(lines[j].trim());
                }
                if balance_delta(&acc) == 0 {
                    out.push((i, acc));
                    i = j + 1;
                    continue;
                }
            }
            out.push((i, lines[i].clone()));
            i += 1;
        }
        out
    }

    /// `(`/`[`/`{` 与闭合符的净差（字符串字面量内的括号不计）。
    fn balance_delta(s: &str) -> i32 {
        let mut d = 0i32;
        let mut in_str = false;
        let mut prev_bs = false;
        for c in s.chars() {
            if in_str {
                if c == '"' && !prev_bs {
                    in_str = false;
                }
                prev_bs = c == '\\' && !prev_bs;
                continue;
            }
            match c {
                '"' => {
                    in_str = true;
                    prev_bs = false;
                }
                '(' | '[' | '{' => d += 1,
                ')' | ']' | '}' => d -= 1,
                _ => {}
            }
        }
        d
    }

    /// 归属对账：每一条 `#[garde(` 必须落在一个**被识别为 derive(Validate)** 的结构体里。
    ///
    /// 这条补的是"格式即豁免"的另一半：即使折叠修好了多行 derive，仍然可能有 garde
    /// 属性挂在没 derive Validate 的结构上（garde 规则永不执行，且旧判据完全看不见它）。
    fn garde_attrs_without_validate_dto(
        files: &[(String, Vec<String>)],
        live: &std::collections::BTreeSet<String>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for (rel, lines) in files {
            let logical = logical_lines(lines);
            // 结构体作用域跟踪：(名字, 进入时的深度, 该结构是否被识别)
            let mut depth = 0i32;
            let mut scope: Option<(String, i32)> = None;
            for (idx, text) in &logical {
                let before = depth;
                depth += balance_delta(text);
                if let Some(name) = struct_name_of(text) {
                    scope = Some((name, before));
                }
                if let Some((_, enter)) = &scope
                    && depth <= *enter
                {
                    scope = None;
                }
                if garde_args(text).is_some() {
                    let named_struct = scope
                        .as_ref()
                        .map(|(n, _)| n.clone())
                        .unwrap_or_else(|| "<非结构体作用域>".to_string());
                    if !live.contains(&named_struct) {
                        out.push(format!(
                            "{rel}:{} garde 属性挂在 {named_struct} 上",
                            idx + 1
                        ));
                    }
                }
            }
        }
        out
    }

    /// `struct NAME` 行 ⇒ 结构体名（仅认 `pub struct` / `struct` 两种形态）
    fn struct_name_of(line: &str) -> Option<String> {
        let t = line.trim_start();
        let t = t.strip_prefix("pub ").unwrap_or(t);
        let rest = t.strip_prefix("struct ")?;
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        (!name.is_empty()).then_some(name)
    }

    /// `#[garde(<args>)]` ⇒ `<args>`（用 `rfind` 收尾，兼容 `custom(validate_x))` 嵌套括号）
    fn garde_args(line: &str) -> Option<&str> {
        let rest = line.trim_start().strip_prefix("#[garde(")?;
        let end = rest.rfind(")]")?;
        Some(&rest[..end])
    }

    /// derive 列表里是否含 `Validate`（含 `garde::Validate` 全路径形态）
    fn derives_validate(line: &str) -> bool {
        let Some(open) = line.find("#[derive(") else {
            return false;
        };
        let inner = &line[open + "#[derive(".len()..];
        let Some(close) = inner.find(")]") else {
            return false;
        };
        inner[..close].split(',').any(|d| {
            d.trim()
                .rsplit("::")
                .next()
                .is_some_and(|last| last == "Validate")
        })
    }

    /// derive 了 `Validate` 的结构体：`(名字, 是否含至少一条非 skip 规则)`。
    ///
    /// 一次遍历出两个事实，避免"活 DTO 集合"与"Validate 结构集合"各扫一遍源码后
    /// 对同一份文件得出不同结论（两把锁的输入必须来自同一次解析）。
    ///
    /// **窗口按 `logical` 的下标（位置）推进，不能按行号**：`logical_lines` 产出的是
    /// `(原始行号, 文本)`，`.skip(*i)` 里的 `*i` 是行号，把它当位置用会在文件前半段少跳、
    /// 后半段跳过整段 ⇒ 结构体"确实 derive 了 Validate 却没被认出来"（本轮实测：
    /// `sys_web_hook_service.rs:419` 的 `WebhookTestSendDto` 在 900 行文件里被 skip(419)
    /// 直接越过，归属对账把它报成孤儿）。这与本仓反复自曝的"扫描器把行号当字节号"同族，
    /// 且短合成源码里行号恰好等于位置 ⇒ 原控制组永远抓不到，故下面补了带空行填充的对照。
    fn derived_validate_structs(files: &[(String, Vec<String>)]) -> Vec<(String, bool)> {
        let mut out: Vec<(String, bool)> = Vec::new();
        for (rel, lines) in files {
            let _ = rel;
            // 折叠后判据与属性书写格式无关（批七十五 B5）
            let logical = logical_lines(lines);
            for (pos, (_, l)) in logical.iter().enumerate() {
                if !derives_validate(l) {
                    continue;
                }
                // 结构体名最多在 derive 之后 4 条逻辑行内（中间可夹 #[serde(...)]）
                // 窗口按 `logical` 的**位置**切（切片而非下标循环），返回的 `at` 也是位置，
                // 供下面 `.skip(at + 1)` 用——两处必须同一口径，否则又回到行号/下标混用。
                let mut found: Option<(String, usize)> = None;
                for (off, w) in logical[pos..(pos + 5).min(logical.len())]
                    .iter()
                    .enumerate()
                {
                    if let Some(n) = struct_name_of(&w.1) {
                        found = Some((n, pos + off));
                        break;
                    }
                }
                let Some((name, at)) = found else { continue };
                let mut live = false;
                for (_, bl) in logical.iter().skip(at + 1) {
                    let bt = bl.trim();
                    if bt == "}" {
                        break;
                    }
                    if let Some(args) = garde_args(bt)
                        && args.trim() != "skip"
                    {
                        live = true;
                        break;
                    }
                }
                out.push((name, live));
            }
        }
        out
    }

    /// 「derive 了 Validate 且**至少有一条非 skip 的 garde 规则**」的结构体名。
    ///
    /// 只写 `#[garde(skip)]` 的 DTO 不参与判据 4——它没有"本该生效却没生效"的规则，
    /// 把它算进来等于给锁加噪声。
    fn live_garde_dtos(files: &[(String, Vec<String>)]) -> std::collections::BTreeSet<String> {
        derived_validate_structs(files)
            .into_iter()
            .filter(|(_, live)| *live)
            .map(|(n, _)| n)
            .collect()
    }

    // ==================== 判据 5（批八十五）：DTO 的线上字段名必须显式声明 ====================

    /// 被 `ValidatedJson<T>` / `ValidatedQuery<T>` / `ValidatedForm<T>` / `LenientForm<T>`
    /// 消费的 DTO 名。
    ///
    /// 取"提取点实际消费到的"而不是"所有 derive(Deserialize) 的结构"：只有走这些提取器的
    /// DTO 才与本仓前端的 camelCase 约定直接相遇（其余结构要么是响应体、要么是内部类型）。
    ///
    /// b431：`LenientForm` 的加入理由——导出/清理族的 15 个查询 DTO 全部由它提取
    /// （改造前是裸 `Form`，同样不在采集面内），它们**照样**与前端 `download()` 的
    /// 表单体直接相遇。改造前 `ValidatedForm<` 这个名字在仓里**根本不存在**
    /// （判据 5 的采集面里有一条恒不命中的空标记），本次一并订正为真实类型。
    ///
    /// **路径必须取最后一段**：`ValidatedJson<config_service::AiConfigUpdateDto>` 是全仓唯一
    /// 的限定名写法（`ai/handler.rs:214`）。按"标识符字符"截会截出模块名 `config_service`
    /// ——那个"DTO"当然定位不到定义，于是本条既误报一项、又**静默漏掉真正的 DTO**。
    fn validated_extractor_dtos(
        files: &[(String, Vec<String>)],
    ) -> std::collections::BTreeSet<String> {
        const MARKS: [&str; 4] = [
            "ValidatedJson<",
            "ValidatedQuery<",
            "ValidatedForm<",
            "LenientForm<",
        ];
        let mut out = std::collections::BTreeSet::new();
        for (_, lines) in files {
            for l in lines {
                for mark in MARKS {
                    let mut rest = l.as_str();
                    while let Some(pos) = rest.find(mark) {
                        let tail = &rest[pos + mark.len()..];
                        let path: String = tail
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                            .collect();
                        let name = path.rsplit("::").next().unwrap_or("");
                        if !name.is_empty() && name != "T" {
                            out.insert(name.to_string());
                        }
                        rest = tail;
                    }
                }
            }
        }
        out
    }

    /// 结构体的"线上形状"：`(所在文件, 容器属性块折叠文本, 体内逻辑行)`；找不到定义返回 `None`。
    ///
    /// 属性块**向上**收集连续的 `#[...]`（`#[serde(rename_all)]` 就写在 `pub struct` 前一行），
    /// 且必须用 `logical_lines`：属性换行书写时物理行是残片，按物理行匹配会认不出 `rename_all`
    /// ——那正是批七十五 B5 立过的"格式即豁免"形状。
    fn struct_wire_shape(
        files: &[(String, Vec<String>)],
        name: &str,
    ) -> Option<(String, String, Vec<String>)> {
        for (rel, lines) in files {
            let logical = logical_lines(lines);
            for (pos, (_, l)) in logical.iter().enumerate() {
                if struct_name_of(l).as_deref() != Some(name) {
                    continue;
                }
                let mut attrs = String::new();
                let mut k = pos;
                while k > 0 {
                    let prev = logical[k - 1].1.trim().to_string();
                    if prev.starts_with("#[") {
                        attrs = format!("{prev} {attrs}");
                        k -= 1;
                    } else {
                        break;
                    }
                }
                let mut body: Vec<String> = Vec::new();
                for (_, bl) in logical.iter().skip(pos + 1) {
                    let bt = bl.trim();
                    if bt == "}" {
                        break;
                    }
                    body.push(bt.to_string());
                }
                return Some((rel.clone(), attrs, body));
            }
        }
        None
    }

    /// 字段名（`pub xxx: T` / `xxx: T` 的行首标识符），非字段行返回 `None`。
    fn field_name_of(line: &str) -> Option<String> {
        let head = line.split(':').next()?.trim();
        let head = head.strip_prefix("pub ").unwrap_or(head).trim();
        let owned = head.strip_prefix("pub(crate) ").unwrap_or(head).trim();
        if owned.is_empty()
            || !owned
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return None;
        }
        Some(owned.to_string())
    }

    /// 违规 = 字段名含下划线，而线上名没有任何声明（既无容器级 `rename_all`，也无字段级
    /// `rename` / `alias`）。serde 缺省按 Rust 字段名解键 ⇒ camelCase 的调用方**必然 400**。
    fn dto_wire_shape_hits(files: &[(String, Vec<String>)]) -> Vec<String> {
        let mut hits = Vec::new();
        for name in validated_extractor_dtos(files) {
            let Some((rel, attrs, body)) = struct_wire_shape(files, name.as_str()) else {
                hits.push(format!(
                    "{name}：被 Validated* 消费却定位不到结构体定义（采集面漏项，判据覆盖不到它）"
                ));
                continue;
            };
            let container_declared = attrs.contains("rename_all");
            let mut pending_serde = false;
            for ln in &body {
                if ln.starts_with("#[") {
                    if ln.starts_with("#[serde(") && (ln.contains("rename") || ln.contains("alias"))
                    {
                        pending_serde = true;
                    }
                    continue;
                }
                let Some(field) = field_name_of(ln) else {
                    pending_serde = false;
                    continue;
                };
                if field.contains('_') && !container_declared && !pending_serde {
                    hits.push(format!(
                        "{rel}::{name} 字段 `{field}` 未声明线上名（serde 按 snake_case 解键，camelCase 调用方必然 400 parse_failed）"
                    ));
                }
                pending_serde = false;
            }
        }
        hits
    }

    /// 行首（允许 `pub` / `async` / `pub(crate)` 修饰）的 `fn NAME` ⇒ `NAME`
    fn fn_def_name(line: &str) -> Option<String> {
        let t = line.trim_start();
        let idx = t.find("fn ")?;
        let prefix = &t[..idx];
        // 只认"函数头在行首"：`let f = fn`、`-> ` 位置、宏内字符串都被这个白名单挡掉
        if !prefix
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == ' ' || c == '(' || c == ')')
        {
            return None;
        }
        let rest = &t[idx + 3..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        (!name.is_empty()).then_some(name)
    }

    /// 从 `start`（函数头行）起做花括号配平，返回整个函数（含签名）
    fn fn_body(lines: &[String], start: usize) -> String {
        let mut depth = 0i32;
        let mut opened = false;
        let mut out = String::new();
        for l in lines.iter().skip(start) {
            out.push_str(l);
            out.push('\n');
            for c in l.chars() {
                match c {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if opened && depth <= 0 {
                break;
            }
        }
        out
    }

    /// 顶层逗号切分（忽略 `<>` / `()` / `[]` 内的逗号）——用于拆函数签名形参表
    fn split_top_level(s: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut depth = 0i32;
        let mut start = 0usize;
        for (i, c) in s.char_indices() {
            match c {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        out.push(&s[start..]);
        out
    }

    /// 在函数文本（头几行）里找"类型恰为 `dto`"的形参名（支持 `&Dto` / `&mut Dto` / 全路径类型）
    ///
    /// 只在**形参表内**拆分：整条签名一起按逗号拆是错的——参数表的 `(` 让所有顶层逗号
    /// 都落在 depth≥1，一次都拆不开（本函数初版就栽在这儿，被自己的控制组 ④ 抓回）。
    fn param_of_dto(fn_text: &str, dto: &str) -> Option<String> {
        let open = fn_text.find('(')?;
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in fn_text[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = close?;
        for seg in split_top_level(&fn_text[open + 1..close]) {
            let s = seg.trim();
            let Some(colon) = s.find(':') else { continue };
            let raw_name = s[..colon].trim();
            let pname = raw_name
                .strip_prefix("mut ")
                .unwrap_or(raw_name)
                .trim()
                .to_string();
            if pname.is_empty() || !pname.chars().all(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let mut ty = s[colon + 1..].trim();
            ty = ty.strip_prefix('&').unwrap_or(ty).trim();
            ty = ty.strip_prefix("mut ").unwrap_or(ty).trim();
            // 类型可能写成 `sys_oauth_service::BindOauthDto`，取最后一段路径
            let last = ty.rsplit("::").next().unwrap_or("");
            if last == dto {
                return Some(pname);
            }
        }
        None
    }

    /// `text` 中是否以**独立单词**形式出现 `word`（避免 `dto` 命中 `dto2` / `xdto`）
    fn contains_word(text: &str, word: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let w: Vec<char> = word.chars().collect();
        if w.is_empty() {
            return false;
        }
        let is_ident = |c: char| c.is_alphanumeric() || c == '_';
        chars.windows(w.len()).enumerate().any(|(i, win)| {
            win == w
                && !chars.get(i.wrapping_sub(1)).is_some_and(|c| is_ident(*c))
                && !chars.get(i + w.len()).is_some_and(|c| is_ident(*c))
        })
    }

    /// 某个函数体是否真的对该形参执行了 garde 校验
    fn validates_param(body: &str, pname: &str) -> bool {
        [
            format!("i18n::validate(&{pname}"),
            format!("i18n::validate(&mut {pname}"),
            format!("{pname}.validate()"),
        ]
        .iter()
        .any(|needle| body.contains(needle.as_str()))
    }

    /// 从形参行取"被这个提取器包住的变量名"：`Json(dto): Json<Dto>` → `dto`；
    /// `axum::Json(mut dto): axum::Json<Dto>` → `dto`。取不到（如写在同一行的非常规形态）返回 None，
    /// 调用方按"无法证明已校验"处理——宁严勿松。
    fn binding_of_extractor_arg(line: &str, kw: &str, dto: &str) -> Option<String> {
        let mut from = 0usize;
        while let Some(o) = line[from..].find('(') {
            let open = from + o;
            from = open + 1;
            let rest = &line[open + 1..];
            let Some(close) = rest.find(')') else { break };
            let inner = rest[..close].trim();
            let name = inner.strip_prefix("mut ").unwrap_or(inner).trim();
            if name.is_empty()
                || !name.chars().all(|c| c.is_alphanumeric() || c == '_')
                || name.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                continue;
            }
            // 形参类型部分：`)`: `Json<Dto>` / `axum::Json<Dto>`
            let after = rest[close + 1..].trim_start();
            let Some(after) = after.strip_prefix(':') else {
                continue;
            };
            let ty = after.trim_start().replace(' ', "");
            if ty.contains(&format!("{kw}<{dto}>")) {
                return Some(name.to_string());
            }
        }
        None
    }

    /// 判据 4：返回「活 garde 规则的 DTO，其提取点既不是 `Validated*`、
    /// 所在函数也没有自行 `i18n::validate`，且转发目标也不校验」的位置。
    ///
    /// 三档放行（缺一即红），按"证明强度"从高到低：
    /// ① 提取器本身是 `ValidatedJson` / `ValidatedQuery`；
    /// ② 裸提取点**所在函数体内**有 `i18n::validate(&<该 binding>`；
    /// ③ 所在函数把该 binding 传给某方法，且**该方法签名里有类型为本 DTO 的形参**、
    ///    其函数体对该形参调用了 `i18n::validate`（仓内既有主路径：handler 裸取 → service 校验）。
    fn dead_garde_sites(files: &[(String, Vec<String>)]) -> Vec<String> {
        let live = live_garde_dtos(files);
        // 方法名 → (文件下标, 行下标)，供 ③ 的两跳解析
        let mut fn_index: std::collections::BTreeMap<String, Vec<(usize, usize)>> =
            std::collections::BTreeMap::new();
        for (fi, (_, lines)) in files.iter().enumerate() {
            for (li, l) in lines.iter().enumerate() {
                if let Some(n) = fn_def_name(l) {
                    fn_index.entry(n).or_default().push((fi, li));
                }
            }
        }
        let mut hits = Vec::new();
        for (rel, lines) in files.iter() {
            for (li, l) in lines.iter().enumerate() {
                for kw in ["Json", "Query", "Form", "Path"] {
                    let mut from = 0usize;
                    while let Some(p) = l[from..].find('<') {
                        let abs = from + p;
                        from = abs + 1;
                        // `<` 前必须紧跟关键字本体（`axum::Json<`、`ValidatedJson<` 都算紧跟）
                        let Some(pre) = l[..abs].strip_suffix(kw) else {
                            continue;
                        };
                        // 关键字前不得还有标识符字符（`MyJson<` 不是 axum 提取器）
                        let tail = pre.trim_end();
                        if tail
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == '_')
                        {
                            continue;
                        }
                        if tail.ends_with("Validated") {
                            continue; // ① 已是 Validated* 提取器
                        }
                        let dto = l[abs + 1..]
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect::<String>();
                        if dto.is_empty() || !live.contains(&dto) {
                            continue;
                        }
                        // binding：`Json(dto): Json<Dto>` / `axum::Json(mut dto): axum::Json<Dto>`
                        let binding = binding_of_extractor_arg(l, kw, &dto);
                        // 所在函数体
                        let fn_start = (0..=li).rev().find(|&k| fn_def_name(&lines[k]).is_some());
                        let body = match fn_start {
                            Some(s) => fn_body(lines, s),
                            None => l.clone(),
                        };
                        let b = binding.clone().unwrap_or_default();
                        if !b.is_empty()
                            && (body.contains(&format!("i18n::validate(&{b}"))
                                || body.contains(&format!("i18n::validate(&mut {b}"))
                                || body.contains(&format!("{b}.validate()")))
                        {
                            continue; // ② 同函数自校验
                        }
                        // ③ 转发目标校验：调用的方法里，形参类型 = 本 DTO 且校验了该形参
                        let mut covered = false;
                        for (name, defs) in fn_index.iter() {
                            for (fi2, li2) in defs.clone() {
                                let target_lines = &files[fi2].1;
                                let target_body = fn_body(target_lines, li2);
                                let Some(pname) = param_of_dto(&target_body, &dto) else {
                                    continue;
                                };
                                if !validates_param(&target_body, &pname) {
                                    continue;
                                }
                                // 本函数确实把该 binding 作为实参传进了这个方法
                                let mut call_from = 0usize;
                                while let Some(c) = body[call_from..].find(&format!(".{name}(")) {
                                    let call = call_from + c;
                                    call_from = call + 1;
                                    let args = &body[call + name.len() + 2..];
                                    let mut depth = 1i32;
                                    let mut end = args.len();
                                    for (k, ch) in args.char_indices() {
                                        match ch {
                                            '(' => depth += 1,
                                            ')' => {
                                                depth -= 1;
                                                if depth == 0 {
                                                    end = k;
                                                    break;
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    if !b.is_empty() && contains_word(&args[..end], &b) {
                                        covered = true;
                                        break;
                                    }
                                }
                                if covered {
                                    break;
                                }
                            }
                            if covered {
                                break;
                            }
                        }
                        if !covered {
                            hits.push(format!(
                                "{rel}:{} 提取点 `{}` 的 DTO `{dto}` 带活 garde 规则却无任何校验执行点（改用 Validated{kw}，或在本函数/转发目标内 i18n::validate）",
                                li + 1,
                                l.trim()
                            ));
                        }
                    }
                }
            }
        }
        hits
    }

    // ==================== 真实码判据 ====================

    #[test]
    fn handlers_must_not_hand_roll_envelope() {
        let mut all: Vec<String> = Vec::new();
        for (rel, text) in handler_files() {
            for h in contract_hits(&text) {
                all.push(format!("{rel}: {h}"));
            }
        }
        assert!(
            all.is_empty(),
            "handler 仍含手搓契约体（C.8 要求走 AjaxResult/AppError 统一出口）:\n{}",
            all.join("\n")
        );
    }

    #[test]
    fn user_table_reads_must_project_columns() {
        let mut all: Vec<String> = Vec::new();
        for (rel, text) in data_layer_files() {
            for h in unprojected_user_loads(&rel, &text) {
                all.push(format!("{rel}: {h}"));
            }
        }
        assert!(
            all.is_empty(),
            "存在未投影就取 sys_user 整行的读路径（会把 password 摘要读进内存，§一.16）:\n{}",
            all.join("\n")
        );
    }

    #[test]
    fn absolute_path_folding_has_exactly_one_implementation() {
        let mut files: Vec<(String, String)> = Vec::new();
        for sub in ["src/common/redact.rs", "src/handler/health_probes.rs"] {
            files.push((sub.to_string(), prod_src(sub)));
        }
        // 全仓扫一遍实现点（不只看这两个文件，否则"第三处复制"看不见）
        for rel in prod_scan::rel_paths("src") {
            if rel.ends_with("api_contract_guard.rs") || files.iter().any(|(r, _)| *r == rel) {
                continue;
            }
            files.push((rel.clone(), prod_src(&rel)));
        }
        let impls = abs_path_impl_files(&files);
        assert_eq!(
            impls,
            vec![
                // 唯一实现
                "src/common/redact.rs".to_string(),
                // **出口侧独立探针**：`/health` detail 的绝对路径断言故意自带一份判据，
                // 不复用 sanitizer——否则 sanitizer 失效时那条锁会跟着恒真（自证清白＝虚锁）。
                // 允许它存在的代价是"两处需同步"，所以这里做**集合相等**而不是"只查第一处"：
                // 出现第三处（真的复制实现）立刻红。
                "src/integration_tests/common_handler.rs".to_string(),
            ],
            "绝对路径折叠判据只允许『一处实现 + 一处独立探针』（C.9 同源；第三处＝漂移起点）"
        );
    }

    /// `AppError` 出口必须真的折叠绝对路径（行为判据，不只是"有 sanitizer"）
    #[tokio::test]
    async fn app_error_body_folds_absolute_paths_but_keeps_urls() {
        use axum::response::IntoResponse;
        let body_of = |msg: String| async move {
            let resp = crate::common::AppError::internal(&msg).into_response();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("读错误体");
            String::from_utf8(bytes.to_vec()).expect("错误体应为 UTF-8")
        };
        // ① 该折叠：Windows 盘符形态
        let body = body_of(r"写入 D:\Projects\stepby\uploads\file.bin 失败".to_string()).await;
        assert!(
            body.contains("<path>"),
            "错误体未折叠绝对路径，实际: {body}"
        );
        assert!(
            !body.contains("Projects") && !body.contains("stepby"),
            "错误体仍含部署目录结构，实际: {body}"
        );
        // ② 对照组（不得误伤排障信息）：URL + 端口 + 单段 API 片段必须原样在体里
        let body = body_of(
            "路由 /system/user/list 未登记，依赖 https://oidc.example.com:8443/.well-known"
                .to_string(),
        )
        .await;
        assert!(
            body.contains("/system/user/list") && body.contains("https://oidc.example.com:8443"),
            "边界折叠误伤排障信息，实际: {body}"
        );
    }

    /// 判据 4（批七十四 B2）：活 garde 规则的 DTO，其每一处提取点都必须真的执行校验。
    ///
    /// 这条锁存在的理由：`#[garde(..)]` 写在裸 `Json<>` 提取的 DTO 上**不会有任何报错**——
    /// derive 照常生成代码、单测照常绿、接口照常 200，规则只是永不执行。
    /// 本批实测抓到 4 条（见模块头），全是这个形状。
    #[test]
    fn garde_rules_must_be_executed_at_every_extraction_site() {
        let files = src_line_files();
        let live = live_garde_dtos(&files);
        // 非零探针：扫描面必须真的看到"活规则 DTO"，否则下面的 0 是虚零（同 §测试门禁"每个 0 都要有非零对账"）
        assert!(
            live.len() > 40,
            "全仓活 garde DTO 数异常偏小（实际 {}），扫描器可能失效",
            live.len()
        );
        let hits = dead_garde_sites(&files);
        assert!(
            hits.is_empty(),
            "存在带活 garde 规则却从未被校验的提取点（规则形同虚设）:\n{}",
            hits.join("\n")
        );
    }

    /// 归属对账（批七十五 B5）：每一条 `#[garde(` 都必须落在被识别的 `derive(Validate)` 结构上。
    ///
    /// 补的是判据 4 的"看不见的那一半"：判据 4 只对**已识别**的活 DTO 查提取点，
    /// 一条挂在非 Validate 结构上的 garde 属性（或属性写法让识别器没认出来）从来就不在
    /// 它的输入里。本条把"garde 属性的总数"与"归属到被识别 Validate 结构的 garde 属性数"
    /// 对上，差集必须为空——否则"格式变化 ⇒ DTO 静默出局 ⇒ 锁也静默少一项"无法被发现。
    ///
    /// **输入集合必须用"被识别"而不是"活"**（本轮实测订正）：判据 4 刻意把"全字段
    /// `#[garde(skip)]` 的 DTO"排除在外（没有本该生效却没生效的规则，参与判据 4 只是加噪声），
    /// 但归属命题问的是"这个结构 derive 了 Validate 吗"，与有没有活规则无关。首轮本条把
    /// `live_garde_dtos` 直接喂进来，于是 `GenTableEditDto` / `GenTableColumnEditDto` /
    /// `DatasetPreviewDto` 三个 skip-only 但确实 derive(Validate) 的 DTO 的 41 条属性全被报成
    /// 孤儿——假阳性，且报的是"规则永不执行"这种根本不存在的问题。控制组②用的是"被识别"集，
    /// ①③用的活集里合成 DTO 恰好都带真规则，所以边界一直没被约束住（对照组没覆盖判据的
    /// 定义域，正是本仓反复自曝的那类锁缺陷）；现补④把这条边界钉住。
    #[test]
    fn every_garde_attribute_belongs_to_a_recognized_validate_dto() {
        let files = src_line_files();
        let validated: std::collections::BTreeSet<String> = derived_validate_structs(&files)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let orphan = garde_attrs_without_validate_dto(&files, &validated);
        let total: usize = files
            .iter()
            .map(|(_, lines)| {
                logical_lines(lines)
                    .iter()
                    .filter(|(_, t)| garde_args(t).is_some())
                    .count()
            })
            .sum();
        // 非零探针：识别器必须真的认到一批 Validate 结构，否则"0 孤儿"只是"没输入"
        assert!(
            validated.len() > 40,
            "被识别的 derive(Validate) 结构数异常偏小（实际 {}），采集面或识别器失效",
            validated.len()
        );
        // 非零探针：仓内 garde 属性是数百条量级，个位数说明采集或识别坏了
        assert!(
            total > 200,
            "全仓 `#[garde(` 属性总数异常偏小（实际 {total}），采集面或识别器失效"
        );
        assert!(
            orphan.is_empty(),
            "存在没有归属到 derive(Validate) 结构体的 garde 属性（规则永不执行，且判据 4 看不见）:\n{}",
            orphan.join("\n")
        );
    }

    /// 控制组：属性**换行书写**不得让 DTO 静默退出判据面（"格式即豁免"），
    /// 而挂在非 Validate 结构上的 garde 必须被归属对账抓出来。
    #[test]
    fn garde_attribution_guard_catches_format_based_exemption() {
        let mk = |text: &str| -> Vec<(String, Vec<String>)> {
            vec![("src/synth.rs".to_string(), prod_lines(text))]
        };
        // ① 多行 derive + 多行 garde：折叠后必须仍被识别为活 DTO
        let multiline = concat!(
            "#[derive(Debug, Deserialize, garde::Validate)]\n",
            "pub struct MultiDto {\n",
            "    #[garde(\n",
            "        length(min = 1, max = 8)\n",
            "    )]\n",
            "    pub name: String,\n",
            "}\n",
        );
        let files = mk(multiline);
        assert!(
            live_garde_dtos(&files).contains("MultiDto"),
            "跨行书写的属性必须与单行写法等价识别，实际活 DTO: {:?}",
            live_garde_dtos(&files)
        );
        assert!(
            garde_attrs_without_validate_dto(&files, &live_garde_dtos(&files)).is_empty(),
            "已识别 DTO 内部的 garde 属性不得被报成孤儿"
        );
        // ② garde 挂在**没有** derive Validate 的结构上 ⇒ 必须报（旧判据对此完全沉默）
        let no_derive = concat!(
            "#[derive(Debug, Deserialize)]\n",
            "pub struct SilentDto {\n",
            "    #[garde(length(min = 1))]\n",
            "    pub name: String,\n",
            "}\n",
        );
        let files2 = mk(no_derive);
        let validated2: std::collections::BTreeSet<String> = derived_validate_structs(&files2)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let orphan = garde_attrs_without_validate_dto(&files2, &validated2);
        assert_eq!(
            orphan.len(),
            1,
            "没有 Validate 的 garde 属性必须被抓到，实际: {orphan:?}"
        );
        // ③ 反向对照：同一段代码补上 derive 后必须立刻不再报（证明判据认的是语义而非字面）
        let fixed = no_derive.replace(
            "#[derive(Debug, Deserialize)]",
            "#[derive(Debug, Deserialize, garde::Validate)]",
        );
        let files3 = mk(&fixed);
        assert!(
            garde_attrs_without_validate_dto(&files3, &live_garde_dtos(&files3)).is_empty(),
            "补上 derive 后不得继续报，否则下一次没人愿意加规则"
        );
        // ④ 边界（本轮补）：**全字段 skip** 的 DTO 确实 derive(Validate) ⇒ 归属命题成立，
        //    但它在"活 DTO"集里没有名字（判据 4 刻意排除）。主判据一旦误用"活"集，这 41 条
        //    属性就会全被报成孤儿（首轮实测）。这里同时钉两件事：
        //    这里同时钉两件事：
        //    a) "被识别"集不得报 skip-only 的 Validate 结构（假阳性）；
        //    b) "活"集确实会报（证明两个集合定义不同，主判据选哪个是有后果的，不是随手一支）。
        let skip_only = concat!(
            "#[derive(Debug, Deserialize, garde::Validate)]\n",
            "pub struct SkipOnlyDto {\n",
            "    #[garde(skip)]\n",
            "    pub table_name: String,\n",
            "}\n",
        );
        let files4 = mk(skip_only);
        let validated4: std::collections::BTreeSet<String> = derived_validate_structs(&files4)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(
            validated4.contains("SkipOnlyDto"),
            "skip-only 结构也必须被认成 Validate 结构，实际: {validated4:?}"
        );
        assert!(
            garde_attrs_without_validate_dto(&files4, &validated4).is_empty(),
            "skip-only 但确实 derive(Validate) 的属性不得报成孤儿（首轮 41 条假阳性即此形状）"
        );
        assert_eq!(
            garde_attrs_without_validate_dto(&files4, &live_garde_dtos(&files4)).len(),
            1,
            "对照组：若主判据改回\"活 DTO\"集，此处必须能复现假阳性（否则本边界仍未受约束）"
        );
        // skip 属性挂在**没有** derive 的结构上仍须报（"被识别"集不得因 skip 而放宽）
        let files5 = mk(&skip_only.replace(
            "#[derive(Debug, Deserialize, garde::Validate)]",
            "#[derive(Debug, Deserialize)]",
        ));
        let validated5: std::collections::BTreeSet<String> = derived_validate_structs(&files5)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            garde_attrs_without_validate_dto(&files5, &validated5).len(),
            1,
            "没有 Validate 的 skip 属性同样属于\"永不执行\"，必须被抓到"
        );
        // ⑤ 边界（本轮补）：**跨行属性造成"行号 ≠ logical 下标"的偏移**时，识别窗口
        //    必须仍按下标推进。原实现写 `.skip(*i)`（`*i` 是原始行号），在文件后半段会
        //    从结构体之后开始找 ⇒ 确实 derive(Validate) 的结构认不出来 ⇒ 归属对账报假孤儿
        //    （实测 `sys_web_hook_service.rs` 的 `WebhookTestSendDto` 正落在这个盲区里）。
        //    ①②③④的合成源码都太短（行号恰好等于下标），永远抓不到这条 ⇒ 这里刻意放
        //    三组跨行属性把偏移做出来，并同时给"补上 derive 必须不报 / 缺 derive 必须报"
        //    的双向对照，证明报与不报都来自语义而不是位置巧合。
        let padded = concat!(
            "#[allow(\n    unused_imports\n)]\n",
            "#[allow(\n    unused_variables\n)]\n",
            "#[allow(\n    deprecated\n)]\n",
            "#[derive(Debug, Deserialize, garde::Validate)]\n",
            "pub struct DeepDto {\n",
            "    #[garde(length(min = 1))]\n",
            "    pub name: String,\n",
            "}\n",
        );
        let files6 = mk(padded);
        assert!(
            live_garde_dtos(&files6).contains("DeepDto"),
            "跨行属性造成的下标偏移不得让 DTO 静默退出识别面，实际: {:?}",
            derived_validate_structs(&files6)
        );
        let validated6: std::collections::BTreeSet<String> = derived_validate_structs(&files6)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(
            garde_attrs_without_validate_dto(&files6, &validated6).is_empty(),
            "带偏移的合法 DTO 不得报孤儿"
        );
        let files7 = mk(&padded.replace(", garde::Validate", ""));
        let validated7: std::collections::BTreeSet<String> = derived_validate_structs(&files7)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(
            garde_attrs_without_validate_dto(&files7, &validated7).len(),
            1,
            "同一偏移下摘掉 derive 必须仍然报（否则⑤只是恒绿）"
        );
    }

    /// 控制组：证明判据 4 的扫描器能抓合成违规，且不误报合规形态
    #[test]
    fn garde_execution_guard_catches_synthetic_violation() {
        // 合成源码走与真实文件**同一条**归一化管道（prod_lines），否则控制组证明的是
        // 另一条管道——批七十五 B9 顺带修掉的正是这类"锁与它自己的对照组不同源"
        let files = |text: &str| -> Vec<(String, Vec<String>)> {
            vec![("src/synth.rs".to_string(), prod_lines(text))]
        };
        let dto_def = concat!(
            "#[derive(Debug, Deserialize, garde::Validate)]\n",
            "pub struct FooDto {\n",
            "    #[garde(length(min = 1, max = 8))]\n",
            "    pub name: String,\n",
            "}\n",
            "\n",
        );
        // ① 裸 Json 且无任何校验 ⇒ 必须报
        let bad = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(Json(dto): Json<FooDto>) -> Result<(), AppError> {\n",
                "    Ok(())\n",
                "}\n",
            )
        );
        assert_eq!(
            dead_garde_sites(&files(&bad)).len(),
            1,
            "合成'裸提取 + 零校验'必须被抓到"
        );
        // ② ValidatedJson ⇒ 不报（判据不是"禁止 Json"）
        let good_extractor = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(ValidatedJson(dto): ValidatedJson<FooDto>) -> Result<(), AppError> {\n",
                "    Ok(())\n",
                "}\n",
            )
        );
        assert!(
            dead_garde_sites(&files(&good_extractor)).is_empty(),
            "ValidatedJson 形态被误报"
        );
        // ③ 裸提取 + 同函数自校验 ⇒ 不报（仓内既有主路径之一）
        let same_fn = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(\n",
                "    Json(dto): Json<FooDto>,\n",
                ") -> Result<(), AppError> {\n",
                "    crate::common::i18n::validate(&dto)?;\n",
                "    Ok(())\n",
                "}\n",
            )
        );
        assert!(
            dead_garde_sites(&files(&same_fn)).is_empty(),
            "同函数 i18n::validate 形态被误报"
        );
        // ④ 裸提取 + 转发目标校验（形参类型 = 本 DTO）⇒ 不报
        let hop = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(Json(dto): Json<FooDto>) -> Result<(), AppError> {\n",
                "    state.foo_service.upsert_foo(dto).await\n",
                "}\n",
                "impl FooService {\n",
                "    pub async fn upsert_foo(&self, dto: FooDto) -> Result<(), ServiceError> {\n",
                "        crate::common::i18n::validate(&dto)?;\n",
                "        Ok(())\n",
                "    }\n",
                "}\n",
            )
        );
        assert!(
            dead_garde_sites(&files(&hop)).is_empty(),
            "两跳（service 层校验同一 DTO 形参）被误报"
        );
        // ⑤ 反向：service 校验的是**别的**形参 ⇒ 必须报（④ 不是免费通行证）
        let wrong_param = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(Json(dto): Json<FooDto>) -> Result<(), AppError> {\n",
                "    state.foo_service.upsert_foo(dto).await\n",
                "}\n",
                "impl FooService {\n",
                "    pub async fn upsert_foo(&self, other: BarDto) -> Result<(), ServiceError> {\n",
                "        crate::common::i18n::validate(&other)?;\n",
                "        Ok(())\n",
                "    }\n",
                "}\n",
            )
        );
        assert_eq!(
            dead_garde_sites(&files(&wrong_param)).len(),
            1,
            "转发目标校验了别的形参，必须仍然报"
        );
        // ⑥ 反向：形参类型对得上，但实参没把 binding 传进去 ⇒ 必须报
        let wrong_arg = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(Json(dto): Json<FooDto>) -> Result<(), AppError> {\n",
                "    state.foo_service.upsert_foo(something_else).await\n",
                "}\n",
                "impl FooService {\n",
                "    pub async fn upsert_foo(&self, dto: FooDto) -> Result<(), ServiceError> {\n",
                "        crate::common::i18n::validate(&dto)?;\n",
                "        Ok(())\n",
                "    }\n",
                "}\n",
            )
        );
        assert_eq!(
            dead_garde_sites(&files(&wrong_arg)).len(),
            1,
            "实参不含该 binding，必须仍然报"
        );
        // ⑦ 全 skip 的 DTO ⇒ 不参与判据（没有"本该生效却没生效"的规则）
        let skip_only = format!(
            "{}{}\n",
            concat!(
                "#[derive(Debug, Deserialize, garde::Validate)]\n",
                "pub struct SkipDto {\n",
                "    #[garde(skip)]\n",
                "    pub name: String,\n",
                "}\n",
                "\n",
            ),
            concat!(
                "pub async fn add_skip(Json(dto): Json<SkipDto>) -> Result<(), AppError> {\n",
                "    Ok(())\n",
                "}\n",
            )
        );
        assert!(
            dead_garde_sites(&files(&skip_only)).is_empty(),
            "纯 skip DTO 被误报（本锁不是'禁止裸 Json'）"
        );
        // ⑧ 全路径形态 `axum::Json<Dto>` ⇒ 必须报（此前只测了裸 `Json<`，漏掉限定名就是盲区）
        let qualified = format!(
            "{dto_def}{}\n",
            concat!(
                "pub async fn add_foo(axum::Json(mut dto): axum::Json<FooDto>) -> Result<(), AppError> {\n",
                "    Ok(())\n",
                "}\n",
            )
        );
        assert_eq!(
            dead_garde_sites(&files(&qualified)).len(),
            1,
            "限定名 `axum::Json<Dto>` 形态必须被抓到"
        );
    }

    /// 控制组：三条既有判据各自的合成违规
    #[test]
    fn contract_guard_catches_synthetic_violation() {
        let synth = concat!(
            "pub async fn save(...) -> Result<Json<serde_json::Value>, AppError> {\n",
            "    Ok(Json(serde_json::json!({ \"code\": 200, \"msg\": \"ok\" })))\n",
            "}\n",
        );
        let hits = contract_hits(synth);
        assert_eq!(
            hits.len(),
            2,
            "合成违规必须被抓到两条（裸 Json 返回型 + 手搓 code 体），实际: {hits:?}"
        );
        // 合规形态不得报
        assert!(
            contract_hits(
                "pub async fn save(...) -> Result<AjaxResult<SavedVo>, AppError> {\n    Ok(AjaxResult::success(vo))\n}"
            )
            .is_empty()
        );
        // b665 alias 盲区控制组：`use serde_json::Value` 后的 `Json<Value>`、`use ... as`
        // 别名与限定名都必须命中（旧实现只认字面 `serde_json::Value`，全部漏报）。
        let imported = concat!(
            "use serde_json::Value;\n",
            "pub async fn chat(...) -> Result<Json<Value>, AppError> {\n",
            "    Ok(Json(Value::Null))\n",
            "}\n",
        );
        assert_eq!(contract_hits(imported).len(), 1, "Json<Value> 必须被抓");
        let aliased = concat!(
            "use serde_json::{Value as JsonValue, json};\n",
            "pub async fn chat(...) -> Result<Json<JsonValue>, AppError> {\n",
            "    Ok(Json(json!({})))\n",
            "}\n",
        );
        assert_eq!(
            contract_hits(aliased).len(),
            1,
            "导入别名 Json<JsonValue> 必须被抓"
        );
        let qualified = "pub async fn chat(...) -> Result<axum::Json<serde_json::Value>, AppError> { Ok(axum::Json(serde_json::Value::Null)) }";
        assert_eq!(
            contract_hits(qualified).len(),
            1,
            "限定名 axum::Json<serde_json::Value> 必须被抓"
        );
    }

    #[test]
    fn projection_guard_catches_synthetic_violation() {
        // 采集面按"文件 + 文本"两维判：豁免条件里有一维是目录，所以合成夹具必须显式给 rel。
        // 一律用 service 侧路径——它是"必须报"的那一侧，写成 repository 会把该报的洗成不报。
        let svc = "src/service/synth_case.rs";
        // ① 未投影就取行 ⇒ 必须报
        let bad = concat!(
            "let rows = sys_user::Entity::find()\n",
            "    .filter(UserColumn::Status.eq(\"0\"))\n",
            "    .all(db)\n",
            "    .await?;\n",
        );
        assert_eq!(
            unprojected_user_loads(svc, bad).len(),
            1,
            "合成未投影取行必须被抓到，实际: {:?}",
            unprojected_user_loads(svc, bad)
        );
        // ② 投影后取行 ⇒ 不报（判据不是"禁止查用户表"）
        let good = concat!(
            "let rows = sys_user::Entity::find()\n",
            "    .select_only()\n",
            "    .column(UserColumn::Email)\n",
            "    .all(db)\n",
            "    .await?;\n",
        );
        assert!(
            unprojected_user_loads(svc, good).is_empty(),
            "投影形态被误报"
        );
        // ③ 只 count 不取行 ⇒ 不报（凭据列不进内存）
        let count_only = concat!(
            "let n = sys_user::Entity::find()\n",
            "    .filter(UserColumn::DelFlag.ne(\"2\"))\n",
            "    .count(db)\n",
            "    .await?;\n",
        );
        assert!(
            unprojected_user_loads(svc, count_only).is_empty(),
            "count 形态被误报（不取行，无泄露面）"
        );
        // ④ 同文件里"先投影取行、后 count"混合：投影那条不报、未投影那条报
        let mixed = format!("{good}{count_only}{bad}");
        assert_eq!(
            unprojected_user_loads(svc, &mixed).len(),
            1,
            "混合形态必须逐条定位，实际: {:?}",
            unprojected_user_loads(svc, &mixed)
        );
        // ⑤ **别名形态**（b140 立案的真实形状）：文件把 `Entity as SysUser` 导入后写
        // `SysUser::find()`，旧实现只认字面 `sys_user::Entity::find()` ⇒ 结构上永远打不中，
        // 报表看板"用户增长"就是靠这一形状把 password 摘要读进内存而门禁恒绿。
        let alias_import =
            "use crate::entity::sys_user::{Column as UserColumn, Entity as SysUser};\n";
        let alias_bad = concat!(
            "let rows = SysUser::find()\n",
            "    .filter(UserColumn::DelFlag.ne(\"2\"))\n",
            "    .all(db)\n",
            "    .await?;\n",
        );
        assert_eq!(
            unprojected_user_loads(svc, &format!("{alias_import}{alias_bad}")).len(),
            1,
            "别名形态的未投影取行必须被抓到，实际: {:?}",
            unprojected_user_loads(svc, &format!("{alias_import}{alias_bad}"))
        );
        // ⑥ 别名 + 投影 ⇒ 不报（补面不得顺手把合法形态判红）
        let alias_good = concat!(
            "let rows = SysUser::find()\n",
            "    .select_only()\n",
            "    .column(UserColumn::CreateTime)\n",
            "    .all(db)\n",
            "    .await?;\n",
        );
        assert!(
            unprojected_user_loads(svc, &format!("{alias_import}{alias_good}")).is_empty(),
            "别名的投影形态被误报"
        );
        // ⑦ **别名的归属必须由导入行给**：另一个模块的 `Entity as SysNotice` 不得被算成
        // sys_user 的接收者（否则这条锁会把任何"取别的表整行"判成凭据泄露，误报一片→被放宽）。
        let other_import =
            "use crate::entity::sys_notice::{Column as NColumn, Entity as SysNotice};\n";
        let other_load = concat!(
            "let rows = SysNotice::find()\n",
            "    .filter(NColumn::Status.eq(\"0\"))\n",
            "    .all(db)\n",
            "    .await?;\n",
        );
        assert!(
            unprojected_user_loads(svc, &format!("{other_import}{other_load}")).is_empty(),
            "别的实体的整行读不得报成 sys_user 凭据面，实际: {:?}",
            unprojected_user_loads(svc, &format!("{other_import}{other_load}"))
        );
        // ⑧ 活体正控：判据源里必须真的有"带花括号的别名导入"这一形状被识别出来，
        // 否则 ⑤ 可能只是碰巧命中默认接收者（解析器坏了与结论对过是两件事）
        let receivers = sys_user_entity_receivers(alias_import);
        assert!(
            receivers.iter().any(|r| r == "SysUser"),
            "花括号里的 `Entity as SysUser` 必须被登记为接收者，实际: {receivers:?}"
        );
        assert!(
            sys_user_entity_receivers("use crate::entity::sys_user::Entity as PatOwner;\n")
                .iter()
                .any(|r| r == "PatOwner"),
            "单item 形态的别名同样要登记，否则该形状仍是盲区"
        );
        // ⑨ 语句范围没有分号收尾时的边界（文档提及、宏体里的路径都长这样）：范围只能取到
        // 文本末尾，于是其间**既有上一条构造留下的 `}`，又有后面的 `{`**。本批实测在此
        // panic「byte range starts at 189 but ends at 82」——判据源里 panic 的症状不是误报，
        // 而是整把锁从此不再产出结论（比误报更坏，因为它长得像"没跑到"）。
        let unterminated = concat!(
            "// 见 crate::entity::sys_user 的说明\n",
            "fn done() {}\n",
            "fn open() { SysUser::find().all(db).await? }\n",
        );
        assert_eq!(
            sys_user_entity_receivers(unterminated),
            vec!["sys_user::Entity".to_string()],
            "未终止的提及不得被猜成别名（反向切片 panic、顺带登记垃圾别名都是坏法）"
        );
        // ⑩ **builder 存进变量、执行写在别人的调用里**（本批补面在 `sys_dept_service` 抓到的
        // 真实形状）：区间尺取到函数末尾时，`find_many_conn` 就是终结调用。旧实现只认
        // `.all(`/`.count(` ⇒ 这一支结构上永远打不中，而它确实把整行读进了内存只为数个数。
        let builder_conn = concat!(
            "async fn check(dept_id: i64) -> Result<(), ServiceError> {\n",
            "    let user_select = SysUser::find()\n",
            "        .filter(UserColumn::DeptId.eq(dept_id));\n",
            "    let n = base.find_many_conn(txn, user_select).await?.len();\n",
            "    Ok(())\n}\n",
        );
        assert_eq!(
            unprojected_user_loads(svc, &format!("{alias_import}{builder_conn}")).len(),
            1,
            "变量 builder 经 find_many_conn 取列表必须被抓到，实际: {:?}",
            unprojected_user_loads(svc, &format!("{alias_import}{builder_conn}"))
        );
        // ⑪ **豁免是两维的，少一维不得生效**：同一段 Model 契约函数，放在 repository 里不报、
        // 放在 service 里必须报。只按签名豁免 ⇒ 任何文件写 `-> Vec<Model>` 就绕过判据；
        // 只按目录豁免 ⇒ 仓储里不返回 Model 的聚合读被藏起来。两个方向各一条。
        let model_api = concat!(
            "pub async fn find_page(&self) -> Result<(Vec<Model>, u64), DbErr> {\n",
            "    let rows = SysUser::find().filter(Column::DelFlag.eq(\"0\")).all(db).await?;\n",
            "    Ok((rows, 0))\n}\n",
        );
        assert!(
            unprojected_user_loads(
                "src/repository/sys_user.rs",
                &format!("{alias_import}{model_api}")
            )
            .is_empty(),
            "仓储的 Model 契约函数被误报（那是它声明的返回类型，消费方映射成 Vo）"
        );
        assert_eq!(
            unprojected_user_loads(svc, &format!("{alias_import}{model_api}")).len(),
            1,
            "同样的 Model 签名写在 service 侧必须照报，否则豁免退化成'写个类型注解就过关'"
        );
        // ⑫ 同一个函数里两条查询：第一条 `.one()` 单行、第二条未投影取列表 ⇒ 只报第二条。
        // 区间尺若停在"第一个终结调用"就会把第二条整体吞掉（与 ④ 同族，方向相反）。
        let two_queries = concat!(
            "async fn both(id: i64) {\n",
            "    let one = SysUser::find().filter(UserColumn::UserId.eq(id)).one(db).await?;\n",
            "    let rows = SysUser::find().filter(UserColumn::DeptId.eq(id)).all(db).await?;\n",
            "}\n",
        );
        let two_hits = unprojected_user_loads(svc, &format!("{alias_import}{two_queries}"));
        assert_eq!(
            two_hits.len(),
            1,
            "同函数第二条未投影取列表不得被第一条洗掉，实际: {two_hits:?}"
        );
    }

    #[test]
    fn single_source_guard_catches_synthetic_copy() {
        let synth = vec![
            (
                "src/common/redact.rs".to_string(),
                r#"regex::Regex::new(r"(?P<boundary>^|\s)(?:/(?:var|etc)(?:/[A-Za-z0-9._-]+)+)+|[A-Za-z]:[\\/]")"#.to_string(),
            ),
            (
                "src/handler/other.rs".to_string(),
                r#"static COPY: &str = r"[A-Za-z]:[\\/](?:[A-Za-z0-9._-]+[\\/]?)+";"#.to_string(),
            ),
        ];
        let impls = abs_path_impl_files(&synth);
        assert_eq!(
            impls,
            vec![
                "src/common/redact.rs".to_string(),
                "src/handler/other.rs".to_string()
            ],
            "复制的第二处必须被抓到（否则本锁只证明「第一处存在」）"
        );
    }

    /// 判据 5 本体（批八十五）：DTO 的线上字段名必须显式声明。
    ///
    /// 立案实证：`AiReplayDto { pub history_id: i64 }` 没有 `rename_all`，而
    /// `views/ai/panel/index.vue` 发 `{historyId}` ⇒ **AI 面板的"重放"按钮自上线起每次都
    /// 400 `error.common.parse_failed`**，而两套件从没点过它（该端点登记的理由还写着"需要真实
    /// AI provider 凭据"，实际 `AiService::replay` 只重跑库里存的 SQL、一次网络都不发）。
    /// 全仓 48 个被 `Validated*` 消费的 DTO 里只有这一处漏了 camelCase，也就是说：
    /// 这条约定此前**只存在于其它 47 个文件的写法里**，没有任何判据钉住，所以"漏一个"是静默的。
    #[test]
    fn dto_field_wire_names_must_be_declared() {
        let files = src_line_files();
        let dtos = validated_extractor_dtos(&files);
        // 非零探针：采集面为空时"0 违规"毫无意义（同 `live_garde_dtos > 40` 那条纪律）
        assert!(
            dtos.len() > 40,
            "被 Validated* 消费的 DTO 数异常偏小（实际 {}），提取器识别或遍历失效",
            dtos.len()
        );
        let hits = dto_wire_shape_hits(&files);
        assert!(
            hits.is_empty(),
            "存在未声明线上名的 snake_case 字段:\n{}",
            hits.join("\n")
        );
        // 真实文件正控（AGENTS《门禁全景》⑬：锁的输入非空与锁的结论是两件事）：
        // 本批修掉的那个 DTO 必须**在采集面里**且被定位到——否则上面那个 0 可能是"没扫到它"。
        assert!(
            dtos.contains("AiReplayDto"),
            "AiReplayDto 被 ValidatedJson 消费，必须在本锁采集面里（不在=采集面漏项，这条锁是虚锁）"
        );
        let shape = struct_wire_shape(&files, "AiReplayDto");
        let Some((rel, attrs, body)) = shape else {
            panic!("AiReplayDto 定义定位失败：判据读不到它的形状，那个 0 不算证据");
        };
        assert_eq!(rel, "src/ai/handler.rs", "定位到的文件应当是 ai handler");
        assert!(
            attrs.contains("rename_all"),
            "AiReplayDto 必须带容器级 rename_all（属性块实得：{attrs}）"
        );
        assert!(
            body.iter().any(|l| l.contains("history_id")),
            "体内必须看得到 history_id 字段（体实得：{body:?}）"
        );
    }

    /// 控制组：四种"看着像违规"的合规写法必须不报，三种真违规形状必须报。
    /// 没有这一组，判据可以退化成"一律报"或"一律不报"而自检照样绿（AGENTS《门禁全景》⑥）。
    #[test]
    fn dto_wire_shape_guard_catches_synthetic_violations() {
        // ① 裸 snake_case 字段 ⇒ 必须报
        let s1 = r#"
pub struct BadDto {
    #[garde(range(min = 1))]
    pub history_id: i64,
}
async fn h(ValidatedJson(dto): ValidatedJson<BadDto>) {}
"#;
        assert_eq!(
            dto_wire_shape_hits(&[("src/x.rs".to_string(), prod_lines(s1))]).len(),
            1,
            "① 未声明线上名的 snake 字段必须被抓到"
        );
        // ② 容器级 camelCase ⇒ 不报（正控：同一字段只是加了声明）
        let s2 = r#"
#[serde(rename_all = "camelCase")]
pub struct GoodDto {
    pub history_id: i64,
}
async fn g(ValidatedJson(dto): ValidatedJson<GoodDto>) {}
"#;
        assert!(
            dto_wire_shape_hits(&[("src/y.rs".to_string(), prod_lines(s2))]).is_empty(),
            "② 容器级 rename_all 必须视为已声明"
        );
        // ③ 逐字段 rename ⇒ 不报
        let s3 = r#"
pub struct AliasDto {
    #[serde(rename = "historyId")]
    pub history_id: i64,
}
async fn a(ValidatedQuery(dto): ValidatedQuery<AliasDto>) {}
"#;
        assert!(
            dto_wire_shape_hits(&[("src/z.rs".to_string(), prod_lines(s3))]).is_empty(),
            "③ 字段级 rename 必须视为已声明（且 ValidatedQuery 也要在判据面里）"
        );
        // ④ 逐字段 alias（双向接受）⇒ 不报
        let s4 = r#"
pub struct BothDto {
    #[serde(alias = "history_id")]
    pub history_id: i64,
}
async fn b(ValidatedJson(dto): ValidatedJson<BothDto>) {}
"#;
        assert!(
            dto_wire_shape_hits(&[("src/w.rs".to_string(), prod_lines(s4))]).is_empty(),
            "④ 字段级 alias 必须视为已声明"
        );
        // ⑤ 字段名本来就没有下划线 ⇒ 不报（防把整族 DTO 都误伤）
        let s5 = r#"
pub struct PlainDto {
    pub question: String,
}
async fn p(ValidatedJson(dto): ValidatedJson<PlainDto>) {}
"#;
        assert!(
            dto_wire_shape_hits(&[("src/v.rs".to_string(), prod_lines(s5))]).is_empty(),
            "⑤ 无下划线字段不得误报"
        );
        // ⑥ 属性**换行书写**不得让 DTO 带着 rename_all 却被判违规（格式不得决定判定）
        let s6 = r#"
#[serde(
    rename_all = "camelCase"
)]
pub struct WrappedDto {
    pub job_group: String,
}
async fn w(ValidatedJson(dto): ValidatedJson<WrappedDto>) {}
"#;
        assert!(
            dto_wire_shape_hits(&[("src/u.rs".to_string(), prod_lines(s6))]).is_empty(),
            "⑥ 跨行属性里的 rename_all 必须被认出来"
        );
        // ⑦ 消费了却找不到定义 ⇒ 必须点名（不得静默跳过：跳过=这项永不判）
        let s7 = r#"
async fn m(ValidatedJson(dto): ValidatedJson<GhostDto>) {}
"#;
        let hits7 = dto_wire_shape_hits(&[("src/t.rs".to_string(), prod_lines(s7))]);
        assert!(
            hits7.len() == 1 && hits7[0].contains("GhostDto"),
            "⑦ 定位不到定义的 DTO 必须响亮报，实际: {hits7:?}"
        );
        // ⑧ 泛型形参 `T` 不是 DTO（提取器自身的 impl 会命中，误收就是每个文件一条假阳性）
        let s8 = r#"
impl<T, S> FromRequest<S> for ValidatedJson<T>
where T: DeserializeOwned + garde::Validate<Context = ()> {
    type Rejection = AppError;
}
"#;
        assert!(
            validated_extractor_dtos(&[("src/s.rs".to_string(), prod_lines(s8))]).is_empty(),
            "⑧ 泛型形参 T 不得被当成 DTO"
        );
        // ⑨ 同一 DTO 多处消费只判一次（否则一处违规报 N 遍，人会把重复当成"多处缺陷"）
        let s9 = r#"
pub struct TwiceDto {
    pub page_num: i64,
}
async fn t1(ValidatedJson(dto): ValidatedJson<TwiceDto>) {}
async fn t2(ValidatedJson(dto): ValidatedJson<TwiceDto>) {}
"#;
        assert_eq!(
            dto_wire_shape_hits(&[("src/r.rs".to_string(), prod_lines(s9))]).len(),
            1,
            "⑨ 同一 DTO 必须只报一条"
        );
        // ⑩ 限定名 `mod::Dto` 必须按**最后一段**取 DTO（本仓有一处就这么写）。
        //    截成模块名的后果是双向的：一边误报"定位不到定义"，一边把真 DTO 静默放出门采集面。
        let s10 = r#"
pub struct QdDto {
    pub base_url: String,
}
async fn q(ValidatedJson(dto): ValidatedJson cfg::QdDto) {}
"#;
        let s10 = s10.replace("ValidatedJson cfg::QdDto", "ValidatedJson<cfg::QdDto>");
        let files10 = vec![("src/q.rs".to_string(), prod_lines(&s10))];
        let names10 = validated_extractor_dtos(&files10);
        assert!(
            names10.contains("QdDto") && !names10.contains("cfg"),
            "⑩ 限定名必须解析成 DTO 本体，实得 {names10:?}"
        );
        assert_eq!(
            dto_wire_shape_hits(&files10).len(),
            1,
            "⑩ 限定名背后的真 DTO 必须仍被判定（这里它是违规的）"
        );
    }

    // ==================== 判据 5：裸 SQL 解码失败不得折成默认值（b150 项 34） ====================

    /// 被折的形态清单。`unwrap_or(` 与 `unwrap_or_default()` 是两支互不包含的字面
    /// （前者匹配不到后者），必须都给；`.ok()` 是这一族"换个写法绕过去"的第一号形态。
    const TRY_GET_FOLDS: &[&str] = &["unwrap_or(", "unwrap_or_default()", ".ok()"];

    /// 清单与夹具表的数量由编译期钉住：加一支而不加夹具 ⇒ 构建失败（前言 ⑥/㉘）。
    const _: () = assert!(TRY_GET_FOLDS.len() == 3);

    /// 三支形态各自的**合成折叠**，与 `TRY_GET_FOLDS` **同序**。
    ///
    /// 同一份夹具被两处消费：`try_get_fold_lock_catches_synthetic_violations` 逐支验"必须由
    /// 这一支抓到"，`raw_sql_decoding_must_not_fold_errors` 用它当**扫描器的活体正控**——
    /// 真实欠账被改完之后就剩 0 处，"刀口还在不在"只能由构造出来的形状作证
    /// （前言 ⑥：零捕获与"扫了且干净"同形；⑯(c)：拿"必须存在真欠账"当自证 = 每轮必红 = 被放宽）。
    /// 每条都是**一整条语句**（自带 `;`）：拼接后仍逐条独立配对，不会因语句边界合并而少计。
    const FOLD_FIXTURES: &[(&str, &str)] = &[
        (
            "unwrap_or(",
            "let id = row.try_get::<i64>(\"\", \"user_id\").unwrap_or(0);\n",
        ),
        (
            "unwrap_or_default()",
            "let name = row.try_get::<String>(\"\", \"name\").unwrap_or_default();\n",
        ),
        (".ok()", "let c = row.try_get::<i64>(\"\", \"c\").ok();\n"),
    ];
    const _: () = assert!(FOLD_FIXTURES.len() == 3);

    /// 同步腿（[`crate::common::fold_scan::sync_shape_hits`]）：`QueryResult::try_get` 在
    /// sea-orm 2.0.4 **没有** `.await`，要求它的那一把对它结构性打不中。
    fn try_get_folds(text: &str) -> Vec<crate::common::fold_scan::FoldHazard> {
        crate::common::fold_scan::sync_shape_hits(text, ".try_get", TRY_GET_FOLDS)
    }

    /// 折叠点的**可行动定位**：`Comments::Drop` 的视图行号与真实行号有偏差，
    /// 不换算就会把人支使去改另一行（本文件 `real_line_of` 立过的同一形状）。
    fn fold_positions(
        rel: &str,
        text: &str,
        folds: &[crate::common::fold_scan::FoldHazard],
    ) -> String {
        folds
            .iter()
            .map(|h| {
                let (line, excerpt) = real_line_of(rel, text, h.line);
                format!("行 {line}〔{}〕`{excerpt}`", h.needle)
            })
            .collect::<Vec<_>>()
            .join(" / ")
    }

    /// 本批关掉的两份 SCIM 文件 + 各自**至少要有的** `raw_cell::` 接线点数。
    ///
    /// 计数而不是"出现过"：只判"文件里提到过通道"时，撤掉其中一个读点照样绿
    /// （b134(c) 实测过的同一形状）。
    const SCIM_PROMISES: &[(&str, usize)] = &[
        ("src/service/scim_service.rs", 2),
        ("src/service/scim_group_service.rs", 2),
    ];

    /// 通道消费者各自的 **`raw_cell::` 接线点数下限**（与 SCIM 承诺面刻意分开的另一条腿）。
    ///
    /// 为什么单列一张表：`initialize/tenant.rs` 还有历史折叠欠账（见下面的棘轮），
    /// 把它塞进 `SCIM_PROMISES` 等于要求它 0 折叠——那是"每轮必红的判据"，结局是被放宽
    /// （前言 ⑯(c)）。这里只判**它确已接线的读数不再退回手写**，方向与承诺面不同、互不顶班。
    ///
    /// 数字一律取"当前**代码**调用点数"（注释里的 `[`raw_cell::x`]` 链接不计，见
    /// [`code_wiring_count`]），于是任何一处读数被退回手写都当场红；b154 之前这张表只有
    /// `tenant.rs` 一条（2 处的来历：Phase 3 换源的 `dept_id` 与 `parent_id`，而
    /// `optional_i64` 在本批之前是**零消费者**，模块文档却声称租户侧在用它——注释与事实相反）。
    /// 本批把 37 处折读点改成走通道，消费者面因此从 3 个文件扩到 18 个：
    /// 不扩这张表就等于"通道存在、接线没人管"（前言 ⑮：写了没接线=没写）。
    ///
    /// 两条本批实测的取数教训（都记在这里，因为它们决定这些数字能不能信）：
    /// ① **`src/handler/health.rs` 是下面那条"消费者集合必须与引用面逐条相同"的腿第一次
    ///    真跑时抓出来的**——它只有一处 `raw_cell::`，却是整条通道**可观测性**的唯一出口
    ///    （`render_prometheus()`：解不开 / 缺省 / 命中三档计数）。删掉那一行，指标族恒不可见，
    ///    而 17 个读点文件一个都不会红：这正是"通道写了、出口没人管"的形状。
    /// ② `ai/service.rs` 与 `initialize/tenant.rs` 的**承诺数最初各抄高 1**：我把它们
    ///    `#[cfg(test)]` 模块里的自证调用点（`column_registered` 的负控、`concat!` 拼的形状锁
    ///    夹具）也计了进去，而本锁读的是生产码视图 ⇒ 红的是**我的数**，不是产品。按生产码
    ///    逐行清点后才改准（16 = 101/103/211/376/427/505…546；14 = 481…1598，1925 行在测试段内）。
    const RAW_CELL_WIRING: &[(&str, usize)] = &[
        ("src/ai/service.rs", 16),
        // b365：dataset_scope.rs 的 61/70 行原本有 item 级 `#[cfg(test)]`，扫描器旧截断语义
        // 把 566 行的真消费点从生产视图里删掉 ⇒ 本表漏登、对账腿长期假绿；扫描器截断
        // 语义修复（B365-3）后实测消费面恢复，本条即诚实对账的补登记。
        ("src/common/dataset_scope.rs", 1),
        ("src/handler/health.rs", 1),
        ("src/initialize/mod.rs", 1),
        ("src/initialize/menu.rs", 3),
        ("src/initialize/oauth_sso.rs", 6),
        ("src/initialize/schema.rs", 3),
        ("src/initialize/tenant.rs", 14),
        ("src/repository/gen_table.rs", 1),
        ("src/repository/sys_frontend_error.rs", 1),
        ("src/repository/sys_logininfor.rs", 3),
        ("src/repository/sys_notice_read.rs", 1),
        ("src/repository/sys_oper_log.rs", 2),
        ("src/service/report_dataset_service.rs", 2),
        ("src/service/sys_audit_change_service.rs", 2),
        ("src/service/sys_backup_service.rs", 2),
        ("src/service/sys_user_service.rs", 1),
        // b368：b367 把用户创建趋势下推 SQL 分桶后，`dashboard_service` 新增 2 个消费者
        // （日期键 `required_str` + 计数 `cell_i64`）。b367 只跑了变化面、没跑全量电池，
        // 这条对账腿当场红——本表是"新增消费者必须登记"的强制评审点，不是可选项。
        ("src/service/dashboard_service.rs", 2),
        // b433：回收站服务是**纯原生 SQL** 的读取方（归一化行只有 id/label/deletedAt 三列），
        // 10 处消费点全部走 `raw_cell`（`required_i64` / `optional_str` / `optional_i64` /
        // `aggregate_count`）。登记在这里是硬要求：漏登记＝这批解码点没有任何判据盯着，
        // 而下一条"把 Err 折成默认值"就会静默通过。
        // b434：到期自动清理多一处 `optional_i64`（选出的候选主键），10 → 11。
        // b435：文本外键守卫多两处（`optional_str` 读被引用值 + `aggregate_count` 数子行），11 → 13。
        ("src/service/recycle_service.rs", 13),
    ];

    /// 消费者表的条数与 SCIM 两份加起来必须覆盖"当前所有引用了通道的生产文件"——
    /// 新增消费者而不登记，就是给下一批留一个"接线没人判"的空洞（⑬：采集面自证）。
    const _: () = assert!(RAW_CELL_WIRING.len() == 19);

    /// 只看代码行的 `raw_cell::` 调用点数：`//`/`///`/`//!` 开头的行不参与。
    ///
    /// 为什么要剔注释（前言 ⑬ 的同一课）：模块文档与 rustdoc 链接里写 `[`raw_cell::cell_json`]`
    /// 是**说明**，不是消费点；把它们计入，"删掉两处真调用、留下两句注释"这种退化就扫不出来了。
    /// 实测口径（`src/ai/service.rs`，四个数各自可对账）：生产码视图里的代码行 **16**、
    /// 生产码视图含注释 **18**、全文件含注释 **19**（多出的那行在 `#[cfg(test)]` 段里）。
    /// 已知局限（按实登记）：行尾注释（`code(); // 见 raw_cell::x`）仍会计入——
    /// 真实树没有这种写法，而把它剔掉需要一份行内注释解析器，那是另一个影响面。
    fn code_wiring_count(text: &str) -> usize {
        text.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| line.matches("raw_cell::").count())
            .sum()
    }

    /// 消费者集合与登记集合的**双向**对账；有问题时产出**一条**同时点名两个方向的问题。
    ///
    /// 抽成纯函数供真判据与合成用例共用（㉘：同一件事写两遍必然漂）。这条腿在真实树上
    /// 长期不红，而**摘掉它真树照常绿**——它的牙只能由夹具证（⑥「反脆弱必须配正控」在
    /// 对账面上的形态），接线由 `consumer_face_reconciliation_is_wired_and_falsifiable` 钉。
    ///
    /// 两个方向必须同时给出：只取一支时，"新增消费者未登记"与"登记了但不再消费"会在同一句
    /// "集合不等"里互相顶掉，报错文案说不出该登记还是该撤条（⑨：报错必须能归因）。
    ///
    /// 报错文案里的**通道名与登记表名由调用方给**：这句是人会照着行动的话，把
    /// `raw_cell` 的登记表名交给你去修 `SNAPSHOT_WIRING`，等于把人支使去改错的地方（⑨）。
    fn face_reconciliation_problems(
        consumers: &[&str],
        registered: &[&str],
        channel: &str,
        registries: &str,
    ) -> Vec<String> {
        let consumer_set: std::collections::BTreeSet<&str> = consumers.iter().copied().collect();
        let registered_set: std::collections::BTreeSet<&str> = registered.iter().copied().collect();
        // 集合语义 ⇒ 输入里的重复条目不参与差集（否则"表里抄重一行"会被报成一条真缺口）
        let unregistered: Vec<&str> = consumer_set.difference(&registered_set).copied().collect();
        let stale: Vec<&str> = registered_set.difference(&consumer_set).copied().collect();
        if unregistered.is_empty() && stale.is_empty() {
            return Vec::new();
        }
        vec![format!(
            "通道消费者清单与事实不符：实测消费而**未登记** {unregistered:?} / \
             登记了而实测**不再消费** {stale:?} ⇒ {registries} 必须与生产码的 `{channel}` \
             引用面**逐条同集合**（新增消费者当场登记，消费者整段撤走当场撤条）"
        )]
    }

    /// `raw_cell` 那一族的实例（登记表名与通道名都写死在这一句里，因为它只有这一个使用者）。
    fn consumer_face_problems(consumers: &[&str], registered: &[&str]) -> Vec<String> {
        face_reconciliation_problems(
            consumers,
            registered,
            "raw_cell::",
            "`SCIM_PROMISES` + `RAW_CELL_WIRING`",
        )
    }

    /// 一处被认可的折叠欠账：文件、允许处数、以及**为什么这一处允许折**。
    struct FoldDebt {
        file: &'static str,
        count: usize,
        why: &'static str,
    }

    /// 欠账对账的**纯实现**：真实树的本体与合成正控共用这一份。
    ///
    /// 为什么要抽出来（前言 ⑥）：对账若写在测试体内，"把这段循环删掉"这件事在报告里
    /// 与"对账通过"逐字节同形；抽成函数后合成用例能逐方向喂进去，删除任何一支都红。
    ///
    /// 六个方向，每个只由一件事触发（⑨：报错必须能归因，"总数对不上"不算结论）：
    /// ① 登记表里同一文件出现两次 ⇒ 只有一条生效，额度被静默放大；
    /// ② `why` 短于 24 字符或含"同上" ⇒ 理由不自足（前言 ㉘）；
    /// ③ 实测里出现未登记的文件 ⇒ 新增这一族必须同批带理由登记；
    /// ④ 实测 > 登记 ⇒ 该文件新增折叠；
    /// ⑤ 实测 < 登记 ⇒ 欠账已减少，必须**同批**把登记数改小（拿旧额度继续比等于白赚一个
    ///    更松的尺，前言 ⑩）；
    /// ⑥ 登记了而实测没有这一文件 ⇒ 撤销通道；`surface` 决定文案是"已清偿，撤销"还是
    ///    "文件不在采集面（改名/搬走），不得留一条指向不存在的登记"。
    fn fold_debt_problems(
        measured: &[(String, usize, String)],
        debts: &[FoldDebt],
        surface: &[String],
    ) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen_debt_files: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for debt in debts {
            if !seen_debt_files.insert(debt.file) {
                out.push(format!(
                    "欠账表里 {} 登记了两次 ⇒ 只有一条生效，额度被静默放大",
                    debt.file
                ));
            }
            let why_chars = debt.why.chars().count();
            if why_chars < 24 || debt.why.contains("同上") {
                out.push(format!(
                    "{} 的欠账理由不自足（{why_chars} 字符）⇒ 登记表必须逐条说清\
                     \"失败折成默认值之后谁能看见什么、这一批为什么不修\"（前言 ㉘）",
                    debt.file
                ));
            }
        }
        for (rel, count, positions) in measured {
            match debts.iter().find(|debt| debt.file == *rel) {
                None => out.push(format!(
                    "{rel} 把 `try_get` 解码失败折成默认值 {count} 处而**未登记**：{positions}\n  \
                     这一族的失败不是空值：改走 `common::raw_cell::required_*`（缺省值会成为不可逆动作的输入 ⇒ 上抛）\
                     或 `cell_text` / `cell_i64`（不会 ⇒ 缺省 + 留痕 + 计数），\n  \
                     确需保留时在 `TRY_GET_FOLD_DEBTS` 带自足理由登记这一处。"
                )),
                Some(debt) if count > &debt.count => out.push(format!(
                    "{rel} 的折叠欠账**新增**：登记 {} 处 / 实测 {count} 处：{positions}",
                    debt.count
                )),
                Some(debt) if count < &debt.count => out.push(format!(
                    "{rel} 的折叠欠账已减少（登记 {} → 实测 {count}）⇒ 必须**同批**把登记数改小。\
                     拿旧额度继续比等于白赚一个更松的尺（前言 ⑩）。位置：{positions}",
                    debt.count
                )),
                Some(_) => {}
            }
        }
        for debt in debts {
            if measured.iter().any(|(rel, _, _)| rel == debt.file) {
                continue;
            }
            let in_surface = surface.iter().any(|rel| rel == debt.file);
            out.push(format!(
                "欠账登记的 {} 本轮实测 0 处 ⇒ {}",
                debt.file,
                if in_surface {
                    "该文件仍在采集面而折叠已清零 ⇒ **撤销这条登记**（留着它，下一次真新增会被洗成\"仍在额度内\"）"
                } else {
                    "该文件**不在采集面**（改名或搬走）⇒ 把登记改成新路径，或确认欠账已关掉后撤销；不得留一条指向不存在的登记"
                }
            ));
        }
        out
    }

    /// 全生产码被折读点的**欠账表**（按文件登记），取代 b150 的单一棘轮数。
    ///
    /// 为什么换尺（b154 实测）：`TRY_GET_FOLD_BASELINE = 82` 是一枚"记下来的数"。本批把
    /// `ai/service.rs` 的三份方言分支收成一份 `cell_json`，实测落到 81，棘轮当场红在"数没刷"
    /// 上——而它答不出**少掉的那一处属于哪个文件、是不是这一批动的**，下一批只能重做一遍取证
    /// （前言 72(a)：记下来的数漂的时候不报错；㉗：分母要来自承诺而不是本轮事实的总数）。
    /// 按文件登记之后，方向各自可证伪，实现见 [`fold_debt_problems`]（六个方向逐条合成用例）。
    ///
    /// **当前表为空**——b154 把 harvested 的 40 处折读点逐条判过：37 处改成走
    /// `common::raw_cell` 的上抛 / 缺省 + 留痕两档，2 处（`ai/service.rs` 的
    /// information_schema 列清单、`report_dataset_service.rs` 的方言列名探针）按根修掉，
    /// 1 处（`raw_cell.rs` 的 `cell_i64`）经复查是**扫描器把尾表达式与 50 行外的读点配成了
    /// 同一条语句**——那是判据自己的洞，修的是解析器而不是登记一条假欠账。
    /// 所以"允许保留"这条通道今天没有使用者，但必须留着：判"存在即红"在这一族并不成立
    /// （合法的缺省档很多，见模块文档 `common::raw_cell` 的两条 API 分界），
    /// 每轮必红的结局是被放宽（前言 ⑯(c)）。
    ///
    /// `why` 必须逐条自足（前言 ㉘）：说清"失败折成默认值之后谁能看见什么、这一批为什么不修"，
    /// 不写"同上""历史遗留"这类跨条目指代。
    const TRY_GET_FOLD_DEBTS: &[FoldDebt] = &[];

    /// 折叠判据的采集根（**本体与面自证共用同一份**：写两遍就有两个严格度，前言 ㉘）。
    /// `migration/src` 是 b155 项 3 新纳入的根——迁移侧同样在用裸 SQL 判存在性，而它把
    /// 「读不出来」折成「不存在」之后紧接着发的是**改 schema 的语句**，且一次性迁移不重试。
    const FOLD_SCAN_ROOTS: &[&str] = &["src", "migration/src"];

    /// 跨 crate 采集面的**关系型**活性来源：迁移清单 `mod.rs` 编译期嵌入，不记数字
    /// （前言 72(a)：记下来的数漂的时候不报错；⑬：锁的输入必须实测）。
    const MIGRATION_MODS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migration/src/migrations/mod.rs"
    ));

    /// 迁移清单里"承诺至少 N 处调用两个唯一出口"的消费者（`(文件, 删除侧, 建索引侧)`）。
    ///
    /// 下限取 2 = `up()` 与 `down()` 各一处；将来在同一迁移里多接一张表只会多不会少。
    /// 这两份是**承诺面**（谁必须走通道），与 `probe_ddl_gaps` 的派生面（谁写了探测 SQL）
    /// 是两个问题，刻意分开设：合并成一栏就退回"最松的那个当尺"（㉗）。
    const MIGRATION_DDL_CONSUMERS: &[(&str, usize, usize)] = &[
        (
            "migration/src/migrations/m20260925_000004_tenant_saas_governance.rs",
            2,
            2,
        ),
        (
            "migration/src/migrations/m20260925_000005_tenant_unique_scope.rs",
            2,
            2,
        ),
    ];

    /// 从 `migrations/mod.rs` 的正文里抽出它声明的迁移模块文件名。
    /// 只认 `pub mod m…;` 这一种真实形状（该文件里另有 `pub use` 与注释行）。
    fn declared_migration_paths(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| {
                let line = line.trim();
                let rest = line.strip_prefix("pub mod ")?;
                let name = rest.trim_end_matches(';').trim();
                (name.starts_with('m')
                    && name.ends_with(|c: char| c.is_ascii_digit() || c.is_alphabetic()))
                .then(|| format!("migration/src/migrations/{name}.rs"))
            })
            .collect()
    }

    /// 跨 crate 采集面的**活性自证**（`raw_sql_decoding_must_not_fold_errors` 与
    /// `migration_probe_ddl_is_single_source_and_not_folded` 共用一份，㉘）。
    ///
    /// 两条方向刻意不合并：
    /// ① 只判相等 ⇒ "改名 + 漏登记"两个错误互相抵掉、总数照旧；
    /// ② 只判逐名 ⇒ 清单解析坏掉时声明集合为空、判据恒绿（⑯(c) 的反面：先证明输入非空）。
    ///
    /// 关系而不是数字：`migration/src` 这一根"没生效"与"迁移侧本来干净"在报告里逐字节
    /// 同形（前言 ⑥/⑬），所以不写下限常量，写"清单声明数 == 进面的迁移模块数"。
    fn migration_face_gaps(face_rels: &[&str], declared: &[String]) -> Vec<String> {
        let mut gaps = Vec::new();
        let face_modules = face_rels
            .iter()
            .filter(|p| **p != "migration/src/migrations/mod.rs")
            .count();
        if face_modules != declared.len() {
            gaps.push(format!(
                "迁移侧采集面有 {face_modules} 个迁移文件，而 `migrations/mod.rs` 声明了 {} 个 \
                 `pub mod m…` ⇒ 两边不同数（面少于声明 ⇒ `migration/src` 这根坏了、迁移侧的读点 \
                 不在判据视野内；面多于声明 ⇒ 有文件漏登记，另有 `migration_registry` 锁判它）。",
                declared.len()
            ));
        }
        let missing: Vec<&str> = declared
            .iter()
            .filter(|p| !face_rels.iter().any(|r| r == *p))
            .map(|p| p.as_str())
            .collect();
        if !missing.is_empty() {
            gaps.push(format!(
                "清单声明的迁移模块有 {} 个不在采集面里（首例 {:?}）⇒ 采集根坏了或文件被挪走，\
                 此时「迁移侧 0 处」读起来像结论、实际是空集算术（前言 ⑥）。",
                missing.len(),
                missing.first()
            ));
        }
        gaps
    }

    #[test]
    fn raw_sql_decoding_must_not_fold_errors() {
        let mut problems: Vec<String> = Vec::new();

        // ① 承诺面：本批关掉的两份文件必须 0 处折叠，且接线点数达标
        for (rel, want_wiring) in SCIM_PROMISES {
            let text = prod_src(rel);
            assert!(
                !text.is_empty(),
                "SCIM 承诺面文件 {rel} 读不到生产码视图 ⇒ 采集面坏了，不得据此判任何结论"
            );
            let folds = try_get_folds(&text);
            if !folds.is_empty() {
                problems.push(format!(
                    "{rel} 仍有把 `try_get` 解码失败折成默认值的读点 {} 处：{}\n  \
                     失败之后谁能看见什么：IdP 收到 200 + 缺行，`totalResults` 与 `resources` 自相矛盾，\
                     而服务端零留痕。改走 `common::raw_cell::required_i64` / `aggregate_count`。",
                    folds.len(),
                    fold_positions(rel, &text, &folds)
                ));
            }
            let wiring = code_wiring_count(&text);
            if wiring < *want_wiring {
                problems.push(format!(
                    "{rel} 的 `raw_cell::` 接线点实测 {wiring} 处，承诺至少 {want_wiring} 处 \
                     ⇒ 有读点被退回裸折叠或整段删除"
                ));
            }
        }

        // ①b 接线面：消费者的 `raw_cell::` 调用点数不得退回手写
        for (rel, want_wiring) in RAW_CELL_WIRING {
            let text = prod_src(rel);
            assert!(
                !text.is_empty(),
                "通道消费者文件 {rel} 读不到生产码视图 ⇒ 采集面坏了，不得据此判任何结论"
            );
            let wiring = code_wiring_count(&text);
            if wiring < *want_wiring {
                problems.push(format!(
                    "{rel} 的 `raw_cell::` 接线点实测 {wiring} 处，承诺至少 {want_wiring} 处 \
                     ⇒ 有读点被退回手写解码（同一句纪律写两遍就有两个严格度）"
                ));
            }
        }

        // ② 欠账面：全生产码的被折读点与登记表逐文件对账。
        // b155 项 3 把 `migration/src` 一起纳入：迁移侧同样在用裸 SQL 判存在性，而它折叠的
        // 后果比业务侧更不可逆（一次性迁移不重试 ⇒ 旧索引/缺列永久留着）。
        let files = to_rel_pairs(prod_scan::prod_files(&scan_cfg(
            SELF_EXCLUDE,
            FOLD_SCAN_ROOTS,
        )));
        assert!(
            files.len() > 300,
            "采集面必须覆盖全仓生产码（实际 {} 个文件，过小说明遍历坏了）",
            files.len()
        );
        // ②a 跨 crate 的**新根**必须有活性证明。关系与两条方向的取舍写在
        // `migration_face_gaps`（与探测 DDL 判据共用一份，㉘）。
        let migration_face: Vec<&str> = files
            .iter()
            .filter(|(rel, _)| rel.starts_with("migration/src/migrations/"))
            .map(|(rel, _)| rel.as_str())
            .collect();
        let declared = declared_migration_paths(MIGRATION_MODS);
        let face_gaps = migration_face_gaps(&migration_face, &declared);
        assert!(
            face_gaps.is_empty(),
            "迁移侧采集面的活性自证不过 ⇒ 本轮的折叠计数不作数：{}",
            face_gaps.join(" ")
        );
        // ①c 消费者面自证：两张表的并集必须**恰好**等于"生产码里真的调用了通道"的文件集合。
        // 只判"登记过的文件接线够不够"是不够的：新增消费者而不登记，它的接线数从此没人判
        // （通道存在、接线漏判 = 下一批的洞）；登记了而该文件不再引用，表里就留了一条
        // 指向不存在的承诺（前言 ⑥/㉘：登记型判据必须双向对账，且"扫不到"不得读成"干净"）。
        let consumers: Vec<&str> = files
            .iter()
            .filter(|(_, text)| code_wiring_count(text) > 0)
            .map(|(rel, _)| rel.as_str())
            .collect();
        let registered: Vec<&str> = SCIM_PROMISES
            .iter()
            .chain(RAW_CELL_WIRING)
            .map(|(rel, _)| *rel)
            .collect();
        // 一条表达式把"算"与"交出去"绑在一起：分成两句时，`let gaps = …; drop(gaps);`
        // 这种"算了但没进结论"的写法在接线反查里看着仍然合规（⑮ 的第二断面）。
        problems.extend(consumer_face_problems(&consumers, &registered));
        // 采集面自证改由**关系**给出，不再是一枚记住的下限。
        // 起因是本批实测：`.try_get` 读点由 120+ 降到 81（三份方言分支并成一份 `cell_json`），
        // 旧那句 `receiver_sites > 100` 于是红在自己的算术上而不是产品上——"记下来的数"在
        // **判据自己的输入**上同样会漂（前言 72(a)）。方向仍取"宁可多查一轮"：一个读点都没扫到
        // ⇒ 接收者写法变了或生产码视图被剔空，此时任何"欠账为 0"都不可信。
        let receiver_sites: usize = files
            .iter()
            .map(|(_, text)| text.matches(".try_get").count())
            .sum();
        assert!(
            receiver_sites > 0,
            "生产码必须扫得到 `try_get` 读点（实际 {receiver_sites}）⇒ 采集面坏了，本轮结论不作数"
        );
        let mut measured: Vec<(String, usize, String)> = Vec::new();
        for (rel, text) in &files {
            let folds = try_get_folds(text);
            if folds.is_empty() {
                continue;
            }
            measured.push((rel.clone(), folds.len(), fold_positions(rel, text, &folds)));
        }
        let measured_total: usize = measured.iter().map(|(_, count, _)| count).sum();
        // 每支折叠形态都挂在同一个 `.try_get` 读点上，而一个读点最多带 TRY_GET_FOLDS.len() 支
        // （`sync_shape_hits` 按语句区间配对后的上界）。超上界 ⇒ 计数口径坏了，不得据此判欠账。
        assert!(
            measured_total <= receiver_sites * TRY_GET_FOLDS.len(),
            "折叠计数 {measured_total} 超过「读点数 × 形态数」上界（{receiver_sites} × {}）\
             ⇒ 采集口径坏了，本轮结论不作数",
            TRY_GET_FOLDS.len()
        );
        let surface: Vec<String> = files.iter().map(|(rel, _)| rel.clone()).collect();
        problems.extend(fold_debt_problems(&measured, TRY_GET_FOLD_DEBTS, &surface));

        // 采集面自证**不得依赖真实欠账的存在**：本批把实测的 40 处折叠全部改完 ⇒
        // `measured_total` 就是 0，而"扫不到"与"扫了且干净"在报告里逐字节同形（前言 ⑥/㉘）。
        // 旧那句 `measured_total == 0 ⇒ 红` 于是把"欠账清零"变成了每轮必红，结局是被放宽
        // （⑯(c)）。正控一律取**构造出来的夹具**：扫描器、登记表、对账三条腿都必须在夹具上
        // 给出指定方向的结论，而不是靠"世界上还有坏代码"来证明自己在工作。
        let control_text: String = FOLD_FIXTURES.iter().map(|(_, code)| *code).collect();
        let control = try_get_folds(&control_text);
        if control.len() != FOLD_FIXTURES.len() {
            problems.push(format!(
                "扫描器在 {} 支合成折叠夹具上只抓到 {} 处 ⇒ 刀口坏了（掩码 / 语句边界 / 形态清单），\
                 此时真实树测出 0 处**不得**被读成『没有欠账』",
                FOLD_FIXTURES.len(),
                control.len()
            ));
        }

        assert!(
            problems.is_empty(),
            "裸 SQL（`try_get`）解码失败被折成默认值（{} 条问题）：\n{}",
            problems.len(),
            problems.join("\n")
        );
        // 计数口径与本轮实测同屏留痕：欠账的数必须能被复述，不然下一批无从判断它怎么变的
        let registered_total: usize = TRY_GET_FOLD_DEBTS.iter().map(|d| d.count).sum();
        println!(
            "try_get 折叠欠账：实测 {measured_total} 处 / 登记 {registered_total} 处 / \
             有欠账的文件 {} 个（登记 {} 条）/ 读点 {receiver_sites} / 采集面 {} 文件（迁移侧 {}）/ \
             通道消费者 {} 个文件（登记 {} 条）",
            measured.len(),
            TRY_GET_FOLD_DEBTS.len(),
            files.len(),
            migration_face.len(),
            consumers.len(),
            registered.len()
        );
    }

    /// 审计快照通道（`common::audit_snapshot::snapshot_or_null`）的**接线表**：
    /// 文件 → 至少要有的调用点数。
    ///
    /// 计数而不是"出现过"：只判"文件里提到过通道"时，撤掉其中一个读点照样绿
    /// （b134(c) 实测过的同一形状）。b157 项 4 实测 **31 处 / 13 个服务文件**；
    /// b473 补登记 5 个新消费者（治理面/SCIM/租户导航/GDPR 匿名化），实测 **66 处 / 18 个服务文件**。
    /// b574：b571/b572 已把 config/dict/notice 三个服务的 6 处快照改为走
    /// `sys_audit_change_service::audit_insert/audit_update/audit_delete` 辅助函数，
    /// 序列化统一落到该文件自身已登记的 4 处 `snapshot_or_null` 出口；这里同步移除
    /// 过期的直接消费者登记，实测 **60 处 / 15 个服务文件**。
    /// b641：复核发现 sys_dict_service 已有 2 处直接消费此前未登记，补登记后实测
    /// **62 处 / 16 个服务文件**。
    const SNAPSHOT_WIRING: &[(&str, usize)] = &[
        ("src/service/flow_definition_service.rs", 6),
        ("src/service/gen_table_service.rs", 1),
        ("src/service/report_dataset_service.rs", 10),
        ("src/service/scim_service.rs", 5),
        ("src/service/sys_audit_change_service.rs", 4),
        ("src/service/sys_dept_service.rs", 2),
        ("src/service/sys_dict_service.rs", 2),
        ("src/service/sys_job_service.rs", 1),
        ("src/service/sys_menu_service.rs", 2),
        ("src/service/sys_post_service.rs", 1),
        ("src/service/sys_role_service.rs", 8),
        ("src/service/sys_tenant_nav_service.rs", 3),
        ("src/service/sys_tenant_service.rs", 3),
        ("src/service/sys_user_service.rs", 8),
        ("src/service/sys_web_hook_service.rs", 4),
        ("src/service/user_erasure_service.rs", 2),
    ];

    /// 表条数与站点总数由编译期钉住：漏登记一个文件、或改一处而不改表 ⇒ **构建失败**，
    /// 不必等谁记得跑判据（前言 ⑥/㉘：真实树照样全绿的那族形状就是"登记表少一行"）。
    const _: () = assert!(SNAPSHOT_WIRING.len() == 16);

    /// 接线计数：限定路径写法只有一条来路（`use …::snapshot_or_null` 的裸名调用不在本仓写法里，
    /// 而把它算进来会让本文件里那条断言字符串自己顶住计数——㉔：反向 needle 不得由自己的字面量供给）。
    fn snapshot_wiring_count(text: &str) -> usize {
        text.matches("audit_snapshot::snapshot_or_null(").count()
    }

    /// 五支被替代形态各自的**合成折叠**，与 `audit_snapshot::FOLD_FORMS_REPLACED` **同序**。
    ///
    /// 与 `FOLD_FIXTURES` 同一设计：真实欠账清零之后，"刀口还在不在"只能由构造的形状作证
    /// （前言 ⑥/⑯(c)）；每条都是一整条语句，拼接后仍逐条独立配对。
    const SNAPSHOT_FOLD_FIXTURES: &[(&str, &str)] = &[
        (
            ".unwrap_or(Value::Null)",
            "let before = serde_json::to_value(&existing).unwrap_or(Value::Null);\n",
        ),
        (
            ".unwrap_or(serde_json::Value::Null)",
            "let before = serde_json::to_value(&existing).unwrap_or(serde_json::Value::Null);\n",
        ),
        (
            ".unwrap_or_else(|_| Value::Null)",
            "let after = serde_json::to_value(&new).unwrap_or_else(|_| Value::Null);\n",
        ),
        (
            ".unwrap_or_default()",
            "let after = serde_json::to_value(&new).unwrap_or_default();\n",
        ),
        (".ok()", "let after = serde_json::to_value(&new).ok();\n"),
    ];
    const _: () = assert!(SNAPSHOT_FOLD_FIXTURES.len() == 5);

    /// 审计快照的序列化失败不得被折成"这次变更前后都是空"（b157 项 4）。
    ///
    /// # 为什么这一族值得单独一把，而不是并进 `raw_sql_decoding_must_not_fold_errors`
    ///
    /// 那一把的量是**欠账表**（合法的缺省档很多，见 `common::raw_cell` 的 API 分界），
    /// 而本把量的是**已经清零、且不得再长回来**的形状：快照内容是写进 `sys_audit_change`
    /// 的对外可见事实（b157 项 5 写进代码的分界），"序列化不了"与"前后都是空"在库里
    /// 逐字节同形 ⇒ 留痕页显示"无变更内容"而真实变更照常落库。零欠账表是刻意的：
    /// 这一族没有任何合法保留理由（要不上抛、要走本通道留痕，两条都是合规写法）。
    ///
    /// # 四条腿各挡一种坏法，互不顶班
    ///
    /// ① 内容闸（真实树 0 处）挡"新写一处折成 Null"；
    /// ② 活体正控（五支夹具逐支必须被抓）挡"needle 拼错 / 掩码把刀口吃掉"——
    ///    ① 的"0 处"与"一条都没扫到"在报告里同形（前言 ⑥）；
    /// ③ 承诺面（`SNAPSHOT_WIRING` 逐文件计数）与 ④ 双向对账挡"出口写好了、调用点各折各的"
    ///    与"整段删除出口"（67(c)/㉔：只有"0 违规"没有"已知站点仍在"的锁，会在删除时保持绿）；
    ///    ③ 是**下界**、④ 是**集合相等**，方向不同——新增文件未进集合时 ③ 一条都不红。
    #[test]
    fn audit_snapshot_serialization_must_be_traced() {
        let mut problems: Vec<String> = Vec::new();
        let forms = crate::common::audit_snapshot::FOLD_FORMS_REPLACED;

        // 采集面与折叠族同根（`migration/src` 也进面：迁移侧同样会把序列化失败折成默认值，
        // 而它的后果是一次性、不重试）。
        let files = to_rel_pairs(prod_scan::prod_files(&scan_cfg(
            SELF_EXCLUDE,
            FOLD_SCAN_ROOTS,
        )));
        assert!(
            files.len() > 300,
            "采集面必须覆盖全仓生产码（实际 {} 个文件，过小说明遍历坏了）",
            files.len()
        );

        // ② 先证刀口有牙，再谈 ① 的"0 处"。
        let control_text: String = SNAPSHOT_FOLD_FIXTURES
            .iter()
            .map(|(_, code)| *code)
            .collect();
        let control = crate::common::fold_scan::sync_shape_hits(&control_text, "to_value(", forms);
        assert_eq!(
            control.len(),
            SNAPSHOT_FOLD_FIXTURES.len(),
            "五支合成折叠夹具必须逐支被抓（实得 {control:?}）⇒ 形态表或掩码坏了，\
             此时真实树的「0 处」不得读成『没有折叠』"
        );
        for (index, (want, code)) in SNAPSHOT_FOLD_FIXTURES.iter().enumerate() {
            // 逐支**单独**喂：`sync_shape_hits` 的结果按 needle 排序， concatenated 之后
            // "第 i 条命中"与"第 i 支夹具"根本不对应——那时逐支点名判的是排序而不是牙。
            let one = crate::common::fold_scan::sync_shape_hits(code, "to_value(", forms);
            assert_eq!(
                one.len(),
                1,
                "夹具 #{index}（{want}）必须恰被抓到一次，实得 {one:?}"
            );
            assert_eq!(
                one[0].needle, *want,
                "夹具 #{index} 必须由 {want} 这一支抓到 ⇒ 抓到别支就是巧合，这一支本身没有牙"
            );
        }

        // ① 内容闸：真实树 0 处（无欠账表，见上方理由）。
        // 接收者点数先算出来当"输入非空"的正控：一支都没扫到 ⇒ 是采集坏了，不是干净。
        let receiver_sites: usize = files
            .iter()
            .map(|(_, text)| text.matches("to_value(").count())
            .sum();
        assert!(
            receiver_sites > 0,
            "生产码必须扫得到 `to_value(` 读点（实际 {receiver_sites}）⇒ 采集面坏了，本轮结论不作数"
        );
        for (rel, text) in &files {
            let folds = crate::common::fold_scan::sync_shape_hits(text, "to_value(", forms);
            if folds.is_empty() {
                continue;
            }
            problems.push(format!(
                "{rel} 把一次实体序列化失败折成空值 {n} 处：{where}\n  \
                 失败之后谁能看见什么：留痕页显示「无变更内容」，而真实变更已在本事务内落库\n  \
                 ⇒ 合规域里一条看不见的空洞。改走 `common::audit_snapshot::snapshot_or_null(&vo, \"<这次操作>\")`\n  \
                 （失败照旧记 null，但 WARN 点名站点；要中止这次写则直接 `?` 上抛——两支都合规，折成默认值不合规）。",
                n = folds.len(),
                where = fold_positions(rel, text, &folds)
            ));
        }

        // ③ 承诺面：13 个服务文件各自的接线点数下界。
        for (rel, want) in SNAPSHOT_WIRING {
            let text = prod_src(rel);
            assert!(
                !text.is_empty(),
                "审计快照站点文件 {rel} 读不到生产码视图 ⇒ 采集面坏了，不得据此判任何结论"
            );
            let got = snapshot_wiring_count(&text);
            if got < *want {
                problems.push(format!(
                    "{rel} 的 `audit_snapshot::snapshot_or_null(` 接线点实测 {got} 处，\
                     承诺至少 {want} 处 ⇒ 有站点被退回就地折叠（出口还在、这一处不再留痕）"
                ));
            }
        }

        // ④ 双向对账：登记表集合必须**恰好**等于"生产码真的调用了通道"的文件集合。
        // 与 ③ 方向不同：③ 只看"登记过的够不够"，④ 还看"有没有新增消费者没人登记"
        // （通道存在、接线漏判 = 下一批的洞，前言 ⑮/⑬）。
        let consumers: Vec<&str> = files
            .iter()
            .filter(|(_, text)| snapshot_wiring_count(text) > 0)
            .map(|(rel, _)| rel.as_str())
            .collect();
        let registered: Vec<&str> = SNAPSHOT_WIRING.iter().map(|(rel, _)| *rel).collect();
        // 一条表达式把"算"与"交出去"绑在一起：分成两句时 `drop(gaps)` 那种写法照样绿（⑮）。
        problems.extend(face_reconciliation_problems(
            &consumers,
            &registered,
            "audit_snapshot::snapshot_or_null(",
            "`SNAPSHOT_WIRING`",
        ));

        assert!(
            problems.is_empty(),
            "审计快照序列化失败被折成「无变更内容」（{} 条问题）：\n{}",
            problems.len(),
            problems.join("\n")
        );
        let wired_total: usize = SNAPSHOT_WIRING.iter().map(|(_, want)| want).sum();
        println!(
            "审计快照通道：站点 {wired_total} 处承诺 / 消费者 {} 个文件（登记 {} 条）/ \
             `to_value(` 读点 {receiver_sites} / 采集面 {} 文件 / 被替代形态 {} 支（夹具逐支被抓）",
            consumers.len(),
            registered.len(),
            files.len(),
            forms.len()
        );
    }

    /// 上面那把的合成夹具必须与生产模块那张表同序同数，而它的**三条**接线反查必须各自可证伪。
    ///
    /// 立项形状（前言 ⑥/㉘）：内容闸只判"真实树 0 处"，那么 needle 拼错、掩码吃掉刀口、
    /// 登记表少一行这三种坏法都不会产生红；把它们做成锁的，是这一条用例里**指定方向**的
    /// 夹具与反证，而不是"我相信我写对了"。
    #[test]
    fn audit_snapshot_lock_legs_are_falsifiable_and_wired() {
        let forms = crate::common::audit_snapshot::FOLD_FORMS_REPLACED;
        // ① 夹具表与生产模块那张表**逐支同序**（单源：形态住在出口侧）。
        //    只断总数会放过"顺序换了"——② 的逐支断言就会把别的支的牙记在这一支头上。
        assert_eq!(
            SNAPSHOT_FOLD_FIXTURES.len(),
            forms.len(),
            "夹具表必须与形态表逐支对齐（形态 {} 支 / 夹具 {} 支）",
            forms.len(),
            SNAPSHOT_FOLD_FIXTURES.len()
        );
        for (index, (needle, _)) in SNAPSHOT_FOLD_FIXTURES.iter().enumerate() {
            assert_eq!(
                *needle, forms[index],
                "夹具 #{index} 的形态串必须等于出口侧表项 ⇒ 不等就是在两处各写一份（㉘）"
            );
        }

        // ② 反证一：同一条语句里没有 `to_value(` ⇒ 不属于这一族。
        //    放宽这一支等于把全仓任何一次 `unwrap_or_default()` 判成缺陷，结局是被放宽（⑯(c)）。
        let unrelated = "let body = resp.text().await.unwrap_or_default();\n";
        assert!(
            crate::common::fold_scan::sync_shape_hits(unrelated, "to_value(", forms).is_empty(),
            "与序列化无关的默认值不得算这一族"
        );
        // ③ 反证二：合规的上抛不得报——它是本通道**之外**的另一种正确结局。
        let propagated = "let snap = serde_json::to_value(&vo)?;\n";
        assert!(
            crate::common::fold_scan::sync_shape_hits(propagated, "to_value(", forms).is_empty(),
            "上抛不是折叠，报它等于把合规写法判成缺陷"
        );
        // ④ 反证三：注释里**引用**缺陷形状不得进面（⑬：刀口只能落在代码上）。
        //    本仓的模块文档与这条判据的说明都会写出改造前的样子，读原文就会每轮红在自己人身上。
        let commented = "// 改造前：let b = serde_json::to_value(&existing).unwrap_or(Value::Null);\n\
                         let a = 1;\n";
        assert!(
            crate::common::fold_scan::sync_shape_hits(commented, "to_value(", forms).is_empty(),
            "注释里的历史形状不是缺陷"
        );
        // 同一支落在代码上必须照常抓到（防"读不到"读成"合规"）
        let real = "// 注释\nlet b = serde_json::to_value(&existing).unwrap_or(Value::Null);\n";
        let hits = crate::common::fold_scan::sync_shape_hits(real, "to_value(", forms);
        assert_eq!(hits.len(), 1, "代码里的折叠必须抓到，实得 {hits:?}");

        // ⑤ 接线反查之一：③④ 两条腿的结果必须真被交进结论。
        // 作用域收窄到判据自己的函数体（㉔②：这些字面串在本文件别处也出现，按全文
        // `contains` 会匹配到这条用例自己而恒绿）。
        let text = include_str!("api_contract_guard.rs");
        let body = prod_scan::fn_body(text, "fn audit_snapshot_serialization_must_be_traced()")
            .expect("取不到那条判据的函数体 ⇒ 它被改名或整段删除，这两条腿已经没人接线");
        assert!(
            body.contains("problems.extend(face_reconciliation_problems("),
            "双向对账的结果必须被交进结论（纯函数有牙但没人咬 = 没接线，⑮）"
        );
        assert!(
            body.contains("snapshot_wiring_count(&text)"),
            "承诺面计数必须被交进结论 ⇒ 摘掉它，整段删除出口仍然只会被 ④ 的集合方向抓到，\
             而\"删掉一个文件里的一处\"在两处都看不见"
        );
        // ⑥ 接线反查之二：内容闸①那条循环的 `problems.push` 同样必须被交进结论。
        //     前两条反查管的是③④，而①是"循环体里 push 一条"的形状：把它换成
        //     `let _ = format!(..)` 后，"真实树 0 处"退化成一个**不产生任何 problem 的空循环**——
        //     整段删除出口（④ 抓到）与"一处退回折叠"（① 本该抓到）从此共用同一个盲区。
        //     匹配取**去空白后的 token 序列**（⑰：`cargo fmt` 的折行不得决定判据）。
        let squeezed = nospace(&body);
        assert!(
            squeezed.contains(&nospace(
                "problems.push(format!(\n                \"{rel} 把一次实体序列化失败折成空值"
            )),
            "折叠站点必须被交进结论 ⇒ 摘掉那句 push 后，内容闸只在报告里数问题、不再制造问题（⑮）"
        );
    }

    /// 棘轮的刀口必须真能落下：三支形态各自都要有夹具被抓，且上抛写法不得被误报。
    ///
    /// 三条腿互相顶不了：只断"总数被抓"的话，删掉清单里的任意一支都可能被另一支
    /// 碰巧打中（b149 夹具表的同一课）。
    #[test]
    fn try_get_fold_lock_catches_synthetic_violations() {
        // ① 每一支单独给 ⇒ 单独必须被抓（三支三条，逐支点名）
        let fixtures = FOLD_FIXTURES;
        assert_eq!(
            fixtures.len(),
            TRY_GET_FOLDS.len(),
            "夹具表必须与形态表逐支对齐（形态 {} 支 / 夹具 {} 支）",
            TRY_GET_FOLDS.len(),
            fixtures.len()
        );
        for (index, &(want, code)) in fixtures.iter().enumerate() {
            let declared = TRY_GET_FOLDS[index];
            assert_eq!(
                want, declared,
                "夹具 #{index} 必须与形态表**同序**，否则下面逐支断言判的不是这一支"
            );
            let hits = try_get_folds(code);
            assert_eq!(hits.len(), 1, "合成违规必须恰被抓到一次：{code} ⇒ {hits:?}");
            assert_eq!(
                hits[0].needle, declared,
                "夹具 {want} 必须由这一支抓到；被抓到别的支就是巧合，这一支本身没有牙"
            );
        }
        // ② 合规：错误原样上抛 / 走唯一通道
        let good = "let id = crate::common::raw_cell::required_i64(row, \"user_id\")?;\n";
        assert!(try_get_folds(good).is_empty(), "上抛写法不得误报：{good}");
        // ③ 接收者不是 `try_get` 的同语句折叠不归这一把（那是 `fold_scan` 的整族尺管的）
        let other = "let n = q.count(db).await.unwrap_or(0);\n";
        assert!(
            try_get_folds(other).is_empty(),
            "没有 `try_get` 的折叠不得算这一族的账，否则两条腿会把同一处报两遍：{other}"
        );
        // ④ 跨行链式必须命中（真实缺陷常写成 json! 里的一项）
        let multiline = "let rows = json!({\n    \"id\": row\n        .try_get::<i64>(\"\", \"id\")\n        .unwrap_or(0),\n});\n";
        assert_eq!(
            try_get_folds(multiline).len(),
            1,
            "跨行链式不得从刀口下溜过去"
        );
        // ⑤ 注释不得决定刀口（前言 ⑬ 的同一课在 JS 侧 Rust 侧各立过一次）：
        //    文档注释里写"此前是 `row.try_get(..).ok()`"是**说明**，不是缺陷形状。
        //    摘掉掩码 ⇒ 这一条红（本批实测：`raw_cell.rs` 的模块文档正写着这种例子）。
        let doc_only = "/// 此前写的是 `row.try_get::<i64>(\"\", \"c\").ok()`，现在改上抛了。\npub fn f() {}\n";
        assert!(
            try_get_folds(doc_only).is_empty(),
            "注释里的缺陷形状不得被抓：{doc_only}"
        );
        // ⑥ 语句边界必须是硬墙：尾表达式（函数体最后一行没有 `;`）不得与**另一个函数**里的
        //    读点配对。b154 实测的假红正是这一型——`cell_i64` 的 `.as_i64().unwrap_or(0)`
        //    与 50 行外 `optional_i64` 的 `.try_get` 被算成同一条语句，
        //    于是"判据红在自己的解析器上，而文案把人支使去改一个没问题的文件"（⑨）。
        let far_apart = "\
pub fn a(row: &QueryResult) -> Result<Option<i64>, String> {
    row.try_get::<Option<i64>>(\"\", \"c\")
        .map_err(|e| e.to_string())
}

pub fn b(row: &QueryResult) -> i64 {
    cell_json(row, \"c\").as_i64().unwrap_or(0)
}
";
        assert!(
            try_get_folds(far_apart).is_empty(),
            "折叠与 `try_get` 分处两个函数体时不得配对（区间被花括号截断才是对的）：{far_apart}"
        );
        // ⑥b 反向：同一函数体内的折叠**必须**配对——否则"补上花括号边界"会把真缺陷也放出去。
        let same_body = "\
pub fn b(row: &QueryResult) -> i64 {
    row.try_get::<i64>(\"\", \"c\").unwrap_or(0)
}
";
        assert_eq!(
            try_get_folds(same_body).len(),
            1,
            "同一函数体内的折叠必须抓到：{same_body}"
        );
        // ⑦ 接线计数只认代码行：注释里的 rustdoc 链接 `[`raw_cell::cell_json`]` 不是消费点。
        // 这一条同时是两张表的方向判据——把 `code_wiring_count` 改回整文件 `matches` 计数，
        // ⑦a 立刻红（注释被算成接线 ⇒ "删掉真调用、留下两句注释"扫不出来）。
        let wiring = "\
//! 本文件的解码走 [`crate::common::raw_cell::cell_json`] 那一条通道。
pub fn f(row: &QueryResult) -> i64 {
    raw_cell::required_i64(row, \"id\").unwrap_or(0)
}
// 旧写法：raw_cell::cell_text(..)
";
        assert_eq!(
            code_wiring_count(wiring),
            1,
            "⑦a 注释行（`//!` / `//`）不得计入接线点数：只有函数体那一行是真消费"
        );
        assert!(
            wiring.contains("raw_cell::")
                && code_wiring_count(wiring) < wiring.matches("raw_cell::").count(),
            "⑦b 剔注释必须真的在承重：整文件计数比代码行计数大 ⇒ 两者不同集合，判据用的是后者"
        );
        assert_eq!(
            code_wiring_count("pub fn f() {}\n"),
            0,
            "⑦c 没有接线就是 0，不得凭空给数"
        );
        // ⑧ 跨 crate 采集面的活性尺读的是**清单正文**，所以它自己也要双向：
        //    只判"真实清单非空"的话，抽取器改成永远返回空集 ⇒ `face_modules == 0` 不成立、
        //    红在相等式上而不是红在"这条腿坏了"，人会把产品签成缺陷（⑨）。
        let synth = "\
// pub mod m99999999_000001_comment_only;
pub mod m20260101_000001_alpha;
pub mod m20260102_000002_beta;
pub use m20260101_000001_alpha::Migration;
mod tests;
";
        let got = declared_migration_paths(synth);
        assert_eq!(
            got,
            vec![
                "migration/src/migrations/m20260101_000001_alpha.rs".to_string(),
                "migration/src/migrations/m20260102_000002_beta.rs".to_string(),
            ],
            "⑧a 只认 `pub mod m…;` 声明行：注释、`pub use`、非 pub 的 `mod tests;` 一律不进清单"
        );
        assert!(
            declared_migration_paths("pub struct Migrator;\n").is_empty(),
            "⑧b 没有声明就是空集，不得凭空给数（空集会让相等式自己红，而不是被这条腿归因）"
        );
        // ⑧c 真实清单必须**非空**：这条是"相等式不会在两侧同时坏成 0==0"的前提。
        // 取的是粗下限（与 `seed_diff.py` 的 `MIN_ON_DISK_MIGRATIONS`、上面的 `files.len() > 300`
        // 同一口径），承重判据仍是上一条的相等式——下限只负责"抽取器整体坏了"这一型。
        assert!(
            declared_migration_paths(MIGRATION_MODS).len() > 100,
            "真实 `migrations/mod.rs` 只抽出 {} 条声明 ⇒ 清单形状变了或嵌入路径取错文件，\
             此时相等式两边可能同时是 0，跨 crate 采集根就失去了活性证明",
            declared_migration_paths(MIGRATION_MODS).len()
        );
        // ⑨ `migration_face_gaps` 的两条方向必须**各自**可证伪（它现在被两把锁共用，㉘）。
        //    关键在于"互相抵掉"那一型：面里多一枚没登记的、少一枚登记过的，**总数相等**，
        //    只判相等式就恒绿——那正是 ⑧ 注释里写的坏法，必须有一条用例真的把它钉住。
        let mod_line = "migration/src/migrations/mod.rs";
        let a = "migration/src/migrations/m20260101_000001_alpha.rs";
        let extra = "migration/src/migrations/m20991231_99999999_extra.rs";
        let one = |p: &str| -> String { p.to_string() };
        let gaps_of = |face: &[&str], declared: &[String]| migration_face_gaps(face, declared);
        assert!(
            gaps_of(&[mod_line, a], &[one(a)]).is_empty(),
            "⑨a 形状对上的面与清单不得报（否则每轮必红，结局是被放宽，⑯(c)）"
        );
        let only_count = gaps_of(&[mod_line, a, extra], &[one(a)]);
        assert_eq!(
            only_count.len(),
            1,
            "⑨b 面多于清单 ⇒ 只该报相等式，实测 {only_count:?}"
        );
        assert!(
            only_count[0].contains("两边不同数"),
            "⑨b 的文案必须能归因到相等式这一支，实测 {:?}",
            only_count[0]
        );
        let only_name = gaps_of(&[mod_line, extra], &[one(a)]);
        assert_eq!(
            only_name.len(),
            1,
            "⑨c 「多一枚没登记的 + 少一枚登记过的」总数相等 ⇒ 相等式放行，逐名必须抓住它，\
             实测 {only_name:?}"
        );
        assert!(
            only_name[0].contains("不在采集面里"),
            "⑨c 的文案必须归因到逐名这一支，实测 {:?}",
            only_name[0]
        );
        assert!(
            gaps_of(&[mod_line], &[]).is_empty(),
            "⑨d 清单抽取器坏成空集时，本函数**必须不报**（0 == 0 恒成立）——\
             这就是 ⑧c 那条「真实清单必须非空」独立存在的全部理由：把两条腿并成一条，\
             抽取器坏了就没人红"
        );
    }

    /// 欠账对账的六个方向必须**各自**能被证伪（前言 ⑥：反脆弱腿要承重；⑨：报错要归因）。
    ///
    /// 每条用例只改一件事，并断言**抛出的结论只点名那一支**——只断"红/不红"的话，
    /// 任何一支被摘掉都可能被另一支碰巧满足（㉘ 的那次自曝：理由太短时被 `.why` 抢先抛出，
    /// 于是"方法表外"那条用例其实从没检验过 `.method`）。
    #[test]
    fn fold_debt_reconciliation_has_six_independent_directions() {
        let long_why = "缺省值只少显示一列，且 cell_json 那一侧已经留痕并计数，运维看得见。";
        let m = |rel: &str, count: usize| {
            (
                rel.to_string(),
                count,
                format!("{rel}:行 1〔.ok()〕示例位置"),
            )
        };
        let d = |rel: &'static str, count: usize, why: &'static str| FoldDebt {
            file: rel,
            count,
            why,
        };
        let surface =
            |rels: &[&str]| -> Vec<String> { rels.iter().map(|s| s.to_string()).collect() };
        let only = |problems: Vec<String>, key: &str| -> bool {
            problems.len() == 1 && problems[0].contains(key)
        };

        // ⓪ 干净基线：登记 = 实测 ⇒ 一条问题都不许有（否则"全都放行"也能过这组用例）
        let base_measured = vec![m("src/a.rs", 2)];
        let base_debts = [d("src/a.rs", 2, long_why)];
        let base_surface = surface(&["src/a.rs"]);
        assert!(
            fold_debt_problems(&base_measured, &base_debts, &base_surface).is_empty(),
            "登记与实测一致时必须干净放行——这是下面五支用例的对照组"
        );

        // ① 同一文件登记两次 ⇒ 只报"重复"这一支
        let dup = [d("src/a.rs", 2, long_why), d("src/a.rs", 2, long_why)];
        let got = fold_debt_problems(&base_measured, &dup, &base_surface);
        assert!(
            only(got.clone(), "登记了两次"),
            "① 重复登记必须点名『额度被静默放大』，实得 {got:?}"
        );
        // 与②合流时的方向也必须看清（同一条登记既重复又短理由 ⇒ 两支都要报）
        let dup_short = [d("src/a.rs", 2, "同上"), d("src/a.rs", 2, "同上")];
        let both = fold_debt_problems(&base_measured, &dup_short, &base_surface);
        assert_eq!(
            both.len(),
            3,
            "①+② 合流：重复 1 条 + 短理由 2 条，实得 {both:?}"
        );

        // ② 理由不自足（短 / 跨条目指代）⇒ 只报"不自足"，且文案必须带字符数
        let short = [d("src/a.rs", 2, "历史遗留")];
        let got = fold_debt_problems(&base_measured, &short, &base_surface);
        assert!(
            only(got.clone(), "理由不自足") && got[0].contains("（4 字符）"),
            "② 短理由必须点名，并把**实测**字符数打进入口（不数 `bytes()`，否则中文算成 3 倍），实得 {got:?}"
        );
        let cross_ref = [d("src/a.rs", 2, "同上，只是端点不同")];
        let got = fold_debt_problems(&base_measured, &cross_ref, &base_surface);
        assert!(
            only(got.clone(), "理由不自足"),
            "② 跨条目指代即使够长也必须报（条目集合一变就指向另一条理由），实得 {got:?}"
        );

        // ③ 实测里出现未登记的文件 ⇒ 报"未登记"并带位置
        let got = fold_debt_problems(
            &[m("src/a.rs", 2), m("src/new.rs", 1)],
            &base_debts,
            &base_surface,
        );
        assert!(
            only(got.clone(), "未登记") && got[0].contains("src/new.rs"),
            "③ 新文件必须点名到自己，实得 {got:?}"
        );

        // ④ 实测 > 登记 ⇒ 报"新增"；⑤ 实测 < 登记 ⇒ 报"已减少"。两支方向相反，
        // 把比较式写反（或写成 !=）就有一支结构上打不中——所以两支各一条且互不顶班。
        let got = fold_debt_problems(&[m("src/a.rs", 3)], &base_debts, &base_surface);
        assert!(
            only(got.clone(), "**新增**"),
            "④ 超额度必须报『新增』，实得 {got:?}"
        );
        let got = fold_debt_problems(&[m("src/a.rs", 1)], &base_debts, &base_surface);
        assert!(
            only(got.clone(), "已减少"),
            "⑤ 欠账变小必须要求同批改小登记，实得 {got:?}"
        );

        // ⑥ 登记了而实测没有 ⇒ 文案必须按"文件是否仍在采集面"分岔（两种成因的动作相反）
        let got = fold_debt_problems(&[], &base_debts, &base_surface);
        assert!(
            only(got.clone(), "撤销这条登记"),
            "⑥ 文件仍在采集面 ⇒ 是真清偿，必须要求撤销，实得 {got:?}"
        );
        let got = fold_debt_problems(&[], &base_debts, &surface(&["src/other.rs"]));
        assert!(
            only(got.clone(), "不在采集面"),
            "⑥ 文件不在采集面 ⇒ 是改名/搬走，不得把人支使去撤销一条还没还的账，实得 {got:?}"
        );

        // ⑦ 采集面自证：真实树清零之后，扫描器仍必须能在夹具上抓到三支（活体正控）。
        // 这条断言住在 `raw_sql_decoding_must_not_fold_errors` 里，这里只钉住它的判据本身
        // ——把掩码或语句边界改坏时，夹具文本必须**照样**给出 3 处，而不是 0 处。
        let control: String = FOLD_FIXTURES.iter().map(|(_, code)| *code).collect();
        assert_eq!(
            try_get_folds(&control).len(),
            FOLD_FIXTURES.len(),
            "拼接后的夹具集合必须逐支都还在刀口下（少一支就是配对逻辑坏了）"
        );
    }

    /// 消费者集合对账（①c 那条腿）的**四个方向**与**接线**。
    ///
    /// 立项理由与 `fold_debt_reconciliation_has_six_independent_directions` 同一条：这条腿
    /// 只在"有新增消费者"的那一刻红（本批实测抓到 `src/handler/health.rs`——它唯一一处
    /// `raw_cell::` 是 `render_prometheus()`，即整条通道可观测性的出口），其余每一轮它都绿，
    /// 于是"把它摘掉"这件事在真树上**不产生红**（⑮：写了没接线=没写；这里更进一步，
    /// 接线本身也要被钉）。
    #[test]
    fn consumer_face_reconciliation_is_wired_and_falsifiable() {
        let (a, b, c) = ("src/a.rs", "src/b.rs", "src/c.rs");
        // ① 同集合 ⇒ 一条问题都不产（正控：放行必须是"取到数且相等"，不是"取不到数"）
        assert!(
            consumer_face_problems(&[a, b], &[a, b]).is_empty(),
            "集合相等必须放行，否则这条判据每轮必红、结局是被放宽（⑯(c)）"
        );
        // ② 实测多出一个消费者 ⇒ 只报"未登记"，且点名到文件
        let got = consumer_face_problems(&[a, b, c], &[a, b]);
        assert_eq!(got.len(), 1, "② 必须恰产一条，实得 {got:?}");
        assert!(
            got[0].contains("未登记** [\"src/c.rs\"]") && got[0].contains("不再消费** []"),
            "② 方向必须写清是『该登记』而不是『该撤条』，动作相反（⑨），实得 {:?}",
            got[0]
        );
        // ③ 登记了而实测不再消费 ⇒ 只报"不再消费"（与②相反方向，两支互不顶班）
        let got = consumer_face_problems(&[a], &[a, b]);
        assert_eq!(got.len(), 1, "③ 必须恰产一条，实得 {got:?}");
        assert!(
            got[0].contains("未登记** []") && got[0].contains("不再消费** [\"src/b.rs\"]"),
            "③ 文件不再引用通道时必须要求撤条，留一条指向不存在的承诺会让下一批照着改库，实得 {:?}",
            got[0]
        );
        // ④ 两个方向同时成立 ⇒ 两支都点名，不得在"集合不等"这一句话里互相抵消
        let got = consumer_face_problems(&[a, c], &[a, b]);
        assert_eq!(got.len(), 1, "④ 一次对账只产一条汇总（两个方向同属一件事）");
        assert!(
            got[0].contains("未登记** [\"src/c.rs\"]")
                && got[0].contains("不再消费** [\"src/b.rs\"]"),
            "④ 双向必须同时可见，实得 {:?}",
            got[0]
        );
        // ⑤ 输入里的重复条目不参与差集（否则"登记表面抄重一行"会被报成一条真缺口）
        assert!(
            consumer_face_problems(&[a, a, b], &[a, b, b]).is_empty(),
            "集合语义：重复行不得造出差集"
        );
        // ⑥ 接线反查：真判据的函数体内必须真的调用这条纯函数。
        // 作用域刻意收窄到那一个函数体（㉔②：本文件里 `consumer_face_problems(` 这个字面串
        // 还写在上面这些断言的**隔壁函数**里，按全文 `contains` 会匹配到自己而恒绿）。
        // needle 取"整条表达式"而不是"函数名"：`let gaps = 算出来; drop(gaps)` 这种
        // 算了却不交进结论的写法，按函数名匹配照样绿（⑮ 的第二断面）。
        let text = include_str!("api_contract_guard.rs");
        let body = prod_scan::fn_body(text, "fn raw_sql_decoding_must_not_fold_errors()")
            .expect("取不到那条判据的函数体 ⇒ 它被改名或整段删除，这条对账腿已经没人接线");
        assert!(
            body.contains(concat!(
                "problems.extend(consumer_face_problems(",
                "&consumers, &registered));"
            )),
            "消费者对账的结果必须被交进结论（纯函数有牙但没人咬 = 没接线，⑮）"
        );
    }

    /// 逐行遮蔽**行注释**（等长折白）：刀口只能落在代码上，注释里的 SQL 形状不得决定判据（⑬）。
    ///
    /// 本面里 `information_schema.columns` 与 `current_schema()` 都同时出现在真字面量
    /// **和**我新写的文档注释里 —— 不遮蔽注释，判据就会把一段解释读成一个探测。
    /// 两条刻意的取向：
    /// - **不**遮蔽以 `*` 开头的行：实测本仓 39 行代码（`*guard = Some(v)` 这类解引用赋值）
    ///   以它开头，而没有任何块注释续行写着这些标记 —— 遮蔽它们等于把生产码剔出采集面，
    ///   方向必须是"宁可多算生产码"（㉔/b84 派生排除口径）。
    /// - 行尾注释**不**遮蔽（方向取"多报"）：把 SQL 写进行尾注释会被报成缺谓词，
    ///   红得看得见、可归因；反过来若把它遮蔽掉，"这个谓词到底有没有发出去"就静默失踪了。
    fn code_only_view(text: &str) -> String {
        text.split_inclusive('\n')
            .map(|line| {
                if line.trim_start().starts_with("//") {
                    let keep = line.len() - line.trim_end_matches(['\r', '\n']).len();
                    let mut out = " ".repeat(line.len() - keep);
                    out.push_str(&line[line.len() - keep..]);
                    out
                } else {
                    line.to_string()
                }
            })
            .collect()
    }

    /// 取 `at` 所在的**字符串字面量**片段（按未转义的 `"` 定界）。
    ///
    /// 判"这一段 SQL 里有没有那个谓词"必须按字面量取：按整文件取会让一个文件里
    /// 「PG 那支补了、MySQL 那支没补」的形状照常绿（66(c) 在作用域面上的同一件事）。
    fn enclosing_string_literal(text: &str, at: usize) -> Option<&str> {
        let before = text[..at].rfind('"')?;
        let bytes = text.as_bytes();
        let mut i = before + 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return Some(&text[before + 1..i]);
            }
            i += 1;
        }
        None
    }

    /// 列存在性探测的**方言谓词**判据（采集面只有迁移模块，见本体锁 ①）。
    ///
    /// 三条各自挡一种坏法，且**互不顶班**：
    /// ④a SQLite 的 `pragma_table_info(…) WHERE name = '…'` 是**大小写敏感**比较，而列名比的是
    ///    标识符 —— 仓内另外几份探测走 `eq_ignore_ascii_case`，同一个规则两个严格度就是 ㉘
    ///    立过的那件事。大小写不同的存量列会被读成"不存在"，紧接着的 ALTER 撞 duplicate column。
    /// ④b `information_schema.columns` 是**全库所有 schema** 的清单：PG 支不带 schema 谓词时，
    ///    别处（同库另一 schema、测试临时 schema）的同名同列会把"缺列"读成"有列"，
    ///    补列被**静默跳过** —— 探测成功、无错误、结构永远缺那一列。
    /// ④c 四份 `has_column` 把谓词放进 `{schema}` 插值（`format!` 模板里根本没有
    ///    `table_schema` 字面量，㉘"字符串形状锁看不见 format! 模板"），所以 ④b 放行它，
    ///    但**该文件必须同时给出两个方言值** —— 否则"把两分支改成只剩 MySQL 那一支"
    ///    这种退化在字面量上完全看不见。
    fn column_probe_gaps(rel: &str, view: &str) -> Vec<String> {
        let mut gaps = Vec::new();
        let sqlite_marker = concat!("pragma", "_table_info(");
        let cols_marker = concat!("information_schema.", "columns");
        for (marker, kind) in [(sqlite_marker, "SQLite"), (cols_marker, "PG/MySQL")] {
            let mut from = 0usize;
            while let Some(rel_at) = view[from..].find(marker) {
                let at = from + rel_at;
                from = at + marker.len();
                let Some(lit) = enclosing_string_literal(view, at) else {
                    gaps.push(format!(
                        "{rel} 的 {kind} 探测标记 {marker} 落在取不出边界的字符串之外 ⇒ 判据的输入形状坏了，\
                         不得据此判任何结论"
                    ));
                    continue;
                };
                let squeezed = nospace(lit);
                if kind == "SQLite" {
                    // 表值函数形态才有 WHERE 过滤；`PRAGMA table_info(…)`（带空格那形）返回全部列、
                    // 在 Rust 侧按 name 过滤，不走这一支。
                    if squeezed.contains("WHERE") && !squeezed.contains("lower(name)") {
                        gaps.push(format!(
                            "{rel} 的 SQLite 列探测按**大小写敏感**比较列名（实测片段：{squeezed}）\
                             ⇒ 与仓内 `eq_ignore_ascii_case` 那几份口径相反，存量库里大小写不同的\
                             同名列会被读成「不存在」，紧接着发的是改 schema 的 ALTER"
                        ));
                    }
                    continue;
                }
                let qualified = squeezed.contains("table_schema") || squeezed.contains("{schema}");
                if !qualified {
                    gaps.push(format!(
                        "{rel} 的 {kind} 列探测缺 schema 谓词（实测片段：{squeezed}）\
                         ⇒ `information_schema.columns` 是全库所有 schema 的清单，别处同名同列会把\
                         「缺列」读成「有列」，补列被静默跳过且没有任何错误可归因"
                    ));
                } else if squeezed.contains("{schema}") {
                    // 谓词住在插值里 ⇒ 只能判"两个方言值是否都还在册"
                    if !view.contains("current_schema()") || !view.contains("DATABASE()") {
                        gaps.push(format!(
                            "{rel} 用 `{{schema}}` 插值补 schema 谓词，但文件里取不到\
                             `current_schema()` 与 `DATABASE()` 两个方言值 ⇒ 两分支塌成一支时，\
                             另一方言的探测静默失去限定"
                        ));
                    }
                }
            }
        }
        gaps
    }

    /// 迁移文件「探测型 DDL」的静态判据（**本体与合成夹具共用一份实现**，㉘）。
    ///
    /// 两个方向，各自挡一种坏法：
    /// ① 私有副本复活 ⇒ 报。`_000004` / `_000005` 各带过一份逐字相同的 drop/create 副本，
    ///    两份实现必漂（本批把 drop 侧的折叠改掉时，正因为有两份才漏了一份）。
    /// ② 写了计数探测 SQL 却零处消费共享解码器 ⇒ 报。折叠锁判的是**形态**
    ///    （`try_get … .unwrap_or(..)`），这一条判的是**配对关系**：有人把折叠改写成
    ///    `match … { _ => 0 }` 或 `let n = row.map(..).unwrap_or(0)`（不带 `try_get`）
    ///    就躲过了形态锁，而"读不出来"照样被签成"这一列/这个索引不存在"。
    /// ③ 列存在性探测的方言谓词形状（④a/④b/④c，见 [`column_probe_gaps`]）。
    ///
    /// SQL 字面量只在**未掩码**的文本里可见（掩码会把字符串折白，b150 §12.7），
    /// 代码形状只读**掩码**后的文本（注释里的 rustdoc 链接不是消费点，⑦）——两种输入
    /// 各有归属，混用其中一种就有一支静默失效。列探测那一支还要第三种输入：
    /// 注释遮蔽后的视图（⑬：注释里写的 SQL 形状不得决定刀口）。
    fn probe_ddl_gaps(rel: &str, code: &str, masked: &str) -> Vec<String> {
        let mut gaps = Vec::new();
        // 反向 needle 一律拼接：完整字面串写进本文件会被"扫描生产码视图"的自己命中（㉔②）
        for (name, needle) in [
            (
                "drop_index_idempotent",
                concat!("async fn drop", "_index_idempotent"),
            ),
            (
                "create_unique_index_tolerant",
                concat!("async fn create", "_unique_index_tolerant"),
            ),
        ] {
            if masked.contains(needle) {
                gaps.push(format!(
                    "{rel} 里复活了 {name} 的私有副本 ⇒ 唯一出口之外有了第二份实现"
                ));
            }
        }
        if code.contains(concat!("COUNT(", "*) AS"))
            && masked.matches(concat!("crate::", "probe_count(")).count() == 0
        {
            gaps.push(format!(
                "{rel} 有计数探测 SQL（`COUNT(*) AS …`）却零处 `crate::probe_count(` 消费 \
                 ⇒ 「读不出来」正在被折成一个数，而它紧接着发的是改 schema 的语句"
            ));
        }
        // ③ 列探测的方言谓词形状：输入取**注释遮蔽**后的视图（⑬），字面量本身要原文可见。
        gaps.extend(column_probe_gaps(rel, &code_only_view(code)));
        gaps
    }

    /// 去空白比 token 序列：`cargo fmt` 的折行不得决定判据（⑰ / b128 `anchor_form`）。
    fn nospace(text: &str) -> String {
        text.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// `probe_count` 的**类型面**判据（抽成纯函数，喂去空白后的 lib 文本）。
    ///
    /// 为什么这一支不走盘上变异：把真签名从 `Result<i64, DbErr>` 改开，调用点那句 `?`
    /// 当场编译失败 —— 主 crate 的测试根本跑不起来（依赖 crate 先编译），"红"就分不清是
    /// 判据的牙还是编译器的牙。判类型只能判形状，所以两侧都交合成夹具（⑥⑬）。
    fn probe_count_signature_gap(squeezed_lib: &str) -> Option<String> {
        let Some(at) = squeezed_lib.find(concat!("fn", "probe_count(")) else {
            return Some(
                "取不到 `probe_count` 的签名 ⇒ 共享解码器被改名或删除，迁移侧的探测又回到各写各的"
                    .to_string(),
            );
        };
        let sig = match squeezed_lib[at..].find('{') {
            Some(rel) => &squeezed_lib[at..at + rel],
            None => &squeezed_lib[at..],
        };
        if sig.contains(concat!("->Result<i64,", "DbErr>")) {
            return None;
        }
        Some(format!(
            "`probe_count` 的返回类型不是 `Result<i64, DbErr>`（实测签名片段：{sig}）\
             ⇒ 「读不出来」重新变成一个可以传下去的值"
        ))
    }

    /// 迁移 crate 的探测型 DDL 必须单源、探测失败不得折成默认值（b155 项 3）。
    ///
    /// 三条腿互相顶不了：消费面（谁在用共享实现）、定义面（共享实现自己有没有退化）、
    /// 夹具面（前两支在合成坏形状上必须报、在合成合规形状上必须不报）。
    #[test]
    fn migration_probe_ddl_is_single_source_and_not_folded() {
        let mut problems: Vec<String> = Vec::new();
        let cfg = scan_cfg(SELF_EXCLUDE, FOLD_SCAN_ROOTS);
        let all = prod_scan::prod_files(&cfg);

        // ① 私有副本反查的面 = **全部迁移模块**，不是"写了计数 SQL 的那几个文件"。
        //    原私有副本住在 `_000004` **和** `_000005`，而 `_000005` 里没有 `COUNT(*) AS`
        //    ——按计数面取面，那一份在结构上永远抓不到（本批规划盘上变异时才发现；
        //    ㉓/⑬：新判据的采集面永远要先假设有洞）。计数配对那一支自带 `COUNT(` 前提，
        //    扩面只会多抓、不会误报。
        let ddl_face: Vec<(String, String)> = all
            .iter()
            .filter(|f| f.rel.starts_with("migration/src/migrations/"))
            .map(|f| (f.rel.clone(), f.text()))
            .collect();
        //    面自己还得先证明"这根生效了"——关系而不是数字（⑧/⑬），与折叠判据共用同一份实现。
        let face_rels: Vec<&str> = ddl_face.iter().map(|(rel, _)| rel.as_str()).collect();
        let declared = declared_migration_paths(MIGRATION_MODS);
        let face_gaps = migration_face_gaps(&face_rels, &declared);
        assert!(
            face_gaps.is_empty(),
            "迁移探测 DDL 判据的采集面坏了 ⇒ 本轮不作数：{}",
            face_gaps.join(" ")
        );
        //    计数探测文件（配对腿的面）**由事实派生**，不手抄清单；空面 ⇒ 判据空转（⑥）。
        let probe_face: Vec<&(String, String)> = ddl_face
            .iter()
            .filter(|(_, code)| code.contains(concat!("COUNT(", "*) AS")))
            .collect();
        assert!(
            !probe_face.is_empty(),
            "迁移侧没有任何「计数探测」文件进面 ⇒ 探测 SQL 的写法换了形状，这条配对判据已经空转，\
             此时「迁移侧单源」不得被读成结论"
        );
        for (rel, code) in &ddl_face {
            let masked = prod_scan::masked_body_source(code);
            problems.extend(probe_ddl_gaps(rel, code, &masked));
        }

        // ② 两个唯一出口的**逐文件计数**消费（66(c)：文件里"提过一句"证明不了每个入口都接了它；
        //    78(c)②：needle 必须带前导点，否则函数定义那一行自己就把计数顶住）。
        //    下限取 2 = up() 与 down() 各一处；将来加新表只会多不会少，所以方向是 `>=`。
        for (rel, want_drop, want_create) in MIGRATION_DDL_CONSUMERS {
            let code = prod_src(rel);
            assert!(
                !code.is_empty(),
                "迁移消费者文件 {rel} 读不到生产码视图 ⇒ 采集面坏了，不得据此判任何结论"
            );
            let masked = prod_scan::masked_body_source(&code);
            for (name, needle, want) in [
                (
                    "删除侧唯一出口",
                    concat!("crate::", "drop_index_idempotent("),
                    *want_drop,
                ),
                (
                    "建索引侧唯一出口",
                    concat!("crate::", "create_unique_index_tolerant("),
                    *want_create,
                ),
            ] {
                let got = masked.matches(needle).count();
                if got < want {
                    problems.push(format!(
                        "{rel} 的{name}调用点实测 {got} 处，承诺至少 {want} 处 \
                         ⇒ 有入口退回私有写法（up/down 两侧必须同时走同一条通道）"
                    ));
                }
            }
        }

        // ③ 定义面：共享实现自己不得退化。
        let lib_text = prod_src("migration/src/lib.rs");
        assert!(
            !lib_text.is_empty(),
            "migration/src/lib.rs 读不到生产码视图 ⇒ 采集面坏了，本条结论不作数"
        );
        //   ③a drop 侧必须"探测 → 只发该发的语句"，且探测失败上抛（③b 的 R-11 反例是吞文案）
        let drop_body = prod_scan::fn_body(&lib_text, "fn drop_index_idempotent").expect(
            "取不到 `drop_index_idempotent` 的函数体 ⇒ 它被改名或整段删除，这条腿已经没人接线",
        );
        let drop_masked = prod_scan::masked_body_source(&drop_body);
        let drop_squeezed = nospace(&drop_masked);
        assert!(
            drop_squeezed.contains(&nospace(concat!(
                "index_exists(",
                "conn, backend, table, index).await?"
            ))),
            "`drop_index_idempotent` 的函数体必须把探测结果用 `?` 交出去（上抛），\
             实测文本里没有这条表达式 ⇒ 探测失败正在被折成「索引不存在」而跳过删除"
        );
        for fold in [concat!("unwrap", "_or"), concat!(".ok(", ")")] {
            assert!(
                !drop_squeezed.contains(fold),
                "`drop_index_idempotent` 的函数体里出现了折叠形态 {fold} ⇒ 故障被折成默认值（b155 项 3 立案形状）"
            );
        }
        //   ③b 探测计划必须是纯函数分派，`IF EXISTS` 只发给自带该从句的方言。
        //       SQL 字面量住在字符串里 ⇒ 这一支读**原文**（掩码会把字符串折白，b150 §12.7）。
        let plan_body = prod_scan::fn_body(&lib_text, "fn drop_index_plan").expect(
            "取不到 `drop_index_plan` 的函数体 ⇒ 方言分派被搬回 async 体里，纯函数腿没人测了（㉓）",
        );
        let plan_squeezed = nospace(&plan_body);
        assert!(
            plan_squeezed.contains(&nospace(concat!("DROP INDEX IF EXISTS", " {index}"))),
            "`drop_index_plan` 的幂等支必须仍产出 `DROP INDEX IF EXISTS <索引名>`（不带表名）"
        );
        assert!(
            plan_squeezed.contains(&nospace(concat!("DROP INDEX {index} ON", " {table}"))),
            "`drop_index_plan` 的探测支必须仍产出 `DROP INDEX <索引名> ON <表>`（MySQL 需要表名）"
        );
        //   ③c `probe_count` 的返回类型必须是 Result——"取不到"在类型层就不可能被读成一个数
        if let Some(gap) = probe_count_signature_gap(&nospace(&lib_text)) {
            panic!("{gap}");
        }

        assert!(
            problems.is_empty(),
            "迁移侧探测型 DDL 破了单源/上抛约定（{} 条问题）：\n{}",
            problems.len(),
            problems.join("\n")
        );

        // ④ 夹具面：①②两支必须在合成坏形状上报、在合成合规形状上不报。
        //    少了"必须不报"这一支，`probe_ddl_gaps` 退化成恒报也能过（⑥）。
        let bad_sql = "let row = conn.query_one_raw(Statement::from_string(b, \
                       \"SELECT COUNT(*) AS n FROM t\".into())).await?;\n";
        let synth_bad = format!(
            "{bad_sql}async fn drop_index_idempotent<C>(conn: &C) {{}}\n\
             async fn create_unique_index_tolerant<C>(conn: &C) {{}}\n"
        );
        let synth_bad_masked = prod_scan::masked_body_source(&synth_bad);
        let bad_gaps = probe_ddl_gaps("synth/bad.rs", &synth_bad, &synth_bad_masked);
        assert_eq!(
            bad_gaps.len(),
            3,
            "合成坏形状必须三条全报（两份私有副本 + 一条无消费），实测 {bad_gaps:?}"
        );
        let synth_ok = format!(
            "{bad_sql}let exists = crate::probe_count(row, \"n\")? > 0;\n\
             crate::drop_index_idempotent(conn, table, index).await?;\n"
        );
        let synth_ok_masked = prod_scan::masked_body_source(&synth_ok);
        assert!(
            probe_ddl_gaps("synth/ok.rs", &synth_ok, &synth_ok_masked).is_empty(),
            "合规形状不得被报（否则这一支每轮必红，结局是被放宽，⑯(c)）"
        );
        // ④c 列探测方言谓词的三对双向（⑥：每条"必须报"都要有一条"必须不报"的姊妹，
        //      否则判据退化成恒报也能过）：
        //      大小写敏感 / 缺 schema 谓词 / 插值塌成一支 —— 各自只报自己那一条。
        let probe = |sql: &str, extra: &str| {
            let code = format!(
                "let s = format!(\"{sql}\");\n{extra}let _ = crate::probe_count(row, \"n\")?;\n"
            );
            let masked = prod_scan::masked_body_source(&code);
            probe_ddl_gaps("synth/probe.rs", &code, &masked)
        };
        //   必须报 ①：SQLite 大小写敏感
        let g1 = probe(
            "SELECT COUNT(*) AS n FROM pragma_table_info('{table}') WHERE name = '{column}'",
            "",
        );
        assert_eq!(
            g1.len(),
            1,
            "大小写敏感的 SQLite 探测必须被点名，实测 {g1:?}"
        );
        assert!(
            g1[0].contains("eq_ignore_ascii_case"),
            "文案必须说出它与哪一份口径相反（⑨：照着提示做的人得知道对齐到哪儿）"
        );
        //   必须报 ②：PG 支缺 schema 谓词
        let g2 = probe(
            "SELECT COUNT(*) AS n FROM information_schema.columns WHERE table_name = '{table}'",
            "let _ = \"table_schema = DATABASE()\";\n",
        );
        assert_eq!(g2.len(), 1, "缺 schema 谓词的列探测必须被点名，实测 {g2:?}");
        assert!(
            g2[0].contains("schema"),
            "文案必须点名坏的是 schema 限定，实测 {}",
            g2[0]
        );
        //   必须报 ③：`{schema}` 插值 + 两方言值只剩一支（④c 的牙）
        let g3 = probe(
            "SELECT 1 FROM information_schema.columns WHERE table_name='{table}' AND {schema}",
            "let schema = \"table_schema=DATABASE()\";\n",
        );
        assert_eq!(g3.len(), 1, "插值谓词塌成一支必须被点名，实测 {g3:?}");
        assert!(
            g3[0].contains("current_schema"),
            "文案必须点名缺的是 PG 那一个方言值，实测 {}",
            g3[0]
        );
        //   必须不报：三种合规形状各一条（改后的真实形态）
        for (sql, extra) in [
            (
                "SELECT COUNT(*) AS n FROM pragma_table_info('{table}') \
                 WHERE lower(name) = lower('{column}'",
                "",
            ),
            (
                "SELECT COUNT(*) AS n FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = '{table}'",
                "",
            ),
            (
                "SELECT 1 FROM information_schema.columns WHERE table_name='{table}' AND {schema}",
                "let schema = if pg { \"table_schema=current_schema()\" } else { \
                 \"table_schema=DATABASE()\" };\n",
            ),
        ] {
            assert!(
                probe(sql, extra).is_empty(),
                "合规列探测不得被报（sql={sql}），否则每轮必红、结局是被放宽（⑯(c)）"
            );
        }
        //   必须不报：**注释里**写着坏形状（⑬：刀口只能落在代码上）。
        //   这一支是 `code_only_view` 的活体正控——摘掉注释遮蔽，它就红。
        let commented = "/// 旧写法是 `WHERE name = '{column}'`，PG 支曾缺 \
                        information_schema.columns 的 table_schema。\nfn f() {}\n";
        let commented_masked = prod_scan::masked_body_source(commented);
        assert!(
            probe_ddl_gaps("synth/comment.rs", commented, &commented_masked).is_empty(),
            "注释里提到的 SQL 形状不得进面（⑬：注释不得决定刀口）"
        );
        // ④b 类型面三支：折叠签名 / 改名 / 合规签名。**没有"必须不报"这一支，
        //      判据退化成恒报也能过**（⑥：反脆弱必须配正控）。
        assert!(
            probe_count_signature_gap("pubfnprobe_count(row:V,alias:&str)->i64{0}").is_some(),
            "把 `Result` 换成裸 `i64` 就是本批修掉的缺陷形状，必须被点名"
        );
        assert!(
            probe_count_signature_gap("pub fn other_thing() {}\n").is_some(),
            "共享解码器被改名 ⇒ 必须红，不得读成「没有这一条约束」"
        );
        assert!(
            probe_count_signature_gap(
                "pubfnprobe_count(row:Option<QueryResult>,alias:&str,)->Result<i64,DbErr>{x}"
            )
            .is_none(),
            "合规签名不得被报"
        );

        println!(
            "迁移探测 DDL 单源核对：迁移模块面 {} 个 / 计数探测文件 {} 个 / 出口承诺消费者 {} 个 / \
             三条腿（消费·定义·夹具）均在真实文本与合成夹具上各判一次",
            ddl_face.len(),
            probe_face.len(),
            MIGRATION_DDL_CONSUMERS.len()
        );

        // ⑤ 接线反查：三条纯函数的结论必须**真的交进结论**（⑮：算了却不咬 = 没接线）。
        //    锚点一律 `concat!` 拼 + 去空白比：**把作用域收窄到本判据的函数体还不够**——
        //    这些字面串就写在被扫的那段里（assert 自己那一行），按原文 `contains` 会匹配到
        //    断言自身而恒绿。本批第一次盘上变异（把消费点改成 `let _discarded = …`）实测
        //    **18 条全绿**，红的是这条纪律自己，不是产品（㉔② 在本仓的又一处复发）。
        let self_body = prod_scan::fn_body(
            include_str!("api_contract_guard.rs"),
            "fn migration_probe_ddl_is_single_source_and_not_folded()",
        )
        .expect("取不到本判据的函数体 ⇒ 它被改名或整段删除，这条接线腿已经没人钉住");
        let self_squeezed = nospace(&self_body);
        for (name, needle) in [
            (
                "真实文件上的 `probe_ddl_gaps` 结果交进 problems",
                concat!("problems.extend(probe_ddl_gaps(", "rel, code, &masked));"),
            ),
            (
                "采集面活性自证由本判据消费",
                concat!(
                    "let face_gaps = migration_face_gaps(",
                    "&face_rels, &declared);"
                ),
            ),
            (
                "类型面的结论取自 lib 文本",
                concat!(
                    "if let Some(gap) = probe_count_signature_gap(",
                    "&nospace(&lib_text))"
                ),
            ),
        ] {
            assert!(
                self_squeezed.contains(&nospace(needle)),
                "{name} 这条消费点不在本判据的函数体里 ⇒ 要么被摘掉，要么换了写法而锚点没跟；\
                 只喂合成夹具的判据管不到真码（⑬），注释里写「同源」不算（⑮）"
            );
        }
    }

    /// `information_schema` 查询把 schema **钉成字符串字面量**的反查（生产码全脸，b155 项 3）。
    ///
    /// 立案形状是 `gen_table` 的 PG 两支写死 `table_schema='public'`：本仓的库名由连接串给
    /// （MySQL 用 `DATABASE()`、PG 其余六处用 `current_schema()`，`ai::service` 还专门写了
    /// "不可省"），把应用装在非 `public` schema 的部署里，代码生成的「导入表 / 同步列」两条面
    /// 查出来恒为空 —— 功能存在、界面看不见、库里一条错误都没有。这正是 ㉘ 说的那件事：
    /// **同一条规则写几遍，就有几个严格度**，而最松的那一份决定了实际行为。
    ///
    /// 判据方向取"钉死字面量"而不是"必须有谓词"：报表数据集的临时视图探针
    /// （`report_dataset_service::probe_columns_via_temp_view`）**合法地不带** schema 谓词
    /// （TEMP 视图住在 `pg_temp`，加 `current_schema()` 反而查不到），按"必须有谓词"判它
    /// 就是给一个正确形状编一条豁免（⑯(c)）。
    ///
    /// 返回 `(缺口, 标记出现次数)`：次数交给调用方做采集面自证——
    /// 解析器坏了与"扫了且干净"在只返回缺口的形状下逐字节同形（⑥）。
    ///
    /// 作用域取**整文件**而不是"同一段字面量"：这是盘上量出来的，不是设计出来的。
    /// `gen_table` 的真实形状是 where 子句单独成一个 `&str`，再插进
    /// `"SELECT … FROM information_schema.tables WHERE {}"` —— 按字面量取就恰好放过本批立案
    /// 的那个缺陷（⑬：判据的采集面假设必须由第一次真跑证伪）。方向因此是"这个文件在查
    /// `information_schema`" AND "这个文件里有把 schema 钉成字面量的形状"。
    fn schema_pin_gaps(rel: &str, view: &str) -> (Vec<String>, usize) {
        // 反向 needle 拼接 + 去空白形态：完整字面串写进本文件会被"扫生产码视图"命中（㉔②），
        // 而去空白是因为 `cargo fmt` 折一行/加空格不得决定判据（⑰）。
        let marker = concat!("information_schema", ".");
        let pin = nospace(concat!("table_schema", "='"));
        let queried = view.matches(marker).count();
        if queried == 0 {
            return (Vec::new(), 0);
        }
        let squeezed = nospace(view);
        match squeezed.find(&pin) {
            Some(at) => {
                let end = (at + pin.len() + 48).min(squeezed.len());
                (
                    vec![format!(
                        "{rel} 在查 {marker}* 的同时把 schema 钉成了字符串字面量\
                         （实测片段：{}）⇒ 非默认 schema 的部署里这一面恒为空，而 MySQL 侧走的是 \
                         `DATABASE()`、PG 其余各处走 `current_schema()`：同一条规则两个严格度（㉘）。\
                         PG 请用 `current_schema()`",
                        &squeezed[at..end]
                    )],
                    queried,
                )
            }
            None => (Vec::new(), queried),
        }
    }

    /// 生产码里任何 `information_schema` 查询都不得把 schema 钉成字面量。
    ///
    /// 这一支为什么必须是形状锁而不是集成用例：测试环境的方言是 SQLite，PG 那两支
    /// **结构上跑不到**（78(c)③ 实测过同族：摘掉 MySQL 支的租户谓词，集成用例全绿，
    /// 只有形状锁点名），所以"改了 PG 支没人知道"这件事只能由文本形状承重。
    #[test]
    fn information_schema_queries_never_pin_a_schema_by_literal() {
        let cfg = scan_cfg(SELF_EXCLUDE, FOLD_SCAN_ROOTS);
        let all = prod_scan::prod_files(&cfg);
        //   采集面体量由工具自证（⑥：扫少了与"干净"同形）
        prod_scan::require_volume(&all, 300, 40_000, "information_schema schema 钉死反查");
        let mut problems: Vec<String> = Vec::new();
        let mut markers = 0usize;
        for f in &all {
            let (gaps, n) = schema_pin_gaps(&f.rel, &code_only_view(&f.text()));
            problems.extend(gaps);
            markers += n;
        }
        assert!(
            markers >= 10,
            "`information_schema.` 标记在生产码视图里只数到 {markers} 处 ⇒ 采集面或标记串坏了，\
             此时「无钉死」不得被读成结论（⑥：采不到东西不等于干净）"
        );
        assert!(
            problems.is_empty(),
            "生产码把 schema 钉成了字面量（{} 条）：\n{}",
            problems.len(),
            problems.join("\n")
        );

        //   夹具面：两支坏形状各配一条"必须报"，四支合规形状与一支注释形状"必须不报"
        //   （⑥：反脆弱必须配正控；只写"必须报"的判据，恒报也能过）。
        let run = |text: &str| schema_pin_gaps("synth.rs", &code_only_view(text));

        // 必须报 ①：**本批立案的真实形状** —— 标记与钉死分处两个字面量。
        //   这一支是"作用域取整文件"的活体正控：按字面量取作用域，它就恰好放过 `gen_table`。
        let split = concat!(
            "let where_clause = \"table_schema='public' AND table_type='BASE TABLE'\";\n",
            "let sql = format!(\"SELECT table_name FROM information_schema.tables \
             WHERE {}\", where_clause);",
        );
        let (split_gaps, split_markers) = run(split);
        assert_eq!(
            split_gaps.len(),
            1,
            "标记与钉死分处两个字面量必须照样被点名（这正是 gen_table 的形状），实测 {split_gaps:?}"
        );
        assert!(
            split_gaps[0].contains("current_schema"),
            "文案必须给出该换成什么（⑨：照着提示做的人得能直接动手）"
        );
        assert_eq!(
            split_markers, 1,
            "夹具的标记必须被数到（数不到 ⇒ 采集面或标记串坏了，此时「无钉死」不得读成结论）"
        );
        // 必须报 ②：钉死就写在查询串字面量内部（作用域收窄到字面量时只有这一支报得出）。
        let inline = "let s = \"SELECT column_name FROM information_schema.columns \
                      WHERE table_schema='public' AND table_name = $1\";";
        let (inline_gaps, inline_markers) = run(inline);
        assert_eq!(
            inline_gaps.len(),
            1,
            "字面量内部的钉死同样必须被点名，实测 {inline_gaps:?}"
        );
        assert_eq!(inline_markers, 1, "夹具 ② 的标记必须被数到");

        for ok in [
            "let s = \"SELECT 1 FROM information_schema.columns WHERE table_name=$1 \
             AND table_schema = current_schema()\";",
            "let s = \"SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() \
             AND table_name = ?\";",
            "let s = \"SELECT 1 FROM information_schema.tables WHERE {}\";",
            //  临时视图探针：合法地不带 schema 谓词（钉"必须有谓词"就会在这里长出一条豁免）
            "let s = \"SELECT column_name FROM information_schema.columns \
             WHERE table_name = '__rs_probe'\";",
            //  有钉死形状但**不查** `information_schema` ⇒ 与本判据无关（标记这条腿必须承重，
            //    否则任何拼表名的 SQL 都会被连坐）
            "let _ = \"table_schema='public'\";",
            //  注释里同时写着标记与钉死 ⇒ 不得进面（⑬：注释不得决定刀口；摘掉 `code_only_view`
            //    的遮蔽，这一支立刻红 —— 它是遮蔽腿的活体正控）
            "/// 旧写法是 `SELECT * FROM information_schema.tables WHERE table_schema='public'`，\n\
             /// 现已换成 current_schema()\nfn f() {}\n",
        ] {
            let (gaps, _) = run(ok);
            assert!(
                gaps.is_empty(),
                "合规形状不得被报（ok={ok}），否则每轮必红、结局是被放宽（⑯(c)）"
            );
        }
        println!(
            "information_schema schema 钉死反查：生产码面 {} 个文件 / 标记 {markers} 处 / 0 处把 schema 钉成字面量 \
             （PG 用 current_schema()、MySQL 用 DATABASE()、TEMP 视图探针刻意不带谓词）",
            all.len()
        );
    }

    // ==================== 判据 6：查询参数命名一致性（b425） ====================

    /// **协议强制**用 snake_case 的查询 DTO（RFC 6749 / 7636 / 7592 的字面参数名）。
    /// 这两个 DTO 必须留在白名单里——`client_id` / `redirect_uri` / `id_token_hint`
    /// 改名即不合规；同时白名单**自己也要做活性校验**，否则代码删了白名单照绿。
    const SPEC_SNAKE_QUERY_DTOS: &[(&str, &str)] = &[
        ("AuthorizeQuery", "client_id"),
        ("LogoutQuery", "id_token_hint"),
    ];

    /// 从 `pub struct` 位置向前取**紧邻的属性段**（只折以 `#[` 开头的行）。
    ///
    /// 找不到 `#[derive` 就返回空串：那说明前面不是属性块（可能是上一个结构体的字段），
    /// 直接拼 15 行会读到别人的 `rename_all` ⇒ 假绿。
    fn attrs_before(text: &str, struct_pos: usize) -> String {
        let head = &text[..struct_pos];
        let mut lines: Vec<&str> = head.lines().rev().take(15).collect();
        lines.reverse();
        let mut acc: Vec<&str> = Vec::new();
        let mut depth = 0i32;
        for l in lines.iter().rev() {
            let t = l.trim_start();
            if depth > 0 {
                acc.push(l);
                depth += t.matches('[').count() as i32 - t.matches(']').count() as i32;
                continue;
            }
            if t.starts_with("#[") {
                acc.push(l);
                depth += t.matches('[').count() as i32 - t.matches(']').count() as i32;
                continue;
            }
            if t.is_empty() || t.starts_with("//") || t.starts_with("///") {
                continue;
            }
            break;
        }
        acc.reverse();
        let joined = acc.join("\n");
        if joined.contains("#[derive") {
            joined
        } else {
            String::new()
        }
    }

    /// 查询 DTO 命名扫描（真实码与控制组合成码共用）
    fn snake_query_dtos(rel: &str, text: &str) -> Vec<(String, Vec<String>, String)> {
        let mut used: Vec<String> = Vec::new();
        for cap in regex_lite_find_all(text, "Query<") {
            let rest = &text[cap..];
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && name.chars().next().is_some_and(|c| c.is_uppercase()) {
                used.push(name);
            }
        }
        let mut out = Vec::new();
        for name in used {
            let needle = format!("pub struct {name}");
            let Some(pos) = text.find(&needle) else {
                continue;
            };
            let Some(open) = text[pos..].find('{').map(|i| pos + i) else {
                continue;
            };
            let Some(close) = text[open..].find('}').map(|i| open + i) else {
                continue;
            };
            let body = &text[open + 1..close];
            let mut fields: Vec<String> = Vec::new();
            for line in body.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("pub ")
                    && let Some(colon) = rest.find(':')
                {
                    let f = rest[..colon].trim().to_string();
                    if f.chars().all(|c| c.is_alphanumeric() || c == '_') && !f.is_empty() {
                        fields.push(f);
                    }
                }
            }
            let snake: Vec<String> = fields.into_iter().filter(|f| f.contains('_')).collect();
            if snake.is_empty() {
                continue;
            }
            let attrs = attrs_before(text, pos);
            out.push((format!("{rel}::{name}"), snake, attrs));
        }
        out
    }

    /// 极简“找所有出现位置”：只为取名用，不做正则（避免依赖正则的转义细节）
    fn regex_lite_find_all(text: &str, needle: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut from = 0usize;
        while let Some(i) = text[from..].find(needle) {
            let pos = from + i;
            out.push(pos + needle.len());
            from = pos + needle.len();
        }
        out
    }

    /// 形状锁：被 `Query<T>` 消费的 DTO 若含下划线字段，必须 `rename_all = "camelCase"`。
    ///
    /// ## 立案（真机 b425）
    ///
    /// `GET /monitor/log/tail?fileName=app.log.2026-11-30` ⇒ **400「请求参数解析失败」**，
    /// 而 `?file_name=…` ⇒ 200。axum 的 Query 拒绝**不点名缺哪个字段**，按平台约定
    /// （全仓 300+ 查询参数都是 camelCase）拼参数的人只能靠猜。同族还有
    /// `AnchorListQuery`（归档锚点）与 `ScimGroupQueryDto`（SCIM 组列表）。
    ///
    /// 现在三个 DTO 都是 `rename_all = "camelCase"` + 逐字段 `alias`（旧 snake_case 仍可用），
    /// 本锁防回潮：新写的查询 DTO 若只认 snake_case，前端/第三方按约定拼参数就是 400。
    /// 判定单行是否把**根因**格式进了 `internal(...)` 的文案参数。
    ///
    /// 只认两种形态（b351 的教训：inline 与 comma 要分别建判据）：
    /// - `{e}` / `{e:?}` 出现在字符串字面量内
    /// - `"…{}"` 紧跟 `, e)` / `, err)`
    ///
    /// 刻意**不**判 `internal(&e.to_string())`：那种形态没有"文案 + 根因"可分离，
    /// 抓它得先确定"这句话是不是给人看的"，属另一族（已在 b351 台账里按实登记）。
    fn internal_inlines_root_cause(line: &str) -> Option<String> {
        let at = line.find("internal(")?;
        let rest = &line[at..];
        let fmt_at = rest.find("&format!(")?;
        let body = &rest[fmt_at..];
        // 取第一个字符串字面量的内容（format! 的第一个实参）
        let q1 = body.find('"')?;
        let q2 = body[q1 + 1..].find('"')? + q1 + 1;
        let literal = &body[q1 + 1..q2];
        if literal.contains("{e}") || literal.contains("{e:?}") || literal.contains("{err}") {
            return Some("inline {e}".to_string());
        }
        if literal.contains("{}") {
            // 只有紧跟的实参确实是错误值才算违规
            let after = &body[q2 + 1..];
            let arg = after
                .trim_start_matches(|c: char| c == '"' || c == ',' || c.is_whitespace())
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if arg == "e" || arg == "err" {
                return Some("comma {}, e".to_string());
            }
        }
        None
    }

    #[test]
    fn query_dtos_use_camel_case_params() {
        use crate::common::prod_scan::{prod_files, require_volume};

        let files = prod_files(&Scan {
            exclude: SELF_EXCLUDE,
            ..Scan::default()
        });
        require_volume(&files, 300, 20_000, "查询参数命名一致性锁");

        let mut hits: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for f in &files {
            for (who, snake, attrs) in snake_query_dtos(&f.rel, &f.text()) {
                seen.push(who.clone());
                let is_spec = SPEC_SNAKE_QUERY_DTOS
                    .iter()
                    .any(|(n, _)| who.ends_with(&format!("::{n}")));
                if is_spec {
                    continue;
                }
                if !attrs.contains("rename_all = \"camelCase\"") {
                    hits.push(format!("{who}  下划线字段={snake:?}"));
                }
            }
        }
        let distinct: std::collections::BTreeSet<&String> = seen.iter().collect();
        assert!(
            distinct.len() >= 20,
            "采集面异常：含下划线字段的查询 DTO 去重后应远多于 20 个（实际 {}）: {seen:?}",
            distinct.len()
        );
        assert!(
            hits.is_empty(),
            "查询 DTO 必须 rename_all = \"camelCase\"（可加 alias 兼容旧名），\
             否则按平台约定拼参数的调用方只会拿到不点名字段的 400:\n{}",
            hits.join("\n")
        );

        // 白名单活性：协议强制的两个 DTO 必须仍在生产面、且仍带各自的规定字段
        let all: Vec<String> = files.iter().map(|f| f.text()).collect();
        for (name, field) in SPEC_SNAKE_QUERY_DTOS {
            let found = all.iter().any(|t| {
                t.contains(&format!("pub struct {name}")) && t.contains(&format!("pub {field}:"))
            });
            assert!(
                found,
                "白名单里的 {name}/{field} 已不存在——白名单必须随代码一起收敛，不得空转"
            );
        }

        // 合成双向：坏形状必须被抓、好形状不得误报
        let bad = "fn h() {}\n#[derive(Debug, serde::Deserialize)]\npub struct Q1 {\n    pub a_b: Option<u64>,\n}\nfn g(q: axum::extract::Query<Q1>) {}\n";
        let got = snake_query_dtos("synth.rs", bad);
        assert_eq!(got.len(), 1, "合成违规必须进采集面");
        assert!(
            !got[0].2.contains("rename_all"),
            "合成违规的属性段不得被误判成已重命名"
        );
        let good = "fn h() {}\n#[derive(Debug, serde::Deserialize)]\n#[serde(rename_all = \"camelCase\")]\npub struct Q2 {\n    pub a_b: Option<u64>,\n}\nfn g(q: axum::extract::Query<Q2>) {}\n";
        let got = snake_query_dtos("synth.rs", good);
        assert_eq!(got.len(), 1, "合规写法也必须进采集面（否则活性无从判定）");
        assert!(
            got[0].2.contains("rename_all = \"camelCase\""),
            "合规写法的属性段必须被取到，实际: {:?}",
            got[0].2
        );
    }

    /// 导出服务必须把列表的排序白名单一并带进全量查询（b485）。
    ///
    /// 立的案：`export_rules` / `export_changes` 的 DTO 都收 `orderByColumn/isAsc`，
    /// 页面也确实在发送；但导出服务固定 id DESC。用户按名称/表名排序后导出，
    /// 文件行序与屏幕不同且无任何提示——这是"同一件事在两处有两套严格度"（AGENTS 5）。
    fn fn_signature_name(sig: &str) -> Option<&str> {
        let pos = sig.find("fn ")? + 3;
        let rest = &sig[pos..];
        let name = rest
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("");
        (!name.is_empty()).then_some(name)
    }

    /// 导出函数直接解析排序白名单，或委托给同文件里已解析白名单的查询 helper，都算合规。
    ///
    /// b670：`sys_msg_service::export_send_logs` 与列表共用 `query_send_logs`
    ///（helper 内 `PageDomain::from + resolve_column`），导出函数体本身不再重复一遍解析。
    /// 判据守行为不变式“导出最终经过排序白名单”，不钉“必须把两行代码复制进每个导出函数”。
    fn export_query_services_without_sort(text: &str) -> Vec<String> {
        let items = fn_item_ranges(text);
        let sort_helpers: Vec<&str> = items
            .iter()
            .filter_map(|(start, end, sig)| {
                let body = &text[*start..*end];
                if body.contains("PageDomain::from(") && body.contains("resolve_column") {
                    fn_signature_name(sig)
                } else {
                    None
                }
            })
            .collect();
        let mut hits = Vec::new();
        for (start, end, sig) in &items {
            let Some(pos) = sig.find("export_") else {
                continue;
            };
            let name = sig[pos..]
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if !sig.contains("QueryDto") {
                continue;
            }
            let body = &text[*start..*end];
            let direct = body.contains("PageDomain::from(") && body.contains("resolve_column");
            // rustfmt 会把 `self\n    .query_send_logs(` 折行；按去空白表单判委托，
            // 否则“同一 helper、不同换行”就决定守卫红绿（b670 实测）。
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let delegates = sort_helpers.iter().any(|helper| {
                compact.contains(&format!("self.{helper}("))
                    || compact.contains(&format!("Self::{helper}("))
            });
            if !direct && !delegates {
                hits.push(name.to_string());
            }
        }
        hits
    }

    #[test]
    fn export_query_services_honour_sort_whitelist() {
        use crate::common::prod_scan::{prod_files, require_volume};

        let prod = prod_files(&scan_cfg(SELF_EXCLUDE, &["src/service"]));
        require_volume(&prod, 30, 10_000, "导出排序白名单锁");
        let files = to_rel_pairs(prod);

        let mut hits: Vec<String> = Vec::new();
        for (rel, text) in &files {
            for name in export_query_services_without_sort(text) {
                hits.push(format!("{rel}::{name}"));
            }
        }
        assert!(
            hits.is_empty(),
            "导出服务收下 QueryDto 后必须解析排序白名单（PageDomain::from + resolve_column），\
             否则导出固定 id DESC、与列表顺序不一致：\n  {}",
            hits.join("\n  ")
        );

        // 合成双向：缺排序必须被抓；带排序不得误报。
        let bad = "pub async fn export_bad(q: FooQueryDto) { repo.find_all_filtered(1).await; }";
        assert_eq!(
            export_query_services_without_sort(bad),
            vec!["export_bad"],
            "合成违规必须进判据（否则本锁恒绿）"
        );
        let good = "pub async fn export_good(q: FooQueryDto) { let page = PageDomain::from(&q); let _ = sort::resolve_column::<X>(p, C); repo.find_all_filtered(1, sort).await; }";
        assert!(
            export_query_services_without_sort(good).is_empty(),
            "合规导出不得被误伤"
        );

        // 委托同文件排序 helper：合规；委托不含白名单解析的 helper：仍须被抓。
        let delegated_good = "\
            async fn query_good(q: &FooQueryDto) { let page = PageDomain::from(q); let _ = sort::resolve_column::<X>(p, C); }\n\
            pub async fn export_good(&self, q: FooQueryDto) { let _ = self.query_good(&q).await; }\n";
        assert!(
            export_query_services_without_sort(delegated_good).is_empty(),
            "委托同文件已解析排序白名单的 helper 应视为合规"
        );
        let delegated_bad = "\
            async fn query_plain(q: &FooQueryDto) { let _ = q; }\n\
            pub async fn export_bad(&self, q: FooQueryDto) { let _ = self.query_plain(&q).await; }\n";
        assert_eq!(
            export_query_services_without_sort(delegated_bad),
            vec!["export_bad"],
            "委托不含排序白名单的 helper 必须仍被抓"
        );
        let same_name_but_not_helper = "\
            async fn query_with_sort(q: &FooQueryDto) { let page = PageDomain::from(q); let _ = sort::resolve_column::<X>(p, C); }\n\
            pub async fn export_bad(&self, q: FooQueryDto) { other.query_with_sort(&q).await; }\n";
        assert_eq!(
            export_query_services_without_sort(same_name_but_not_helper),
            vec!["export_bad"],
            "只有 self./Self:: 委托才可视为同服务 helper 复用"
        );
    }

    /// **500 响应体不得携带根因**（b351 立的口径，b437 补锁）。
    ///
    /// ## 立的案
    ///
    /// b351 把 `ServiceError::internal(&format!("…: {e}"))` 全族收敛成
    /// `internal("用户可读文案").with_source(e)`：**文案进响应、根因进 tracing**。
    /// 当时扫了 13 个文件 67 处，但**没有留下任何判据**——于是 b433/b434 新写的
    /// 回收站（28 处）与备份（4 处）原地把口径写了回去。ψ 后果是按方言分级的：
    ///
    /// ```text
    /// SQLite : 内部错误几乎不出现，缺陷不可见
    /// MySQL  : 1406/22001 的原文含列名、表名、截断值
    /// PG     : 22001 的原文含 relation/column 名与 SQL 片段
    /// ```
    ///
    /// 而 500 响应体是**任何已登录用户**都能看到的面（前端 toast 直接展示），
    /// 等于把库表结构广播给最不该看到它的那一方。
    ///
    /// ## 判据
    ///
    /// 生产码里 `internal(` 的**文案参数**不得把错误变量格式进去：
    /// - `internal(&format!("…{e}…"))`
    /// - `internal(&format!("…{}",    e))`
    ///
    /// 允许的形态（两条都要留，否则"带非错误插值的诊断上下文"会被逼成裸串）：
    /// - `internal("文案").with_source(e)` —— 首选
    /// - `internal(&format!("…{child_table}…")).with_source(e)` —— 上下文是**配置**不是根因
    ///
    /// 采集面 = 全部生产 `.rs`（体量下限自证），注释已剔除。
    #[test]
    fn internal_error_must_not_inline_root_cause() {
        use crate::common::prod_scan::{prod_files, require_volume};

        let files = prod_files(&Scan {
            exclude: SELF_EXCLUDE,
            ..Scan::default()
        });
        require_volume(&files, 300, 20_000, "500 响应体脱敏锁");

        let mut hits: Vec<String> = Vec::new();
        for f in &files {
            for (line_no, line) in f.text().lines().enumerate() {
                if let Some(reason) = internal_inlines_root_cause(line) {
                    hits.push(format!("{}:{}  {reason}", f.rel, line_no + 1));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "500 响应体不得携带根因（文案进响应、根因进 tracing，b351 口径）。\n\
             改法：`internal(\"用户可读文案\").with_source(e)`；\
             若文案里还有**非根因**插值（表名/探针名等诊断上下文）可以保留 format!，\
             但必须同时 `.with_source(e)`。\n命中：\n  {}",
            hits.join("\n  ")
        );

        // 合成双向：被禁形态必须被抓到、合规形态不得误伤
        assert_eq!(
            internal_inlines_root_cause(
                r#"x.map_err(|e| ServiceError::internal(&format!("查询失败: {e}")))?;"#
            ),
            Some("inline {e}".to_string()),
            "合成违规（inline {{e}}）必须被抓到，否则本锁恒绿"
        );
        assert_eq!(
            internal_inlines_root_cause(
                r#"x.map_err(|e| ServiceError::internal(&format!("写入失败: {}", e)))?;"#
            ),
            Some("comma {}, e".to_string()),
            "合成违规（comma 形态）必须被抓到——b351 的教训就是两种 format 形态要分别建判据"
        );
        assert_eq!(
            internal_inlines_root_cause(
                r#"x.map_err(|e| ServiceError::internal("查询失败").with_source(e))?;"#
            ),
            None,
            "合规写法不得被误伤"
        );
        assert_eq!(
            internal_inlines_root_cause(
                r#"x.map_err(|e| ServiceError::internal(&format!("清理 {child_table} 失败")).with_source(e))?;"#
            ),
            None,
            "上下文是配置（不是根因）的 format! 必须放行，否则逼着人把诊断信息删掉"
        );
    }
}
