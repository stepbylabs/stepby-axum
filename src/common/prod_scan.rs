//! 生产码扫描器（**仅测试构建存在**，`#[cfg(test)] mod prod_scan;`）。
//!
//! ## 为什么要有这一个文件
//!
//! 本仓的形状锁（garde 执行锁、i18n 键锁、fail-closed 锁、死面锁、出站指标锁、时间口径锁）
//! 都需要"把 `src/**/*.rs` 的生产码按行喂给判据"。批七十五立项时实测全仓有**六份各自复刻**
//! 的实现（`common/i18n.rs`、`common/datetime.rs`、`handler/api_contract_guard.rs`、
//! `handler/dead_face_guard.rs`、`handler/fail_closed_guard.rs`、
//! `handler/outbound_metrics_guard.rs`），而它们的语义**并不一致**：
//!
//! | 维度 | 不一致的地方 | 后果 |
//! |---|---|---|
//! | 是否截断 `#[cfg(test)]` | 有的截、有的刻意不截（死码抑制在测试里同样是掩盖） | 同一形态在两把锁里一边可见一边不可见 |
//! | 注释行 | 有的**置空保行号**、有的**直接剔除** | 剔除的那把上报行号与真实文件错位，下一次施工白跑 |
//! | 自豁免 | 各写各的文件名常量 | 漏写即"锁扫到自己→把自己豁免掉"，或反过来被自己的模式串误伤 |
//! | 体量下限 | 只有一份有（`>200`） | 其余五份在路径/目录改名后**静默扫到 0 文件**，锁变恒绿 |
//!
//! 最后一条是这批改造的真正动机：扫描器扫不到文件时不报错、判据循环空转、测试照样绿——
//! 这与批七十三轮 18"判据方向对、测量对象错"同族，属"看不见问题的那种绿"，
//! 比缺检查更危险。所以下面把四件事收进一处，并把**体量下限做成必选项**（`require_volume`）。
//!
//! ## 判据代码不动
//!
//! 本文件只负责"采集与归一"。各锁的判据（匹配什么形态、怎么裁决）留在原模块里，
//! 迁移只换采集管道——这样任何一把锁的行为变化都只能来自判据本身，不会来自采集面。

use std::borrow::Cow;
use std::path::{Path, PathBuf};

/// 注释行的处理方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comments {
    /// 注释行**置空但保留行号**（推荐；死面锁的"上报行号必须对得上真实文件"依赖它）。
    Blank,
    /// 注释行直接剔除（会让行号错位，仅保留给确实只关心内容序列的判据）。
    Drop,
    /// 剔除 `//`、`/* …` 与块注释续行 `* …`（时间口径锁的形态）。
    DropBlocks,
}

/// 一次扫描的采集口径。默认值即推荐口径。
#[derive(Debug, Clone, Copy)]
pub struct Scan<'a> {
    /// 是否在 `#[cfg(test)]` 处截断（true ⇒ 只看生产码）。
    pub strip_test_code: bool,
    /// 注释行处理方式。
    pub comments: Comments,
    /// 是否把 `src/integration_tests/**` 纳入扫描面。
    pub include_integration_tests: bool,
    /// 额外的豁免文件（相对路径，`/` 分隔）。各锁在这里填**自己**的文件名，
    /// 避免判据被自家源码里的模式串命中。
    pub exclude: &'a [&'a str],
    /// 采集根（相对 crate 根，`/` 分隔）。默认只有 `src`；
    /// 需要连隔壁 crate 一起扫的锁（如时间口径锁扫 `migration/src`）在这里加。
    /// **每个根都必须至少扫到一个 `.rs`**，否则直接 panic——空采集面不是通过。
    pub roots: &'a [&'a str],
}

impl Default for Scan<'_> {
    fn default() -> Self {
        Self {
            strip_test_code: true,
            comments: Comments::Blank,
            include_integration_tests: false,
            exclude: &[],
            roots: &["src"],
        }
    }
}

/// 一个被扫到的文件：相对路径（`/` 分隔）+ 已按口径归一的行集。
#[derive(Debug, Clone)]
pub struct ProdFile {
    pub rel: String,
    pub lines: Vec<String>,
}

impl ProdFile {
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    /// 有效行数（剔除空行）——用来给单文件体量下限做探针。
    pub fn nonempty_lines(&self) -> usize {
        self.lines.iter().filter(|l| !l.trim().is_empty()).count()
    }
}

/// 扫描器自身的文件**永远**不进扫描面：它必然含有"被禁形态"的示例串与判据字面量，
/// 让每把锁再去豁免一次就是六份清单等着漂移。
const SCANNER_SELF: &str = "src/common/prod_scan.rs";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        // 目录不存在 = 采集面塌了，绝不能静默返回空集（那正是"恒绿"的来源）
        panic!(
            "prod_scan: 目录不可读（采集面缺失，不是\"没有违规\"）: {}",
            dir.display()
        );
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// 递归收集一个目录下的 `.rs`（跳过 `target`）；目录不可读即 panic。
pub fn walk_rs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk(dir, &mut out);
    out.sort();
    out
}

/// 一个目录下的 `.rs` **相对路径**清单（供"只需要文件名、内容按需再读"的锁使用）。
///
/// 与 [`prod_files`] 同一套遍历与自豁免规则：两把锁如果一份用 `prod_files`、一份用自己
/// 写的遍历，目录改名时就会一个红一个绿。
pub fn rel_paths(dir_rel: &str) -> Vec<String> {
    let root = repo_root();
    let dir = root.join(dir_rel);
    let found = walk_rs(&dir);
    assert!(
        !found.is_empty(),
        "prod_scan: 目录 {dir_rel}（{}）下没读到 .rs ⇒ 采集面定位失效（不是通过）",
        dir.display()
    );
    found
        .iter()
        .filter_map(|p| {
            p.strip_prefix(&root)
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"))
        })
        .filter(|rel| rel != SCANNER_SELF)
        .collect()
}

/// 生产路由注册面的文件清单：`src/router/**` **加上**任何模块自带的 `router.rs`。
///
/// 立案（b137，原判据留在 `initialize/rate_limit.rs` 的 tests 里）：`/system/audit-change/*`
/// 注册在 `src/audit/router.rs`，只扫 `src/router/` 会让"档位 ⊆ 路由表"那把锁**凭空变红**；
/// 而按名字枚举补一个目录，又会把下一次迁移留给下一个人踩（前言 ⑬ 的同族）。
///
/// **b140 把它从限流锁的私有测试件提升为单源采集器**：限流档位与请求超时档位是同一类判据
/// （登记表必须与 router 逐字对账），两份实现必漂——漂的形态是"一把锁先红、另一把静默放行"。
pub fn router_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = walk_rs(&root.join("src"));
    files.retain(|p| {
        let rel = p
            .strip_prefix(&root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        rel.starts_with("src/router/") || rel.ends_with("/router.rs") || rel == "src/router.rs"
    });
    assert!(
        !files.is_empty(),
        "prod_scan: 没读到任何 router 源文件 ⇒ 路由采集面失效（不是\"路由为空\"）"
    );
    assert!(
        files.iter().any(|p| p.ends_with("audit/router.rs")),
        "采集面必须覆盖模块自带路由器 src/audit/router.rs（否则审计路由的档位/外带判据都看不见它）"
    );
    files
}

/// 读取全部路由注册文本（剔除注释行，避免注释里的示例路径骗过形状锁）。
pub fn router_registry() -> String {
    let mut files = router_files();
    files.sort();
    let mut out = String::new();
    for f in files {
        let src = std::fs::read_to_string(&f).unwrap_or_default();
        for line in src.lines() {
            if !line.trim_start().starts_with("//") {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// 把路由注册文本拆成 `(路径, 注册表达式)`。
///
/// 只做圆括号配对——`.route(...)` 的实参里没有字符串内的圆括号（路径模板只有 `{}`），
/// 因此不需要完整 tokenizer；配对失败（输入坏了）返回已解析部分，由调用方的体量下限兜住。
pub fn route_blocks(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(".route(") {
        let tail = &rest[pos + ".route(".len()..];
        let Some(q1) = tail.find('"') else { break };
        let Some(q2_rel) = tail[q1 + 1..].find('"') else {
            break;
        };
        let path = tail[q1 + 1..q1 + 1 + q2_rel].to_string();
        let mut depth = 1isize;
        let mut end = None;
        for (i, ch) in tail.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else { break };
        out.push((path, tail[..end].to_string()));
        rest = &tail[end..];
    }
    out
}

/// 把源码文本按 [`Scan`] 口径归一成行集（纯函数，便于控制组直接喂合成源码）。
pub fn normalize(text: &str, cfg: &Scan<'_>) -> Vec<String> {
    let body: std::borrow::Cow<'_, str> = if cfg.strip_test_code {
        cut_at_test_attr(text)
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    match cfg.comments {
        Comments::Blank => body
            .lines()
            .map(|l| {
                if l.trim_start().starts_with("//") {
                    String::new()
                } else {
                    l.to_string()
                }
            })
            .collect(),
        Comments::Drop => body
            .lines()
            .filter(|l| !is_line_comment(l))
            .map(str::to_string)
            .collect(),
        Comments::DropBlocks => body
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("//") || t.starts_with("/*") || t.starts_with('*'))
            })
            .map(str::to_string)
            .collect(),
    }
}

fn is_line_comment(l: &str) -> bool {
    l.trim_start().starts_with("//")
}

/// 找**代码里**的 `#[cfg(test)]` 并在此截断；注释行里的同名文字不是截断点。
///
/// 原来这里是一句 `text.find("#[cfg(test)]")`——在**整份原文**上找第一个字面量，
/// 于是一行模块文档 `//! …本文件 \`#[cfg(test)]\` 用例…` 就把整份生产代码从扫描器视野里删掉了。
/// b82 实测代价：`src/common/outbound_client.rs` 的 `build_with` 两处构造点变成 0 处，
/// 两把出站指标锁报的是"登记表条目已腐化"（指向完全错误的方向），
/// 而全仓 11 个文件在注释里写着这个字面量——`src/common/mod.rs` 的第 25 行注释
/// 让**每一把**用默认口径的锁只看得到它的 24 行，且历来如此、无人报错。
/// 这正是本文件自己立项的理由（第 13 行那张表："同一形态在两把锁里一边可见一边不可见"）。
///
/// # b481：由私有提升为**共享出口**，供各判据自己的"生产视图"剥离复用
///
/// 本函数在 b365 已经正确处理了 item 级 vs mod 级（item 级剥本体、其后生产码照常保留），
/// 但它一直是**私有**的——于是全仓另有 **9 处判据各自写了裸 `text.find("#[cfg(test)]")`**
/// （`ai/gate.rs:211`、`common/audit_tables.rs:1018`、`common/datetime.rs:983/1080`、
/// `handler/health_probes.rs:607/626/784`、`service/sys_tenant_service.rs:3466`、
/// `service/sys_user_service.rs:4325`）。
///
/// 实测这 9 处**今天都安全**（各自被扫的文件里首个 `#[cfg(test)]` 恰好都是 mod 级），
/// 但那是"碰巧没坏"而非"结构上不能坏"：只要有人在 `ai/handler.rs` 或
/// `sys_notice_read.rs` 中间加一个 **item 级** `#[cfg(test)]`（b362 在
/// `sys_msg_service.rs:129` 就这么做过一次），那两条判据会**静默切掉其后全部生产码**
/// ——而 AGENTS 明令"剥离 `#[cfg(test)]` 只钉裸标记会切掉 item 级标记之后的全部生产码"
/// 已经踩过两次（b368/b472）。
///
/// **本函数是那一族的唯一正确实现**（mod 级截断 / item 级剥本体 / 500 行失控保险）。
/// 新写判据需要"生产视图"时**必须**调它，不得再写裸 `find`。
/// 判据 `bare_cfg_test_stripping_is_not_used_in_judges` 钉住这一点（b481）。
pub fn cut_at_test_attr(text: &str) -> Cow<'_, str> {
    // 掩码视图（逐字节等长，换行保留）：剥 item 时花括号计数必须数的是**代码**，
    // 字符串语料（测试判据里大量 `"Client::builder("` 形态）不能造深度。
    let masked = masked_body_source(text);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut offsets = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for l in &lines {
        offsets.push(acc);
        acc += l.len();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let bare = line.trim_end_matches(['\n', '\r']);
        let t = bare.trim_start();
        let in_comment = t.starts_with("//") || t.starts_with("/*") || t.starts_with('*');
        if !in_comment && let Some(off) = bare.find("#[cfg(test)]") {
            // b365：截断点只认"**测试模块**的开始"；item 级标注（fn/use/static/…）**剥掉
            // item 本身**、其后的生产码照常保留——旧实现把首个 `#[cfg(test)]` 当文件级
            // 截断点，b362 在 sys_msg_service.rs:129 加函数级 cfg(test) 包装后，该行之后
            // 约 3400 行生产码（6 处 record_outbound、ChannelAddDto 定义）从生产视图
            // 静默删除，出站指标锁与 DTO 线上名锁双双假红（侥幸报警；落在无锁文件里
            // 就是采集面静默缩小、锁假绿）。全仓另有 18 处同类 item 级标注
            // （error.rs:17 的 use 曾让整份 ServiceError 只剩 16 行视图）。
            let attr_end = off + "#[cfg(test)]".len();
            let rest_of_line = bare[attr_end..].trim();
            if starts_with_mod_decl(rest_of_line) || lines[i + 1..].is_test_mod_ahead() {
                out.push_str(&text[offsets[i]..offsets[i] + off]);
                return Cow::Owned(out);
            }
            // item 级：剥掉属性行 + item 本体。本体终点：
            //  - fn ⇒ 花括号平衡归零（在掩码视图上数；`fn f() {}` 单行也覆盖）；
            //  - use/static/const/type ⇒ 含 `;` 的行为止（掩码视图，字符串里的分号不算）。
            //  同行形态 `#[cfg(test)] fn f() {}` / `#[cfg(test)] use x;` 同样覆盖。
            //  500 行硬上限是失控保险：平衡计数被未登记形态击穿时宁可由形状锁立刻
            //  报红（可见），也不静默吞掉其后生产码。
            //  终点判据不需要区分 item 种类：fn 体一旦开了 `{`，语句分号不会触发
            //  分号分支（`opened` 守卫），只有闭 `}` 归零才结束；use/static/const
            //  没有花括号，`;'` 即终点。`fn f();`（无体声明）两种判据都命中，同样安全。
            let mut depth: i64 = 0;
            let mut opened = false;
            let mut done = false;
            let mut j = i;
            while j < lines.len() && j - i < 500 {
                let s = offsets[j];
                let m = &masked[s..s + lines[j].len()];
                for c in m.chars() {
                    match c {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => {
                            depth -= 1;
                            if opened && depth <= 0 {
                                done = true;
                            }
                        }
                        ';' if !opened => done = true,
                        _ => {}
                    }
                }
                j += 1;
                if done {
                    break;
                }
            }
            i = j;
            continue;
        }
        out.push_str(line);
        i += 1;
    }
    Cow::Owned(out)
}

/// 行剩余部分是否直接以 `mod` 声明开头（`#[cfg(test)] mod t {}` 同行形态）。
fn starts_with_mod_decl(t: &str) -> bool {
    let t = t.trim_start();
    let t = t.strip_prefix("pub(crate) ").unwrap_or(t);
    let t = t.strip_prefix("pub ").unwrap_or(t);
    t.starts_with("mod ")
}

trait TestModAhead {
    /// 向前看第一个非空非注释行：是 `mod` 声明 ⇒ 测试模块边界；是其它 item（fn/use/…）
    /// 或属性 ⇒ item 级标注，剥 item 而不截断文件。
    fn is_test_mod_ahead(&self) -> bool;
}

impl TestModAhead for [&str] {
    fn is_test_mod_ahead(&self) -> bool {
        for l in self {
            let t = l.trim_end_matches(['\n', '\r']).trim_start();
            if t.is_empty()
                || t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with('*')
                || t.starts_with("#[")
            {
                continue;
            }
            return starts_with_mod_decl(t);
        }
        false
    }
}

/// 由**声明侧**派生"整个文件只在测试构建里编译"的模块相对路径集合（`/` 分隔）。
///
/// 立案（b89 项 5）：`src/common/mod.rs` 写着 `#[cfg(test)] pub mod fuzz_invariants;`、
/// `src/repository/mod.rs` 写着 `#[cfg(test)] pub mod test_support;`——这两个文件**自身没有**
/// `#[cfg(test)]` 刀口，于是默认口径把整份**测试码**当成生产码视图。今天的后果是"误红方向"
/// （有人在测试里写 `unwrap()` 会被判成"生产代码禁止 unwrap"，把人支使去改一处本来合法的断言，
/// 前言 ⑨ 那一族），而判据一旦扩词汇表（本批加了 `unreachable!` 归因锁），这一面就会
/// 把测试断言当成生产缺陷点名。
///
/// 排除只认两种形状，且方向取"宁可多算生产码"：属性行**逐字符**等于 `#[cfg(test)]`，
/// 且下一个非空非注释行是 `(pub )? mod NAME;`。`#[cfg(all(test, feature = "x"))]`、
/// `#[cfg(not(test))]` 与**无属性**的 `mod NAME;` 一律不排除（b84 在产物新鲜度闸上是同一条纪律）。
/// 声明为 `#[cfg(test)]` 的模块在生产二进制里**结构上不存在**（不存在 ⇒ 编译不过），
/// 所以这一侧的排除没有"把真生产文件静默剔出采集面"这条路。
pub fn test_only_module_files(roots: &[&str]) -> std::collections::HashSet<String> {
    let root = repo_root();
    test_only_module_files_under(&root, roots)
}

/// 上面那层的实现（把 crate 根提成参数，合成夹具才能用临时树证明"三种形状各自排除/不排除"，
/// 而不是只在真实树上取一次数）。
fn test_only_module_files_under(root: &Path, roots: &[&str]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for r in roots {
        for p in walk_rs(&root.join(r)) {
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            // 只有这三种文件承载 `mod` 声明
            if fname != "mod.rs" && fname != "lib.rs" && fname != "main.rs" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue; // 声明侧读不到 ⇒ 不排除（保守方向），由调用方的体量下限负责响亮失败
            };
            let dir = p.parent().unwrap_or(root);
            let mut pending = false;
            for line in text.split('\n') {
                let t = line.trim();
                if t == "#[cfg(test)]" {
                    pending = true;
                    continue;
                }
                if t.is_empty() || t.starts_with("//") {
                    continue;
                }
                let decl = t
                    .strip_prefix("pub mod ")
                    .or_else(|| t.strip_prefix("mod "))
                    .and_then(|rest| rest.strip_suffix(';'))
                    .map(|m| m.trim());
                if pending {
                    if let Some(name) = decl.filter(|m| !m.is_empty()) {
                        for cand in [format!("{name}.rs"), format!("{name}/mod.rs")] {
                            let full = dir.join(&cand);
                            if full.is_file()
                                && let Ok(rel) = full.strip_prefix(root)
                            {
                                out.insert(rel.to_string_lossy().replace('\\', "/"));
                            }
                        }
                    }
                    pending = false;
                }
            }
        }
    }
    out
}

/// 按口径采集 [`Scan::roots`] 下的文件（路径排序后返回，保证多轮结果可比）。
///
/// 每个根都必须至少产出一个 `.rs`：根路径写错（目录改名/挪位）时采集面静默变空，
/// 判据循环空转、测试全绿——这是本文件存在的首要理由，所以这里直接 panic 而不是返回空集。
pub fn prod_files(cfg: &Scan<'_>) -> Vec<ProdFile> {
    let root = repo_root();
    let mut paths = Vec::new();
    for r in cfg.roots {
        let dir = root.join(r);
        let found = walk_rs(&dir);
        assert!(
            !found.is_empty(),
            "prod_scan: 根 {r}（{}）下没读到 .rs ⇒ 采集面定位失效，本锁即将空转（不是通过）",
            dir.display()
        );
        paths.extend(found);
    }
    paths.sort();
    paths.dedup();

    // 只在"只看生产码"的口径下剔除测试专用模块（`strip_test_code = false` 时必须看得见它们）
    let test_only = if cfg.strip_test_code {
        test_only_module_files(cfg.roots)
    } else {
        std::collections::HashSet::new()
    };

    let mut out = Vec::new();
    for p in paths {
        let rel = p
            .strip_prefix(&root)
            .unwrap_or(p.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SCANNER_SELF || cfg.exclude.contains(&rel.as_str()) {
            continue;
        }
        if !cfg.include_integration_tests && rel.starts_with("src/integration_tests/") {
            continue;
        }
        if test_only.contains(&rel) {
            continue;
        }
        let text = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("prod_scan: 读取 {rel} 失败: {e}"));
        let lines = normalize(&text, cfg);
        out.push(ProdFile { rel, lines });
    }
    out
}

/// 读取**单个**文件并按口径归一（登记表按文件名逐条对账的锁用它；文件缺失即响亮失败）。
pub fn prod_file(rel: &str, cfg: &Scan<'_>) -> ProdFile {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("prod_scan: 登记表指向的文件必须存在: {rel}（{e}）"));
    ProdFile {
        rel: rel.to_string(),
        lines: normalize(&text, cfg),
    }
}

/// 单文件的**生产码 + 折叠全部空白**视图（锚点跨行写法专用）。
///
/// 为什么折叠是承重的：`cargo fmt` 会在下一位作者改窄条件、加长实参时把一条语句折成
/// 两行（多行 raw string 里的 SQL 天然跨行）。按原文匹配锚点的锁从那天起**结构上打不中**，
/// 而报告长得和干净一模一样（b128 `anchor_form` 那一课的同一形状：判据不得红在自己的
/// 输入排版上）。折叠只改空白、不改语义单元的顺序，因此"锚点在不在"这件事与排版无关。
///
/// 口径取 [`Comments::Drop`]：注释里提一句锚点**不算接线**（前言 ⑮「写了没接线=没写」）。
/// 文件缺失由 [`prod_file`] 响亮失败（`unwrap_or_else(panic)`），空视图不会被读成"没有违规"
/// ——调用方必须自己带锚点计数下限。
pub fn squeezed_prod_view(rel: &str) -> String {
    prod_file(
        rel,
        &Scan {
            comments: Comments::Drop,
            ..Default::default()
        },
    )
    .lines
    .join(" ")
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
}

/// 体量下限探针：**每个**使用本扫描器的锁都必须先过它。
///
/// 判据循环跑在空集合上是绿的，而"绿"在这里没有任何含义——所以这里把"扫到了多少文件、
/// 多少行"变成硬前置。`min_files`/`min_lines` 由调用方按该扫描面的**实测**值给出，
/// 取一个远低于现状的地板（现状腰斩即说明采集面腐化，而不是"违规消失了"）。
pub fn require_volume(files: &[ProdFile], min_files: usize, min_lines: usize, what: &str) {
    let lines: usize = files.iter().map(|f| f.nonempty_lines()).sum();
    assert!(
        files.len() >= min_files,
        "{what}: 采集面只剩 {} 个文件（地板 {min_files}）——这通常意味着目录/路径改名让扫描器扫不到东西，\
         属于\"锁静默失效\"而不是\"违规归零\"",
        files.len()
    );
    assert!(
        lines >= min_lines,
        "{what}: 采集面只剩 {lines} 行有效码（地板 {min_lines}），同上——不得当作\"通过\""
    );
}

/// 把源码里的**非代码**部分（行注释、块注释、字符串字面量内容）折成等长空白。
///
/// # 为什么掩码是承重的
///
/// 朴素的 `{}` 计数会被字符串与注释里的括号带偏：`panic!("未配对 {")` 让深度**凭空 +1**，
/// 函数体于是算歪到下一个 `}` 才结束（实测本仓 `sys_tenant_service.rs`、
/// `sys_msg_service.rs` 各有这种串）。注释同理（`// 未配对 {`），而 `//` 与 `///` 在文本上
/// 同形 ⇒ **文档注释里的假形状也会算歪刀口**——本模块自己就写着这样的句子。
///
/// 所以判据读到的必须只是代码。折成空白而不是删除，是为了让偏移量与原文**逐字节等长**，
/// 掩码文本上算出的下标可以直接切回原文（`fn_body` 返回的仍是原样文本，调用方能据此判文案）。
///
/// 已知局限（按实登记，改动前先读这里）：
/// - 不解析原始字符串 `r"…"` / 字节字符串 —— 其中的括号会被当作真实深度；
/// - **不**处理字符字面量：`'{'` 会凭空造一个深度。不处理 `'` 的原因是它同时是生命周期
///   定界符（`&'a str`、`'static`），把它当字符串起点会把两个 `'` 之间的大段代码折成空白，
///   那是比 `'{'` 更常发生的错法。两侧都由 `selftests` 的正控/反证盯着：真实使用点必须
///   取到体，形状坏时必须 `None` 而不是给出一段歪的。
pub fn masked_body_source(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // 行注释：整行折白（`///` 与 `//` 同形，必须一起折）
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let end = text[i..].find('\n').map(|o| i + o).unwrap_or(bytes.len());
            fold_bytes(&mut out, &bytes[i..end]);
            i = end;
            continue;
        }
        // 块注释（不做嵌套：判据读的是普通 `/* … */`）
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let end = text[i..]
                .find("*/")
                .map(|o| i + o + 2)
                .unwrap_or(bytes.len());
            fold_bytes(&mut out, &bytes[i..end]);
            i = end;
            continue;
        }
        // 字符串字面量：定界符保留、内容折白（`\` 让它后一字节一起进内容 ⇒
        // `\"` 不会被当成结束引号，`\n` 不会被当成真换行）
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    let next = (i + 2).min(bytes.len());
                    fold_bytes(&mut out, &bytes[i..next]);
                    i = next;
                    continue;
                }
                fold_bytes(&mut out, &bytes[i..i + 1]);
                i += 1;
            }
            if i < bytes.len() {
                out.push('"');
                i += 1;
            }
            continue;
        }
        // 字符字面量：只在形如 `'<c>'` / `'\x'` 时折内容。`'` 同时是生命周期定界符
        // （`&'a str`、`'static`、`<'a, 'b>`），那些形状后面紧跟的不是闭合 `'` ⇒ 原样保留。
        // 不处理它就漏掉两类真实形状：`'{'`/`'}'` 会凭空造/销深度，而 **`'"'` 会在这里
        // 提前开一个"字符串"**并把直到下一个 `"` 之间的代码折成空白（本仓实测
        // `op_recording_replay.rs` 的 `strip_prefix('"')` + `split('"')` 正是这一对）。
        if bytes[i] == b'\'' && is_char_literal(bytes, i) {
            out.push('\'');
            let close = if bytes[i + 1] == b'\\' { i + 3 } else { i + 2 };
            fold_bytes(&mut out, &bytes[i + 1..close]);
            out.push('\'');
            i = close + 1;
            continue;
        }
        // 其余按**字符**原样复制，保证掩码后与掩码前逐字节等长（偏移可直接复用）
        let ch_len = text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// `'` 处是否真的是一个字符字面量（而不是生命周期）。
fn is_char_literal(bytes: &[u8], i: usize) -> bool {
    // '<单字符>'
    if i + 2 < bytes.len() && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\\' {
        return true;
    }
    // '<转义序列>'：`\n`、`\'`、`\\`、`\u{…}` 里的花括号同样必须折掉，否则又是凭空造深度
    if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
        return true;
    }
    false
}

/// 按字节折成等长空白（换行原样保留 ⇒ 行号与"顶格 `}`"这类形状不失效）。
///
/// 逐字节而不是逐字符，是因为多字节字符折成**一个**空格会缩短文本，[fn_body] 的偏移就会
/// 漂到别的位置——"区间算歪"是本仓反复立案的形状。UTF-8 的后续字节恒 ≥0x80，不可能等于
/// `\n`(0x0A) 或 `"`(0x22) ⇒ 按字节扫不会把汉字的某个字节误判成 ASCII 标点。
fn fold_bytes(out: &mut String, span: &[u8]) {
    for b in span {
        out.push(if *b == b'\n' { '\n' } else { ' ' });
    }
}

/// 取函数体（**含**首尾花括号）；签名找不到、或配平不闭合一律 `None`，由调用方响亮失败。
///
/// 先 [`masked_body_source`] 再配平，返回的是**原文**那一段（字符串/注释仍是原样，
/// 调用方可以继续判文案）。找不到时返回 `None` 而不是 panic：判据需要按自己的语义
/// 决定"是改名了还是形状坏了"，两种文案指向的动作不同。
pub fn fn_body(text: &str, signature: &str) -> Option<String> {
    let masked = masked_body_source(text);
    debug_assert_eq!(
        masked.len(),
        text.len(),
        "掩码必须逐字节等长，否则 fn_body 返回的切片会指向错误的位置"
    );
    let at = masked.find(signature)?;
    let open = at + masked[at..].find('{')?;
    let mut depth = 0usize;
    for (i, ch) in masked[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(text[open..=open + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// 控制组：合成源码必须能被下游判据抓到，同时注释里的模式串不得被当成代码。
///
/// 抽成公开函数是因为六把锁都需要同一个证明；各自再写一遍就又回到六个版本的扫描器了。
#[cfg(test)]
mod selftests {
    use super::*;

    #[test]
    fn blank_comments_keep_line_numbers() {
        let src = "fn a() {\n    // let bad = (page_num - 1) * page_size;\n    let b = 1;\n}\n";
        let cfg = Scan {
            strip_test_code: false,
            comments: Comments::Blank,
            ..Default::default()
        };
        let lines = normalize(src, &cfg);
        assert_eq!(lines.len(), 4, "置空不删行，行号必须与真实文件对齐");
        assert_eq!(lines[1], "", "注释行必须被清空");
        assert_eq!(lines[2], "    let b = 1;");
        // 对照：Drop 口径确实会错位（保留它是因为有判据只关心内容序列）
        let drop = Scan {
            comments: Comments::Drop,
            ..cfg
        };
        assert_eq!(normalize(src, &drop).len(), 3);
    }

    /// 注释里出现 `#[cfg(test)]` **不得**成为截断点（b82 实测缺陷，两侧都要钉）：
    /// 早截 ⇒ 生产码从扫描器视野消失，锁报"登记表条目已腐化"把人往错方向支使；
    /// 完全不截 ⇒ 测试码混进生产视图，死码抑制冒充合规。
    #[test]
    fn comment_mentioning_cfg_test_is_not_the_cut_point() {
        let src = "//! 说明：`#[cfg(test)]` 用例住在本文件。\nfn prod() { build_client(); }\n#[cfg(test)]\nmod tests {\n    fn t() { build_client(); }\n}\n";
        let view = normalize(src, &Scan::default()).join("\n");
        assert!(
            view.contains("fn prod()"),
            "模块文档里写了那个字面量就把整份生产码丢掉 ⇒ 采集面静默归零（本用例即回归锁）"
        );
        assert!(
            !view.contains("mod tests"),
            "真正的属性仍必须截断——修注释不能把刀钝掉"
        );
        // 对照：块注释与 `*` 续行同样不是截断点
        let block = "/* 见 #[cfg(test)] */\nfn prod2() {}\n#[cfg(test)]\nmod t2 {}\n";
        let v2 = normalize(block, &Scan::default()).join("\n");
        assert!(v2.contains("fn prod2()"), "块注释里的字面量也不许当刀");
        assert!(!v2.contains("mod t2"));
    }

    /// CRLF 行的字节偏移必须逐字节精确：早一个字节会咬掉属性名，晚一个字节会把 `\n` 混进生产视图。
    #[test]
    fn cut_offsets_are_byte_exact_under_crlf() {
        let src = "fn a() {}\r\n#[cfg(test)]\r\nmod t {}\r\n";
        let body = cut_at_test_attr(src);
        assert_eq!(body, "fn a() {}\r\n", "截点必须正好落在属性之前");
        assert!(
            normalize(src, &Scan::default())
                .join("\n")
                .contains("fn a() {}"),
            "生产函数必须在视图里"
        );
    }

    /// b365 立案（活性双向）：**item 级** `#[cfg(test)]`（fn/use/static，文件中部）不截断
    /// 文件——b362 在 sys_msg_service.rs:129 加函数级 cfg(test) 包装后，旧实现把该行之后
    /// 约 3400 行生产码从视图静默删除（两把锁假红方向侥幸报警；落在无锁文件里就是采集面
    /// 静默缩小、锁假绿）。item 本体本身必须**剥除**（它是测试码，混进生产视图会让
    /// "测试辅助语料冒充生产形态"——outbound_client.rs 的判据字符串曾被当真算过构造点）；
    /// 其后的生产码照常保留，真正的 mod 边界照常截断。
    #[test]
    fn item_level_cfg_test_does_not_cut_the_file() {
        let src = "fn prod() {}\n#[cfg(test)]\nfn render_only_for_tests() {\n    let s = \"{}\";\n}\nfn prod2() { build_client(); }\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
        let body = cut_at_test_attr(src);
        assert!(
            body.contains("fn prod2() { build_client(); }"),
            "函数级 cfg(test) 后面的生产码必须留在视图里（item 级标注不是文件边界）"
        );
        assert!(
            !body.contains("render_only_for_tests"),
            "item 本体必须剥除——测试辅助 fn 混进生产视图等于让测试码冒充生产形态"
        );
        assert!(
            !body.contains("mod tests"),
            "真正的测试模块边界仍必须截断——修 item 级不能把刀钝掉"
        );
        // 字符串语料里的括号不造深度：fn 体带 `"{}"` 的剥除终点照样精确（上面主断言已验）。
        // 同行形态 `#[cfg(test)] mod t {}` 照常截；`#[cfg(test)] use …;` 剥除；
        // 属性后接另一属性再接 mod（`#[cfg(test)]\n#[cfg(feature)]\nmod`）照常截。
        assert_eq!(
            cut_at_test_attr("fn a(){}\n#[cfg(test)] mod t {}\n"),
            "fn a(){}\n"
        );
        assert_eq!(
            cut_at_test_attr("fn a(){}\n#[cfg(test)]\nuse serde_json;\nfn b(){}\n"),
            "fn a(){}\nfn b(){}\n"
        );
        assert_eq!(
            cut_at_test_attr("fn a(){}\n#[cfg(test)]\n#[allow(dead_code)]\nmod t {}\n"),
            "fn a(){}\n"
        );
    }

    /// b481：**判据里不得再出现裸 `find("#[cfg(test)]")`**（收敛到本函数）。
    ///
    /// # 立案
    ///
    /// `cut_at_test_attr` 在 b365 就已正确处理 item 级 vs mod 级，但一直是**私有**的；
    /// 于是全仓另有 **9 处判据各自写了裸 `find`**（`ai/gate.rs` / `common/audit_tables.rs` /
    /// `common/datetime.rs`×2 / `handler/health_probes.rs`×3 / `service/sys_tenant_service.rs` /
    /// `service/sys_user_service.rs`）。
    ///
    /// 实测这 9 处**今天全部安全**（各自被扫文件里首个 `#[cfg(test)]` 恰好都是 mod 级），
    /// 但那是"碰巧没坏"不是"结构上不能坏"：只要有人在 `ai/handler.rs` 或
    /// `sys_notice_read.rs` 中间加一个 **item 级** `#[cfg(test)]`（b362 在
    /// `sys_msg_service.rs:129` 就这么做过一次），那两条判据会**静默切掉其后全部生产码**。
    /// AGENTS 记着这个坑已踩三次（b368/b472 都是它）。
    ///
    /// # 判据
    ///
    /// 扫全仓 `src/**` **含测试段**：出现 `find("#[cfg(test)]")` 即红——**唯一豁免是本函数
    /// 自己**（它内部就是那个 `bare.find`），其余必须走 `cut_at_test_attr`。
    ///
    /// ## 为什么必须 `strip_test_code: false`（判据第一版的错，第一轮变异抓回）
    ///
    /// 那 9 处裸剥离**本身就在测试段里**（它们是判据的代码）。第一版用
    /// `Scan::default()`（`strip_test_code: true`）⇒ 扫描面在 `#[cfg(test)]` 处截断
    /// ⇒ 判据永远扫不到它们。**变异验证当场证伪**：把 `ai/gate.rs` 回退成裸剥离，
    /// 判据仍报 `1 passed`。
    ///
    /// 这是「判据是采集面问题」的教科书案例：不是判据写得不对，是**它扫不到**。
    /// 同族纪律见 AGENTS「判据第一次跑就红，先怀疑判据自己」与「采集面自检必配」——
    /// 本判据的采集面自检因此不只查"扫到多少文件"，还查"测试段真的在面里"
    /// （下面那条 `self_check` 断言：把裸剥离写进一个测试段文件，必须被抓到）。
    ///
    /// 为什么钉**调用形态**（`find("#[cfg(test)]")` 带引号与括号）而不是裸字面量：
    /// 裸字面量会被本文件的这段文档注释满足（自吞判据，已踩 5+ 次）。
    #[test]
    fn bare_cfg_test_stripping_is_not_used_in_judges() {
        use crate::common::prod_scan::{Scan, prod_files};
        const NEEDLE: &str = "find(\"#[cfg(test)]\")";
        // strip_test_code: false ⇒ 保留测试段（那 9 处裸剥离就在测试段里）
        let cfg = Scan {
            strip_test_code: false,
            include_integration_tests: true,
            ..Default::default()
        };
        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        let mut files_with_test_seg = 0usize;
        for f in prod_files(&cfg) {
            // 本文件自身豁免：`cut_at_test_attr` 内部就是那个 `bare.find`，
            // 且它上面这段文档注释里也写着同一串——两者都是"判据自己的字面量"。
            if f.rel == "src/common/prod_scan.rs" {
                continue;
            }
            scanned += 1;
            let text = f.text();
            if text.contains("#[cfg(test)]") {
                files_with_test_seg += 1;
            }
            for (idx, _) in text.match_indices(NEEDLE) {
                let line = text[..idx].matches('\n').count() + 1;
                offenders.push(format!("{}:{} 含裸 `{}`", f.rel, line, NEEDLE));
            }
        }
        assert!(
            scanned >= 400,
            "采集面异常：只扫到 {scanned} 个文件（<400 ⇒ 扫描器走偏，不得据此判通过）"
        );
        // 采集面自检：测试段必须真的在面里（否则上面那 9 处永远扫不到 = 恒绿）
        assert!(
            files_with_test_seg >= 200,
            "采集面塌陷：只有 {files_with_test_seg} 个文件带 `#[cfg(test)]` 段（<200）⇒ \
             strip_test_code 口径错了，测试段不在面里 ⇒ 那 9 处裸剥离永远扫不到，判据恒绿"
        );
        assert!(
            offenders.is_empty(),
            "以下判据用裸 `find(\"#[cfg(test)]\")` 剥生产视图，必须改用 \
             `crate::common::prod_scan::cut_at_test_attr(&src)`：\n{}\n\
             （裸 find 会把 item 级 `#[cfg(test)]` 之后的全部生产码一起切掉——b362/b368/b472 同一坑）",
            offenders.join("\n")
        );
    }

    /// 真实文件侧的对账：b82 那次事故的红字面就是这两处构造点从实测里消失了。
    /// 这里钉的是"锁的输入没坏"，与锁自己的判据（`outbound_metrics_guard`）分属两层。
    #[test]
    fn real_files_keep_their_production_body() {
        let oc = prod_file(
            "src/common/outbound_client.rs",
            &Scan {
                comments: Comments::Drop,
                ..Default::default()
            },
        );
        let view = oc.lines.join("\n");
        assert!(
            view.contains("pub fn build_with("),
            "outbound_client.rs 的模块文档（第 29 行）里写着 `#[cfg(test)]`——它一度让 \
             `build_with` 从生产视图里整体消失"
        );
        let sites = oc
            .lines
            .iter()
            .filter(|l| l.contains("Client::builder("))
            .count();
        // b649 新增显式策略（自定义 CA / mTLS）的 `client_with_rustls` 物理构造点，
        // 与主路径、内嵌根回退路径共三处；outbound_metrics_guard 的登记表已按三处对账。
        assert_eq!(
            sites, 3,
            "主路径 + 回退路径 + 显式 TLS 策略路径三处构造点必须都数得到（登记表按重数对账，少一处就是一条假腐化）"
        );

        // b140：`src/service/sys_job_service.rs` 是既有限制（下一条用例钉住的那一条）在**本仓
        // 的真实命中点**——第一个 `#[cfg(test)] mod tests` 曾写在第 987 行，而其后的
        // `JobStatsDailyVo` / `JobLogStatsVo` / `aggregate_job_stats` / `rate_percent`（1061-1241）
        // 是货真价实的生产代码，却对**所有**用默认口径的形状锁不可见：
        // `no_panic_guard`（生产码禁 unwrap）、`fail_closed_guard`（裸 spawn）、
        // `api_contract_guard`（DTO 线上名）都扫不到那 180 行。今天恰好那一段没有缺陷，
        // 是运气不是判据成立——在下一个人往那一段里写 `unwrap()` 之前，先把这一面照亮。
        // 修法是**把测试块挪到文件末尾**（而不是改刀口口径：改口径会同时动十余把锁的输入，
        // 属另立批次影响面，见下一条用例）。
        let job = prod_file(
            "src/service/sys_job_service.rs",
            &Scan {
                comments: Comments::Drop,
                ..Default::default()
            },
        );
        let job_view = job.lines.join("\n");
        for signature in [
            "pub struct JobStatsDailyVo",
            "pub struct JobFailureTopVo",
            "pub struct JobLogStatsVo",
            "fn aggregate_job_stats(",
            "fn rate_percent(",
        ] {
            assert!(
                job_view.contains(signature),
                "sys_job_service.rs 的 `{signature}` 必须落在生产视图内——它一旦消失，\
                 说明有人把 `#[cfg(test)]` 块挪回到了这些声明之前，那 180 行立刻对所有形状锁失明"
            );
        }
        assert!(
            !job_view.contains("mod job_stats_tests"),
            "测试模块本体不得进生产视图（刀口仍然有效，只是位置挪对了）"
        );
    }

    /// **把既有限制钉成断言**：刀口取"第一个真属性"，所以文件里靠后出现的 `#[cfg(test)]`
    /// 之后的生产声明一并看不见。`src/common/mod.rs` 实测：第 26 行是 `pub(crate) mod prod_scan`，
    /// 其后的 `pub mod redact/response/…/webhook` 等声明不在生产视图内。
    /// 这条不是"证明它是对的"，而是"改它必须显式改这里"——把截断换成括号配对删块会同时改变
    /// 十余把锁的输入，属另立批次的影响面，不能顺手动（见台账 b82 §15 N-23）。
    #[test]
    fn first_attribute_wins_limitation_is_pinned() {
        let md = prod_file("src/common/mod.rs", &Scan::default());
        let view = md.lines.join("\n");
        assert!(
            view.contains("pub mod outbound_client;"),
            "刀口之前的声明必须看得见"
        );
        assert!(
            !view.contains("pub mod webhook;"),
            "刀口之后的声明当前不可见——这是既有限制；若本断言转红，说明有人把截断改成了\
             删块，此时必须同步复核所有用默认口径的锁并更新台账 N-23"
        );
    }

    #[test]
    fn cfg_test_cut_excludes_test_code() {
        let src = "fn prod() { bad_thing(); }\n#[cfg(test)]\nmod tests {\n    fn t() { bad_thing(); }\n}\n";
        let cut = normalize(src, &Scan::default());
        assert!(
            !cut.join("\n").contains("mod tests"),
            "默认口径必须截断测试码"
        );
        assert!(cut.join("\n").contains("prod()"));
        let full = normalize(
            src,
            &Scan {
                strip_test_code: false,
                ..Default::default()
            },
        );
        assert!(
            full.join("\n").contains("mod tests"),
            "死码抑制在测试里同样是掩盖——不截断时必须看得见测试码"
        );
    }

    #[test]
    fn scanner_collects_a_real_volume_and_excludes_itself() {
        let files = prod_files(&Scan::default());
        // 本 crate 的 src 至少上百个 .rs；地板取现状的零头，腰斩即红
        require_volume(&files, 80, 20_000, "prod_scan 自检");
        assert!(
            !files.iter().any(|f| f.rel == SCANNER_SELF),
            "扫描器自身必须被排除（自家模式串不是违规）"
        );
        assert!(
            !files
                .iter()
                .any(|f| f.rel.starts_with("src/integration_tests/")),
            "默认不含集成测试目录"
        );
        let with_it = prod_files(&Scan {
            include_integration_tests: true,
            ..Default::default()
        });
        assert!(
            with_it
                .iter()
                .any(|f| f.rel.starts_with("src/integration_tests/")),
            "开关必须真的生效（否则两向皆可通过）"
        );
        assert!(with_it.len() > files.len());
    }

    #[test]
    fn exclude_list_is_honored() {
        let files = prod_files(&Scan {
            exclude: &["src/common/page.rs"],
            ..Default::default()
        });
        assert!(
            !files.iter().any(|f| f.rel == "src/common/page.rs"),
            "调用方豁免清单必须真的生效"
        );
    }

    #[test]
    fn an_empty_root_fails_loudly_and_block_comments_are_stripped() {
        // 根路径写错 ⇒ 必须 panic，而不是"扫到 0 个文件然后全绿"
        let cfg = Scan {
            roots: &["src/definitely_not_a_real_dir_b75"],
            ..Default::default()
        };
        assert!(
            std::panic::catch_unwind(move || prod_files(&cfg)).is_err(),
            "空采集面必须响亮失败——返回空集会让所有下游锁变成恒绿"
        );

        // DropBlocks：块注释与其续行都要剔掉（时间口径锁的形态）
        let src = "// line\n/* block\n * cont\nlet a = 1;\n";
        let got = normalize(
            src,
            &Scan {
                strip_test_code: false,
                comments: Comments::DropBlocks,
                ..Default::default()
            },
        );
        assert_eq!(
            got,
            vec!["let a = 1;".to_string()],
            "DropBlocks 必须同时剔掉 //、/* 与块注释续行 * "
        );
        // 控制组：Blank 口径下行数不变（行号保真是另一把锁的前提）
        let kept = normalize(
            src,
            &Scan {
                strip_test_code: false,
                ..Default::default()
            },
        );
        assert_eq!(kept.len(), 4);
    }

    #[test]
    fn volume_probe_catches_a_collapsed_scan_surface() {
        // 探针自身也要能失败：给一份小集合，地板抬高必须红
        let files = vec![ProdFile {
            rel: "src/x.rs".into(),
            lines: vec!["fn a() {}".into()],
        }];
        assert!(
            std::panic::catch_unwind(|| require_volume(&files, 5, 100, "控制组")).is_err(),
            "地板判据必须能失败，否则它只是个装饰"
        );
        require_volume(&files, 1, 1, "控制组正例");
    }

    /// b89 项 5：测试专用模块不得进生产码视图，但**开关关掉时必须看得见**
    /// （单向门=假绿方向：一旦"排除"写成无条件，`strip_test_code = false` 的那几把锁
    /// 也会跟着少掉两个文件而无人报错）。
    #[test]
    fn test_only_modules_leave_the_production_view_but_stay_visible() {
        let set = test_only_module_files(&["src"]);
        for rel in [
            "src/common/fuzz_invariants.rs",
            "src/repository/test_support.rs",
        ] {
            assert!(
                set.contains(rel),
                "{rel} 由 `#[cfg(test)] mod` 声明 ⇒ 必须被判成测试专用模块（真实树上两处声明本轮实测）"
            );
        }
        // 对照组：无属性的 `pub mod` 必须**不**在集合里（按名字排除就是 b84 立过的那条捷径）
        for rel in ["src/common/webhook.rs", "src/repository/base.rs"] {
            assert!(
                !set.contains(rel),
                "{rel} 是无属性声明的生产模块，不得被排除：{set:?}"
            );
        }
        let prod_view = prod_files(&Scan::default());
        for f in &prod_view {
            assert!(
                !set.contains(f.rel.as_str()),
                "生产码视图里出现了测试专用模块 {}",
                f.rel
            );
        }
        let full_view = prod_files(&Scan {
            strip_test_code: false,
            ..Default::default()
        });
        assert!(
            full_view
                .iter()
                .any(|f| f.rel == "src/common/fuzz_invariants.rs"),
            "`strip_test_code = false` 必须仍能看见测试专用模块（{} 个文件里没有它 ⇒ 单向门）",
            full_view.len()
        );
    }

    /// 派生的**形状**判据必须可证伪：三种写法各自该排除/不该排除，用临时树跑。
    /// 只在真实树上取一次数等于"本轮恰好没有该排除的模块"也算通过（前言 ⑥）。
    #[test]
    fn test_only_derivation_is_falsifiable_on_shapes() {
        let root = std::env::temp_dir().join(format!(
            "stepby_prod_scan_derive_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("临时树建不出来就无法证明派生在形状上工作");
        let write = |name: &str, text: &str| {
            std::fs::write(src.join(name), text).expect("临时夹具写入失败");
        };
        write("gated.rs", "fn a() {}\n");
        write("allattr.rs", "fn a() {}\n");
        write("nottest.rs", "fn a() {}\n");
        write("bare.rs", "fn a() {}\n");
        write(
            "mod.rs",
            "#[cfg(test)]\npub mod gated;\n\
             #[cfg(all(test, feature = \"x\"))]\nmod allattr;\n\
             #[cfg(not(test))]\nmod nottest;\n\
             mod bare;\n",
        );
        let set = test_only_module_files_under(&root, &["src"]);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            set.contains("src/gated.rs"),
            "逐字符等于 `#[cfg(test)]` 的声明必须排除其模块：{set:?}"
        );
        for rel in ["src/allattr.rs", "src/nottest.rs", "src/bare.rs"] {
            assert!(
                !set.contains(rel),
                "{rel} 的声明形状不构成'只在测试里编译'，不得排除（宁可多算生产码）：{set:?}"
            );
        }
    }

    /// 掩码必须**逐字节等长**：`fn_body` 用掩码文本算偏移、用原文切片，长度一漂就切错位置。
    ///
    /// 这一条专门钉"按字符折会缩短"那个错法：中文一个字符 3 字节，折成 1 个空格就少 2 字节。
    #[test]
    fn masking_is_byte_exact() {
        let src = "/// 文档里有未配对的 {\nfn a() {\n    let s = \"中文 { 未配对\";\n    let n = 1; // 尾注释 {\n}\n";
        let masked = masked_body_source(src);
        assert_eq!(masked.len(), src.len(), "掩码后字节数必须一字不差");
        assert_eq!(
            masked.matches('\n').count(),
            src.matches('\n').count(),
            "换行必须保留，否则行号与顶格右花括号这类形状一起失效"
        );
        // 掩码后的文本里不应再有注释/字符串内容
        assert!(!masked.contains("未配对"));
        assert!(masked.contains("let n = 1;"));
    }

    /// 字符串与注释里的花括号**不得**参与配平——它们会凭空造深度，把函数体算歪到
    /// 下一个真正的 `}` 之后（那是"区间算歪"这一族的第三个断面）。
    #[test]
    fn fn_body_ignores_braces_in_strings_and_comments() {
        let src = "fn skewed() {\n    panic!(\"未配对 {\");\n    // 又是 { \n    let last = 1;\n}\nfn next() { let x = 2; }\n";
        let body = fn_body(src, "fn skewed()").expect("必须取到体");
        assert!(
            body.contains("let last = 1;"),
            "体必须包住真实的最后一句：{body}"
        );
        assert!(
            !body.contains("fn next()"),
            "字符串/注释里的假 `{{` 不得把深度抬高到跨过一个函数：{body}"
        );
        // 对照：不掩码时同一份文本确实会算歪（证明这条腿是承重的，不是恒真）
        let naive = {
            let at = src.find('{').expect("夹具必须有花括号");
            let mut depth = 0usize;
            let mut end = src.len();
            for (i, ch) in src[at..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = at + i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            src[at..end].to_string()
        };
        assert!(
            naive.contains("fn next()"),
            "夹具必须能区分'掩码承重'与'两边都对'——朴素计数在这里恰好也正确，说明夹具坏了"
        );
    }

    /// 取不到就必须是 `None`（不得给一段歪的），且**签名找不到**与**不闭合**分得开。
    #[test]
    fn fn_body_fails_loudly_instead_of_giving_a_skewed_slice() {
        assert!(fn_body("fn a() { let x = 1; }\n", "fn missing(").is_none());
        // 不闭合（被截断的文件/掩码误判）⇒ None，而不是把余下全文当体返回
        assert!(fn_body("fn a() { let x = 1;\n", "fn a()").is_none());
        // 签名后没有花括号（trait 方法声明只有分号）同样不得给体
        assert!(fn_body("trait T { fn a(); }\n", "fn a()").is_none());
    }

    /// 字符字面量必须**折内容**，而生命周期必须**不折**——两个方向都是真实形状。
    ///
    /// `'"'` 是本批在 `op_recording_replay.rs` 里实测到的那一对：不认字符字面量时，第一个
    /// `"` 会提前开一个"字符串"，把直到 `split('"')` 之间的大段**代码**折成空白，函数体
    /// 于是少读；`'{'`/`'}'` 则凭空加/销深度。反过来把 `'` 一律当字符串起点，会吞掉
    /// `&'a str` 这类真实码——那才是更坏的错法。
    /// 仍未覆盖（按实登记的局限）：`'\u{7B}'` 这类带花括号的 unicode 转义、原始字符串 `r"…"`。
    #[test]
    fn char_literals_are_folded_while_lifetimes_are_not() {
        let open = "fn c() {\n    let brace = '{';\n    let last = 1;\n}\nfn after() {}\n";
        let body = fn_body(open, "fn c()").expect("夹具必须取到体");
        assert!(
            body.contains("let last") && !body.contains("fn after()"),
            "多出来的花括号不得进深度（否则体算歪到下一个函数）：{body}"
        );
        let close = "fn c() {\n    let brace = '}';\n    let last = 1;\n}\nfn after() {}\n";
        let body = fn_body(close, "fn c()").expect("夹具必须取到体");
        assert!(
            body.contains("let last") && !body.contains("fn after()"),
            "提前归零的那一支同样不得算歪：{body}"
        );
        // 真实形状：`strip_prefix('"')` 与 `split('"')` 之间夹着必须被读到的代码
        let quote = "fn q() {\n    let a = s.strip_prefix('\"');\n    let b = s.split('\"').next();\n    let last = 1;\n}\nfn after() {}\n";
        let body = fn_body(quote, "fn q()").expect("含字符字面量引号的函数必须取到体");
        assert!(
            body.contains("let last"),
            "不认字符字面量时第一个引号会提前开字符串，把中间的大段代码折掉 ⇒ 判据少读而照常绿：{body}"
        );
        // 反向：生命周期不是字符字面量，代码必须留在掩码视图里
        let masked = masked_body_source("fn f<'a>(x: &'a str) { let y = x; }\n");
        assert!(
            masked.contains("&'a str"),
            "把 `'a` 当字符串起点会吞掉真实代码：{masked}"
        );
        // 转义支：`\n` 与 `\\` 都必须认成字面量
        let esc = "fn e() {\n    let nl = '\\n';\n    let bs = '\\\\';\n    let last = 1;\n}\n";
        let body = fn_body(esc, "fn e()").expect("转义字符字面量必须取到体");
        assert!(body.contains("let last"), "转义那一支算歪了：{body}");
    }

    /// 输入非空且形状对（前言 ⑬）：真实文件里那些**确实含假括号**的函数必须被取到，
    /// 且取到的体落在正确的边界内。合成夹具只能证明规则，证明不了本仓的真实形状。
    #[test]
    fn fn_body_works_on_real_files_with_fake_braces() {
        let text = std::fs::read_to_string(repo_root().join("src/service/sys_msg_service.rs"))
            .expect("判据源缺失必须响亮失败");
        let body = fn_body(&text, "pub async fn send(").expect("send 必须取得到体");
        assert!(
            body.contains("resolve_send_targets("),
            "send 的体必须含真实调用点；取到歪区间说明掩码失效（长度 {}）",
            body.len()
        );
        assert!(
            !body.contains("pub async fn "),
            "体不得跨过本函数的闭合延伸到下一个函数"
        );
        // 该文件确有"字符串里的花括号"这一形状（`"{}"` 模板占位），掩码若不生效这里就会歪
        assert!(
            text.contains("\"{}\""),
            "对照组失效：本仓已不再有这种夹具，掩码这条腿不再被真实文件检验"
        );
    }
}
