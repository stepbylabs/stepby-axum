//! 身份字段归一化的**接线面**锁（b370）。
//!
//! ## 立案
//!
//! `user_name` / `nick_name` 只有长度约束、没有字符集约束，且写入与登录两侧都未做
//! 首尾归一化。三条后果都能被用户直接感知（详见 `utils::text_norm` 模块文档）：
//! `"  "` 建出列表里看不见的账号；`"admin "` 与 `"admin"` 并存成肉眼看不出差别的
//! 两个账号；从网页复制带出的尾随空格/U+200B 让登录报"用户名或密码错误"。
//!
//! 归一化的**实现**只有一份（`utils::text_norm`）。本锁管的是**接线**：
//! 同一判据在 b368（garde 计数口径）、b369（手写长度校验）两轮里都证明过——
//! 实现改对了但漏接一个入口，缺陷就换个门继续存在。所以每个入口按**调用次数**钉住：
//! 新增入口不接归一化、或有人把某处调用删掉，这里都能判红。
//!
//! ## 判据
//!
//! ① **写入口**：`add_user` / `edit_user` / `register` 的函数体内 `text_norm::` 调用次数
//!    必须等于登记值（顺序要求写在生产码注释里：归一化必须早于 `i18n::validate`，
//!    否则等于按未归一化值判 `min = 2`）。
//! ② **读入口**：`login` 必须出现归一化调用 + 历史数据回退（原串再查一次）。
//! ③ **查询面闭合**：全仓按用户名查库的**调用点**集合必须等于登记表——新增一条
//!    "按外部输入的用户名查库"的路径而不回答"归一化了吗"，这里立红。
//! ④ **判据本体单源**：零宽字符表与 `is_noise` 只允许住在 `utils/text_norm.rs`，
//!    其它生产文件出现同一张表 = 第二份实现。
//!
//! 四条腿都配合成控制组（证明扫描器能分辨"接了"与"没接"，而不是恒绿）。

#[cfg(test)]
mod identity_trim_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/identity_trim_guard.rs";

    /// 归一化的唯一实现（判据④的允许地）
    const NORM_SRC: &str = "src/utils/text_norm.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 必须接归一化的入口：`(文件, 函数签名, 期望的 text_norm:: 调用次数)`
    ///
    /// 次数写死是为了同时抓两个方向：少一次（有人删掉某行归一化）与多一次
    /// （新增字段归一化没进这里登记 ⇒ 强制回来回答"这个字段该不该归一化"）。
    const NORMALIZED_ENTRIES: &[(&str, &str, usize)] = &[
        // user_name / nick_name / email / phonenumber
        (
            "src/service/sys_user_service.rs",
            "pub async fn add_user",
            4,
        ),
        // nick_name / email / phonenumber（用户名不可改）
        (
            "src/service/sys_user_service.rs",
            "pub async fn edit_user",
            3,
        ),
        ("src/service/auth_service.rs", "pub async fn register", 1),
        ("src/service/auth_service.rs", "pub async fn login", 1),
        // ---- 主数据标识字段（同一判据的其它实现形态）----
        //
        // 这些组的 `min` 都是 `1`（岗位编码/字典类型/配置键）或 `2`（角色键/部门名），
        // 同样只约束长度、不约束首尾：`" "` 长度 1 就能建出"看起来空白"的键，
        // `"role_key "` 与 `"role_key"` 会并存成两个权限键（管理员按名字挑角色时无法分辨）。
        (
            "src/service/sys_role_service.rs",
            "pub async fn add_role",
            2,
        ),
        (
            "src/service/sys_role_service.rs",
            "pub async fn edit_role",
            2,
        ),
        (
            "src/service/sys_dept_service.rs",
            "pub async fn add_dept",
            4,
        ),
        (
            "src/service/sys_dept_service.rs",
            "pub async fn edit_dept",
            4,
        ),
        (
            "src/service/sys_post_service.rs",
            "pub async fn add_post",
            2,
        ),
        (
            "src/service/sys_post_service.rs",
            "pub async fn edit_post",
            2,
        ),
        // 菜单的 `path` / `component` 带尾随空格不会报错，但会让前端路由匹配不上（静默 404）
        (
            "src/service/sys_menu_service.rs",
            "pub async fn add_menu",
            5,
        ),
        (
            "src/service/sys_menu_service.rs",
            "pub async fn edit_menu",
            5,
        ),
        (
            "src/service/sys_dict_service.rs",
            "pub async fn add_dict_type",
            2,
        ),
        (
            "src/service/sys_dict_service.rs",
            "pub async fn edit_dict_type",
            2,
        ),
        (
            "src/service/sys_dict_service.rs",
            "pub async fn add_dict_data",
            4,
        ),
        (
            "src/service/sys_dict_service.rs",
            "pub async fn edit_dict_data",
            4,
        ),
        (
            "src/service/sys_config_service.rs",
            "pub async fn add_config",
            2,
        ),
        (
            "src/service/sys_config_service.rs",
            "pub async fn edit_config",
            2,
        ),
    ];

    /// 按用户名查库的**调用点**登记：`(文件, 期望的调用点数)`
    ///
    /// 计数用带前导点的 `.find_by_user_name(` / `.get_active_user_by_username(`，
    /// 这样仓库里的**定义**（`pub async fn find_by_user_name(`）不会误入采集面。
    const USERNAME_LOOKUP_SITES: &[(&str, usize)] = &[
        // verify_user_credentials（登录，含历史回退的第二次）+ oauth_finalize_login
        ("src/service/auth_service.rs", 3),
        // add_user 查重 + get_user_by_username
        ("src/service/sys_user_service.rs", 2),
        // OAuth 自动开户时的候选名查重（候选名由 sanitize_username_fragment 生成，
        // 只保留 ASCII 字母数字 ⇒ 天然无空白，无需归一化）
        ("src/service/sys_oauth_service.rs", 1),
    ];

    const LOOKUP_NEEDLES: [&str; 2] = [".find_by_user_name(", ".get_active_user_by_username("];

    // ==================== 判据实现（纯函数，可被控制组真喂） ====================

    /// 腿①：函数体内的 `text_norm::` 调用次数
    fn norm_calls_in_fn(text: &str, signature: &str) -> Option<usize> {
        let body = prod_scan::fn_body(text, signature)?;
        Some(body.matches("text_norm::").count())
    }

    /// 腿②：登录入口是否同时具备归一化与历史回退
    fn login_has_legacy_fallback(text: &str) -> bool {
        let Some(body) = prod_scan::fn_body(text, "async fn verify_user_credentials") else {
            return false;
        };
        // 回退的形态：同一函数里出现两次按名查库 + 一次 "raw 与原串不同" 的判定
        let lookups = body.matches(".get_active_user_by_username(").count();
        lookups >= 2 && body.contains("raw_username")
    }

    /// 腿③：一个文件里的按名查库调用点数
    fn lookup_sites_in(text: &str) -> usize {
        LOOKUP_NEEDLES.iter().map(|n| text.matches(n).count()).sum()
    }

    /// 腿④：本文件是否持有"零宽字符表"（第二份实现的形态）
    ///
    /// 判据是**字面量**：`\u{200B}` / `\u{FEFF}` / `\u{00AD}` 这类转义只该出现在
    /// `utils/text_norm.rs`。允许出现在文档注释里（说明性引用），而 `Comments::Blank`
    /// 已把注释置空，所以命中就是真代码。
    fn holds_zero_width_table(text: &str) -> bool {
        ["\\u{200B}", "\\u{FEFF}", "\\u{00AD}", "is_noise"]
            .iter()
            .any(|n| text.contains(n))
    }

    // ==================== 采集面 ====================

    fn prod_text(rel: &str) -> String {
        let f = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !f.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        f.text()
    }

    // ==================== 判据①：写入口按次数接线 ====================

    #[test]
    fn write_entries_wire_the_shared_normalizer() {
        let mut problems = Vec::new();
        for (rel, sig, want) in NORMALIZED_ENTRIES {
            let text = prod_text(rel);
            match norm_calls_in_fn(&text, sig) {
                None => problems.push(format!("{rel}: 找不到函数 `{sig}`（签名改了？锁要同步）")),
                Some(got) if got != *want => problems.push(format!(
                    "{rel} `{sig}`: 归一化调用 {got} 次，登记 {want} 次\
                     —— 少则有人删了归一化，多则新增字段没回来登记"
                )),
                Some(_) => {}
            }
        }
        assert!(
            problems.is_empty(),
            "身份归一化接线缺口：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 判据②：登录的历史回退 ====================

    #[test]
    fn login_keeps_legacy_lookup_fallback() {
        let text = prod_text("src/service/auth_service.rs");
        assert!(
            login_has_legacy_fallback(&text),
            "登录必须保留历史回退：先按归一化名查，未命中且原串不同再按原串查一次\
             —— 否则修复前已存在的带首尾空白账号会被永久锁在门外"
        );
    }

    // ==================== 判据③：查询面闭合 ====================

    #[test]
    fn username_lookup_sites_match_registry() {
        let mut found: Vec<(String, usize)> = Vec::new();
        for rel in prod_scan::rel_paths("src") {
            if rel.contains("integration_tests") {
                continue;
            }
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            let n = lookup_sites_in(&f.text());
            if n > 0 {
                found.push((rel, n));
            }
        }
        assert!(
            found.len() >= USERNAME_LOOKUP_SITES.len(),
            "采集面塌了：只扫到 {} 个文件有按名查库调用点（登记表 {} 项）",
            found.len(),
            USERNAME_LOOKUP_SITES.len()
        );
        let mut problems = Vec::new();
        for (rel, want) in USERNAME_LOOKUP_SITES {
            match found.iter().find(|(r, _)| r == rel) {
                None => problems.push(format!("{rel}: 登记了 {want} 处但一处也没扫到（登记腐化）")),
                Some((_, got)) if got != want => problems.push(format!(
                    "{rel}: 按名查库调用点 {got} 处，登记 {want} 处\
                     —— 新增路径请回答\"外部输入进来前归一化了吗\"，再更新本表"
                )),
                Some(_) => {}
            }
        }
        for (rel, n) in &found {
            if !USERNAME_LOOKUP_SITES.iter().any(|(r, _)| r == rel) {
                problems.push(format!(
                    "{rel}: 有 {n} 处按名查库但未登记（新增读路径必须先确定归一化策略）"
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "按名查库面未闭合：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 判据④：判据本体单源 ====================

    #[test]
    fn zero_width_table_lives_in_exactly_one_place() {
        let mut offenders = Vec::new();
        for rel in prod_scan::rel_paths("src") {
            if rel == NORM_SRC || rel.contains("integration_tests") {
                continue;
            }
            let f = prod_scan::prod_file(&rel, &scan_cfg());
            if f.lines.is_empty() {
                continue;
            }
            if holds_zero_width_table(&f.text()) {
                offenders.push(rel);
            }
        }
        assert!(
            offenders.is_empty(),
            "零宽字符表/`is_noise` 出现了第二份实现：{offenders:?}；\
             请复用 `utils::text_norm`，否则两处判据会在下次补字符时分叉"
        );
        // 正控：唯一实现里必须真的有这张表（否则本判据变成"哪儿都没有"也绿）
        assert!(
            holds_zero_width_table(&prod_text(NORM_SRC)),
            "唯一实现里找不到零宽表——采集面塌了"
        );
    }

    // ==================== 控制组（证明判据能分辨正反） ====================

    #[test]
    fn control_group_counts_only_inside_the_named_function() {
        let text = "pub async fn add_user(x: i32) {\n    text_norm::trim_in_place(&mut a);\n}\n\
                    pub async fn other(x: i32) {\n    text_norm::trim_in_place(&mut b);\n}\n";
        assert_eq!(norm_calls_in_fn(text, "pub async fn add_user"), Some(1));
        assert_eq!(norm_calls_in_fn(text, "pub async fn other"), Some(1));
        assert_eq!(norm_calls_in_fn(text, "pub async fn missing"), None);
        // 函数体内 0 次也要能判出来（不是"找不到 = 通过"）
        let bare = "pub async fn add_user(x: i32) {\n    let _ = x;\n}\n";
        assert_eq!(norm_calls_in_fn(bare, "pub async fn add_user"), Some(0));
    }

    #[test]
    fn control_group_detects_missing_legacy_fallback() {
        let with = "async fn verify_user_credentials() {\n\
                    let mut f = a.get_active_user_by_username(ctx.username).await?;\n\
                    if f.is_none() && raw_username != ctx.username {}\n\
                    f = a.get_active_user_by_username(raw_username).await?;\n}\n";
        assert!(login_has_legacy_fallback(with));
        let without = "async fn verify_user_credentials() {\n\
                       let f = a.get_active_user_by_username(ctx.username).await?;\n}\n";
        assert!(!login_has_legacy_fallback(without), "单次查库必须判红");
        assert!(
            !login_has_legacy_fallback("fn unrelated() {}"),
            "缺函数必须判红"
        );
    }

    #[test]
    fn control_group_counts_call_sites_not_definitions() {
        // 定义行（`fn find_by_user_name(`）不得计入，调用行（`.find_by_user_name(`）计入
        let text = "pub async fn find_by_user_name(&self, n: &str) {}\n\
                    let a = repo.find_by_user_name(\"x\");\n\
                    let b = repo.get_active_user_by_username(\"y\");\n";
        assert_eq!(lookup_sites_in(text), 2);
        assert_eq!(
            lookup_sites_in("pub async fn find_by_user_name(&self) {}"),
            0
        );
    }

    #[test]
    fn control_group_flags_second_zero_width_table() {
        assert!(holds_zero_width_table("let c = ['\\u{200B}'];"));
        assert!(holds_zero_width_table(
            "fn is_noise(c: char) -> bool { true }"
        ));
        assert!(!holds_zero_width_table("let s = raw.trim();"));
    }
}
