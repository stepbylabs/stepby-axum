//! 联系方式（邮箱/手机号）判据接线锁（b375）。
//!
//! ## 立案
//!
//! 排序号在 b374 证明了"同语义异判据"的通道会漏网；本轮把同一方法施加到
//! **联系方式**语义上，回码取证三处矛盾：
//!
//! 1. **`is_valid_email` 同名两份实现**：report 版（通知收件邮箱，宽松、跨仓
//!    契约）与 user 版（账号/联系邮箱，严版）同名不同义——下一个维护者大概率
//!    会把前者当"漂移副本"错误收口到后者，砍掉自托管 SMTP 的合法能力
//!    （`ops@mail` / `root@localhost`）。修法是**改名消歧**
//!    （`is_valid_recipient_email`）+ 本锁钉住"各自只此一份、各住各家"。
//! 2. **dept.phone 只有长度判据**（≤11），前端 pattern `1[3-9]\d{9}` 承诺了
//!    手机号格式 ⇒ API 可存 `abcdefghijk`，界面编辑该行时被前端 pattern 拒
//!    ——同一字段一条入口说合法、另一条说非法（b373 矛盾的 dept 版）。
//!    修法：add/edit 接 `validate_phone_by_region`（与账号手机号单源）。
//! 3. **tenant contact_email / contact_phone 无任何判据**（DTO 未接 garde），
//!    而前端承诺 `type: 'email'` 与 `maxlength=20`、列宽 VARCHAR(64/20) ⇒
//!    API 超 20 字符写 contact_phone：MySQL 500 / SQLite 静默超长（方言分叉）。
//!    修法：add/edit 接 `ensure_contact_email` / `ensure_contact_phone_len`。
//!
//! ## 判据
//!
//! ① **判据本体单源**：`fn is_valid_email` / `fn validate_phone_by_region` /
//!    `fn is_valid_phone` 的定义只允许住在 `common/contact.rs`；
//!    `fn is_valid_recipient_email` 只允许住在 `sys_report_service.rs`
//!    （收件邮箱宽松语义 + 跨仓契约的家）。同名定义出现在别处即红。
//! ② **写入口接线按次数**：dept add/edit 接 `validate_phone_by_region`、
//!    tenant add/edit 接 `ensure_contact_email` + `ensure_contact_phone_len`、
//!    user profile/add/edit/import 四处接 `normalize_phone_update`（import 同一
//!    函数内接 `is_valid_email`）——少则有人删了校验，多则新入口没回来登记。
//!
//!    **b430 为什么从 `validate_phone_by_region` 换成 `normalize_phone_update`**：
//!    前者只答"这个号码合法吗"，不答"写进 `varchar(11)` 会不会破契约"——
//!    真机 `+8613800138000`（14 字）通过校验并被原样写库。归一化里**包含**校验
//!    （内部走同一个 `is_valid_phone`），因此换成它对判据是加强而不是放宽；
//!    同时它承担"清空 = 落 NULL"的三态语义，这是旧入口完全没有的边界。
//! ③ **闭合腿**：全仓生产码调用这三个共享入口而未登记 ⇒ 新写入口没回答
//!    "联系方式边界是哪条语义"。

#[cfg(test)]
mod contact_format_guard_lock {
    use crate::common::prod_scan::{self, Comments, Scan};

    /// 本文件自身：内含被禁形态的示例串，必须排除
    const SELF: &str = "src/handler/contact_format_guard.rs";

    fn scan_cfg() -> Scan<'static> {
        Scan {
            strip_test_code: true,
            comments: Comments::Blank,
            exclude: &[SELF],
            ..Default::default()
        }
    }

    /// 判据①：定义的**唯一住所**——`(fn 名, 允许的文件)`
    /// 语义三分的家：账号邮箱/手机号判据住 common，收件邮箱判据住 report。
    const DEFINITION_HOMES: &[(&str, &str)] = &[
        ("fn is_valid_email", "src/common/contact.rs"),
        ("fn validate_phone_by_region", "src/common/contact.rs"),
        ("fn is_valid_phone", "src/common/contact.rs"),
        (
            "fn is_valid_recipient_email",
            "src/service/sys_report_service.rs",
        ),
        ("fn ensure_contact_email", "src/common/contact.rs"),
        ("fn ensure_contact_phone_len", "src/common/contact.rs"),
    ];

    /// 判据②：写入口接线登记——`(文件, 函数签名, needle, 期望次数)`
    const WIRING_ENTRIES: &[(&str, &str, &str, usize)] = &[
        // dept：负责人电话（前端 pattern 承诺 CN 手机号口径）
        (
            "src/service/sys_dept_service.rs",
            "pub async fn add_dept(",
            "validate_phone_by_region",
            1,
        ),
        (
            "src/service/sys_dept_service.rs",
            "pub async fn edit_dept(",
            "validate_phone_by_region",
            1,
        ),
        // tenant：联系方式（contact_email 严版格式 + 长度；contact_phone 长度）
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn add(",
            "ensure_contact_email",
            1,
        ),
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn add(",
            "ensure_contact_phone_len",
            1,
        ),
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn edit(",
            "ensure_contact_email",
            1,
        ),
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn edit(",
            "ensure_contact_phone_len",
            1,
        ),
        // b430：租户初始化**同时**写 `sys_user` 的管理员账号手机号
        // （账号手机号语义 ≠ 上面的自由联系文本 contact_phone），
        // 因此也要走归一化入口——否则它会绕过"国内号码 + 地区码"的写入口径，
        // 正是它曾把 `country_code` 写成拨号前缀 `"86"`。
        (
            "src/service/sys_tenant_service.rs",
            "pub async fn add(",
            "normalize_phone_update",
            1,
        ),
        // user：账号手机号/邮箱四入口（profile/add/edit/Excel 导入）
        // b430：手机号在写入口**归一成写库形态**（国内号码 + 地区码），
        // 因此 needle 是 `normalize_phone_update` 而不是只做校验的
        // `validate_phone_by_region`（后者通过不等于存得下，见模块文档）。
        (
            "src/service/sys_user_service.rs",
            "pub async fn update_profile(",
            "normalize_phone_update",
            1,
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn add_user(",
            "normalize_phone_update",
            1,
        ),
        (
            "src/service/sys_user_service.rs",
            "pub async fn edit_user(",
            "normalize_phone_update",
            1,
        ),
        (
            "src/service/sys_user_service.rs",
            "pub fn validate_import_row(",
            "normalize_phone_update",
            1,
        ),
        (
            "src/service/sys_user_service.rs",
            "pub fn validate_import_row(",
            "is_valid_email",
            1,
        ),
    ];

    /// 判据①实现：一个文件里某定义出现的次数（`fn 名(` 形态，注释已置空）
    fn definition_count(text: &str, fn_sig: &str) -> usize {
        text.matches(fn_sig).count()
    }

    /// 判据②实现：函数体内的 needle 出现次数
    fn needle_calls_in_fn(text: &str, signature: &str, needle: &str) -> Option<usize> {
        let body = prod_scan::fn_body(text, signature)?;
        Some(body.matches(needle).count())
    }

    fn prod_text(rel: &str) -> String {
        let f = prod_scan::prod_file(rel, &scan_cfg());
        assert!(
            !f.lines.is_empty(),
            "采集面塌了：{rel} 一行都没扫到（不是\"没有违规\"）"
        );
        f.text()
    }

    // ==================== 判据①：定义单源 ====================

    #[test]
    fn definitions_live_in_exactly_one_home() {
        let mut problems = Vec::new();
        for (fn_sig, home) in DEFINITION_HOMES {
            for rel in prod_scan::rel_paths("src") {
                if rel.contains("integration_tests") {
                    continue;
                }
                let f = prod_scan::prod_file(&rel, &scan_cfg());
                if f.lines.is_empty() {
                    continue;
                }
                let n = definition_count(&f.text(), fn_sig);
                if rel == *home {
                    assert_eq!(
                        n, 1,
                        "{home}: `{fn_sig}` 应恰有一份定义，实际 {n}（多份副本会漂移）"
                    );
                } else if n > 0 {
                    problems.push(format!(
                        "{rel}: 出现 `{fn_sig}` 定义 {n} 次——联系方式判据的第二份实现；\
                         语义若相同请复用单源，语义若不同请**改名消歧**并回家登记"
                    ));
                }
            }
        }
        assert!(
            problems.is_empty(),
            "联系方式判据定义未单源：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 判据②：写入口接线 ====================

    #[test]
    fn wiring_is_pinned_per_entry() {
        let mut problems = Vec::new();
        for (rel, sig, needle, want) in WIRING_ENTRIES {
            let text = prod_text(rel);
            match needle_calls_in_fn(&text, sig, needle) {
                None => problems.push(format!("{rel}: 找不到函数 `{sig}`（签名改了？锁要同步）")),
                Some(got) if got != *want => problems.push(format!(
                    "{rel} `{sig}`: `{needle}` {got} 次，登记 {want} 次\
                     —— 少则有人删了校验，多则新入口没回来登记"
                )),
                Some(_) => {}
            }
        }
        assert!(
            problems.is_empty(),
            "联系方式校验接线缺口：\n{}",
            problems.join("\n")
        );
    }

    // ==================== 判据③：闭合腿 ====================

    #[test]
    fn shared_entry_calls_are_all_registered() {
        for needle in [
            "::validate_phone_by_region(",
            "normalize_phone_update(",
            "::ensure_contact_email(",
            "::ensure_contact_phone_len(",
        ] {
            for rel in prod_scan::rel_paths("src") {
                if rel.contains("integration_tests") {
                    continue;
                }
                let f = prod_scan::prod_file(&rel, &scan_cfg());
                if f.lines.is_empty() {
                    continue;
                }
                let text = f.text();
                let n = text.matches(needle).count();
                if n == 0 {
                    continue;
                }
                let short = needle.trim_start_matches(':').trim_end_matches('(');
                let registered = WIRING_ENTRIES
                    .iter()
                    .any(|(r, _, nd, _)| r == &rel && *nd == short)
                    || rel == "src/common/contact.rs";
                assert!(
                    registered,
                    "{rel}: 调用 `{needle}` {n} 次但未登记——新写入口必须先回答\
                     \"联系方式边界是哪条语义\"，再更新 WIRING_ENTRIES"
                );
            }
        }
    }

    // ==================== 控制组（证明判据能分辨正反） ====================

    #[test]
    fn control_group_counts_needle_inside_the_named_function() {
        let text = "pub async fn add_dept(dto: D) {\n    validate_phone_by_region(&dto.p)?;\n}\n\
                    pub async fn edit_dept(dto: D) {\n}\n";
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn add_dept(", "validate_phone_by_region"),
            Some(1)
        );
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn edit_dept(", "validate_phone_by_region"),
            Some(0),
            "函数体内 0 次也要能判出来（不是\"找不到 = 通过\"）"
        );
        assert_eq!(
            needle_calls_in_fn(text, "pub async fn missing(", "validate_phone_by_region"),
            None
        );
    }

    #[test]
    fn control_group_flags_second_definition() {
        // 定义形态本身即可被抓（不依赖调用）
        assert_eq!(
            definition_count(
                "fn is_valid_email(s: &str) -> bool { }",
                "fn is_valid_email"
            ),
            1
        );
        assert_eq!(definition_count("let x = 1;", "fn is_valid_email"), 0);
    }
}
