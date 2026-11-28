//! 联系方式（邮箱 / 手机号）判据单源（b375）。
//!
//! ## 语义三分（先回答"语义是否相同"，再决定是否统一）
//!
//! 全仓"邮箱形状"的判据有**两条语义**，各自单源、互不收口：
//!
//! 1. **账号/联系邮箱**（本模块 [`is_valid_email`]，严版）：要求 domain 含点、
//!    不以点起止——`a@b` 拒。语义 = "可回信的真实地址"，与前端 `type: 'email'`
//!    规则同口径。消费方：用户账号（DTO 走 `garde(email)`，导入走本函数）、
//!    部门 email（`garde(email)`）、租户 contact_email（本轮接 [`ensure_contact_email`]）。
//! 2. **通知收件邮箱**（`sys_report_service::is_valid_recipient_email`，b375 前与
//!    本函数同名同形不同义）：刻意宽松——`ops@mail` / `root@localhost` / `a@123`
//!    是自托管 SMTP 与内网域的正常形态。**跨仓契约**：与前端
//!    `emailRecipients.ts` 共用用例表，由 `emailMirror.guard.test.ts` 双向钉住。
//!    收口到严版会砍掉自托管合法能力（违反"能力全备"），改名消歧是为了让
//!    "同名不同义"的陷阱在 grep 里可见。
//!
//! 手机号判据只有一条语义（认证/联系号码按地区校验），住在 [`validate_phone_by_region`]：
//! crate 优先、正则分流表兜底、未知地区 fail-closed。用户账号（profile/add/edit/
//! 导入）与部门负责人电话（b375 起）共用。
//!
//! ## 联系电话 vs 账号手机号（不改口径的理由）
//!
//! 租户 `contact_phone` 是"联系人电话"**自由文本**（可座机/可国际带区号，
//! 前端只有 maxlength=20、无格式规则）——与账号手机号语义不同，故只钳长度
//! （与列宽 VARCHAR(20) / 前端 maxlength 三面对齐），**不**接地区强校验；
//! 强统一会让"010-12345678"这类合法联系方式被拒。

use crate::common::error::ServiceError;
use regex::Regex;
use std::sync::LazyLock;

// ==================== 账号/联系邮箱（严版，唯一一份） ====================

/// 账号/联系邮箱格式（严版；通知收件邮箱见模块文档第 2 条，勿混淆）。
///
/// 判据：`@` 存在且不在首尾；local 非空；domain 含 `.`；
/// 不含空白字符（b375 单测抓出的旧严版漏判——空格在 local 里也能过）；
/// local / domain 都不以点开头或结尾、无连续点（HTML5 dot-atom 口径）。
/// （与 HTML5 `type=email` 及 `garde(email)` 的实际口径同族；`a@b` 这类
/// 单标签域在账号语义下拒——它无法回信，误填多半是手滑。）
pub fn is_valid_email(s: &str) -> bool {
    if s.chars().any(char::is_whitespace) {
        return false;
    }
    let at = s.find('@');
    let Some(at) = at else { return false };
    if at == 0 || at == s.len() - 1 {
        return false;
    }
    let local = &s[..at];
    let domain = &s[at + 1..];
    // dot-atom：点不能在首尾、不能连续（local 与 domain 同规；旧严版只查 domain，
    // `.a@example.com` 这类 local 侧漏判由 b375 单测抓出后补齐）
    let dots_ok =
        |part: &str| !part.starts_with('.') && !part.ends_with('.') && !part.contains("..");
    !local.is_empty()
        && dots_ok(local)
        && !domain.is_empty()
        && domain.contains('.')
        && dots_ok(domain)
}

/// 单值联系邮箱校验（b375）：给**整个 DTO 未接 garde** 的入口用
/// （租户 `contact_email`——`TenantAddDto/TenantEditDto` 没有 `Validate` derive）。
///
/// - `None` = 未提供/不改/显式清空（clearFields 路径）→ 放行；
/// - `Some("")` = 清空后的空值（前端 async-validator 对空串放行，表单清空输入
///   即提交空串）→ 与现状等价放行，**不得 400**（否则清空输入框被卡死）；
/// - `Some(v)` 非空 → 严版格式 + 长度 ≤ `max_len`（与列宽对齐，防方言差异的静默超长）。
pub fn ensure_contact_email(email: Option<&String>, max_len: usize) -> Result<(), ServiceError> {
    let Some(v) = email else {
        return Ok(());
    };
    if v.is_empty() {
        return Ok(());
    }
    if v.chars().count() > max_len {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.email_too_long",
            max = max_len
        )));
    }
    if !is_valid_email(v) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.email_invalid"
        )));
    }
    Ok(())
}

/// 单值联系电话**长度**校验（b375）：租户 `contact_phone` 语义是自由联系文本
/// （见模块文档），只与列宽/前端 maxlength 对齐长度，不做格式强校验。
/// `None` 放行；`Some("")` = 空值语义放行（同 [`ensure_contact_email`] 的理由）。
pub fn ensure_contact_phone_len(
    phone: Option<&String>,
    max_len: usize,
) -> Result<(), ServiceError> {
    let Some(v) = phone else {
        return Ok(());
    };
    if v.is_empty() {
        return Ok(());
    }
    if v.chars().count() > max_len {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.common.contact_phone_too_long",
            max = max_len
        )));
    }
    Ok(())
}

// ==================== 手机号（按地区，唯一一份） ====================

/// 常见国家/地区手机号正则分流表（方案 D 回退用，覆盖 phonenumber crate 解析失败或地区未识别的场景）
///
/// 仅作为 phonenumber crate 的兜底，保证真实可用：
/// - CN：中国大陆 1[3-9] 开头 11 位
/// - HK：中国香港 5-9 开头 8 位
/// - US：美国/加拿大 10 位数字
/// - MO：中国澳门 6 开头 8 位
/// - TW：中国台湾 09 开头 10 位
/// - GB：英国 1-9 开头 10 位（不含国际前缀）
/// - JP：日本 070/080/090 开头 11 位
///
/// 此处只存**源码态 pattern**（便于评审与 diff），编译产物见 [`REGION_PHONE_REGEXES`]。
pub(crate) const REGION_PHONE_PATTERNS: [(&str, &str); 7] = [
    ("CN", r"^1[3-9]\d{9}$"),
    ("HK", r"^([5-9]\d{7})$"),
    ("US", r"^\d{10}$"),
    ("MO", r"^6\d{7}$"),
    ("TW", r"^09\d{8}$"),
    ("GB", r"^[1-9]\d{9}$"),
    ("JP", r"^0[789]0\d{8}$"),
];

/// b71 性能治理：pattern 是编译期常量，原实现每次校验都 `Regex::new` 一遍
/// （千行 xlsx 导入 × 7 条 = 上万次正则编译）。提为 `LazyLock` 单次编译全局复用。
///
/// `expect` 是编程错误哨兵而非请求路径 panic 面：常量表内的 pattern 全部语法合法，
/// 一旦有人改坏，首个用例即红，不会带病上线。
static REGION_PHONE_REGEXES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    REGION_PHONE_PATTERNS
        .iter()
        .map(|(cc, pat)| {
            (
                *cc,
                Regex::new(pat).expect("地区手机号正则为编译期常量，编译失败即编程错误"),
            )
        })
        .collect()
});

/// 按国家/地区校验手机号（方案 D，G18：多地区化）
///
/// - `phone` 为 None 时不校验（允许留空）
/// - `country` 为 None 时回退 CN
///
/// 优先使用 `phonenumber` crate（google-libphonenumber Rust 移植），
/// 当 crate 解析失败或地区未识别时，回退到正则分流表，保证真实可用。
pub fn validate_phone_by_region(
    phone: &Option<String>,
    country: &Option<String>,
) -> Result<(), ServiceError> {
    let Some(phone) = phone else {
        return Ok(());
    };
    let country = country.as_deref().unwrap_or("CN").to_uppercase();
    if !is_valid_phone(phone, &country) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.phone_invalid"
        )));
    }
    Ok(())
}

/// 单区号码判定（crate 优先、表兜底）；`pub(crate)` 供回归锁直接钉表行为。
pub(crate) fn is_valid_phone(phone: &str, country: &str) -> bool {
    // 1) 优先 phonenumber crate（google-libphonenumber）
    if let Ok(region) = country.parse::<phonenumber::country::Id>()
        && let Ok(num) = phonenumber::parse(Some(region), phone)
    {
        return num.is_valid();
    }
    // 2) 回退正则分流表（覆盖常见地区，crate 解析失败或地区未识别时仍可用）
    REGION_PHONE_REGEXES
        .iter()
        .find(|(cc, _)| *cc == country)
        .is_some_and(|(_, re)| re.is_match(phone))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 地区手机号分流表逐区回归锁（b71 `REGION_PHONE_REGEXES` LazyLock 重构的行为等价证明）。
    ///
    /// 为什么必须**直接钉表**：`is_valid_phone` 优先走 phonenumber crate，crate 能解析的
    /// 地区/号码根本不会进到这里（见下方 `is_valid_phone` 用例），因此"表内容与区号的错配"
    /// ——例如把 HK 的模式挂到 MO 上——不会被任何上层用例发现，而它会静默改变兜底判定。
    /// 这里逐区验证编译后的正则本身：合法样例收、异区/错形拒。
    #[test]
    fn region_phone_regex_table_maps_each_region_to_its_own_pattern() {
        // (地区, 合法样例, 应拒样例)
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("CN", &["13800138000"], &["12345678901", "1380013800"]),
            ("HK", &["51234567", "98765432"], &["41234567", "512345671"]),
            ("US", &["5551234567"], &["55512345678", "5551234"]),
            ("MO", &["61234567"], &["51234567", "612345678"]),
            ("TW", &["0912345678"], &["912345678", "09123456789"]),
            ("GB", &["7123456789"], &["0712345678", "71234567"]),
            (
                "JP",
                &["09012345678", "07012345678"],
                &["0901234567", "901234567"],
            ),
        ];
        let table: std::collections::HashMap<&str, &Regex> = REGION_PHONE_REGEXES
            .iter()
            .map(|(cc, re)| (*cc, re))
            .collect();
        // 表规模与常量表一致（防止漏挂/重复挂）
        assert_eq!(
            table.len(),
            REGION_PHONE_PATTERNS.len(),
            "编译表应与 pattern 常量表同尺寸"
        );
        for (cc, accepts, rejects) in cases {
            let re = table
                .get(cc)
                .unwrap_or_else(|| panic!("分流表缺少地区 {cc}"));
            for phone in *accepts {
                assert!(re.is_match(phone), "{cc} 正则为编译期常量，应接受 {phone}");
            }
            for phone in *rejects {
                assert!(!re.is_match(phone), "{cc} 正则应拒绝错形号码 {phone}");
            }
        }
        // 异区串档必须各自把关：同一串数字在不同区判定不同（证明未按错模式）
        assert!(table["HK"].is_match("51234567"));
        assert!(!table["MO"].is_match("51234567"), "MO 只收 6 开头");
        assert!(table["MO"].is_match("61234567"));
    }

    /// crate 优先、表兜底的**实际分工**（如实钉住现状，别假设表是主路径）：
    /// - phonenumber 能解析的地区+号码 → 由 crate 判定，其口径**宽于**正则表
    ///   （CN 固话 `02112345678` 合法，而 CN 兜底正则只覆盖 1[3-9] 手机号段）；
    /// - 未收录地区（crate 解析不出 Id、表内也无模式）→ fail-closed 判不合法；
    /// - crate 解析不了的号码形态（含字母/符号）→ 才落到正则表，同样拒。
    #[test]
    fn region_phone_validation_is_crate_first_and_fail_closed_on_unknown_region() {
        assert!(is_valid_phone("13800138000", "CN"));
        assert!(
            is_valid_phone("02112345678", "CN"),
            "crate 视上海固话为合法 CN 号码——宽于 CN 兜底正则，此为既定分工而非缺陷"
        );
        assert!(!is_valid_phone("12345678901", "CN"));
        assert!(
            !is_valid_phone("13800138000", "ZZ"),
            "未知地区应 fail-closed"
        );
        assert!(!is_valid_phone("", "CN"));
        assert!(!is_valid_phone("++++++++++/", "CN"));
        // 大小写：`validate_phone_by_region` 入口统一 to_uppercase，表按大写码匹配
        assert!(is_valid_phone("13800138000", "CN"));
        assert!(
            validate_phone_by_region(&Some("13800138000".into()), &Some("cn".into())).is_ok(),
            "小写地区码应在入口被归一后正常校验"
        );
        assert!(validate_phone_by_region(&None, &Some("CN".into())).is_ok());
        assert!(validate_phone_by_region(&Some("1".into()), &None).is_err());
    }

    /// 账号/联系邮箱（严版）判据：`a@b` 拒（单标签域无法回信）、点起止拒、空 local 拒。
    /// 注意与通知收件邮箱（report 的 `is_valid_recipient_email`，宽松、跨仓契约）**语义不同**。
    #[test]
    fn account_email_is_strict() {
        assert!(is_valid_email("a@example.com"));
        assert!(!is_valid_email("a@b"), "单标签域在账号语义下拒");
        assert!(!is_valid_email("a b@example.com"));
        assert!(!is_valid_email("@example.com"));
        assert!(!is_valid_email("a@"));
        assert!(!is_valid_email("no-at-sign"));
        assert!(!is_valid_email(".a@example.com"));
        assert!(!is_valid_email("a@example.com."));
        assert!(!is_valid_email("a@.example.com"));
    }

    /// `ensure_contact_email`：None/清空声明放行、空串拒、超列宽拒、格式按严版。
    #[test]
    fn ensure_contact_email_boundaries() {
        assert!(ensure_contact_email(None, 64).is_ok(), "未提供 = 放行");
        assert!(
            ensure_contact_email(Some(&String::new()), 64).is_ok(),
            "空串 = 清空后的空值（前端 async-validator 同语义），放行——否则清空输入框被 400 卡死"
        );
        assert!(ensure_contact_email(Some(&"a@example.com".into()), 64).is_ok());
        assert!(
            ensure_contact_email(Some(&"a@b".into()), 64).is_err(),
            "账号语义拒单标签域"
        );
        let long = "a".repeat(64) + "@example.com";
        assert!(
            ensure_contact_email(Some(&long), 64).is_err(),
            "超列宽必须拒（SQLite 静默超长 / MySQL 500 的方言差异收在写侧）"
        );
    }

    /// `ensure_contact_phone_len`：None 放行、空串拒、长度与列宽对齐；不做格式强校验
    /// （自由联系文本可座机——语义见模块文档）。
    #[test]
    fn ensure_contact_phone_len_boundaries() {
        assert!(ensure_contact_phone_len(None, 20).is_ok());
        assert!(
            ensure_contact_phone_len(Some(&String::new()), 20).is_ok(),
            "空串 = 清空后的空值，放行（与 ensure_contact_email 同理）"
        );
        assert!(ensure_contact_phone_len(Some(&"010-12345678".into()), 20).is_ok());
        assert!(ensure_contact_phone_len(Some(&"13800138000".into()), 20).is_ok());
        assert!(
            ensure_contact_phone_len(Some(&"1".repeat(21)), 20).is_err(),
            "超列宽必须拒"
        );
    }
}
