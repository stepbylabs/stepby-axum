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
/// 判据：仅一个 `@` 且不在首尾；local 非空；domain 含 `.`；
/// 不含空白或控制字符（b375 单测抓出的旧严版漏判——空格在 local 里也能过；
/// ASCII 控制字符如 NUL/BEL/DEL 不属于空白，旧判据会让 `a\0b@example.com`
/// 通过并落库；b525 补 `is_control()` 与 garde/HTML5 口径对齐）；
/// local / domain 都不以点开头或结尾、无连续点（HTML5 dot-atom 口径）。
/// （与 HTML5 `type=email` 及 `garde(email)` 的实际口径同族；`a@b` 这类
/// 单标签域在账号语义下拒——它无法回信，误填多半是手滑。）
pub fn is_valid_email(s: &str) -> bool {
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let at = s.find('@');
    let Some(at) = at else { return false };
    if at == 0 || at == s.len() - 1 {
        return false;
    }
    let local = &s[..at];
    let domain = &s[at + 1..];
    // 只允许一个 `@`：旧实现用 find('@') 取首个后未检查剩余部分，
    // `a@b@c.com` / `a@@example.com` 的 domain 含 `@` 仍会通过点规则（b520）。
    if domain.contains('@') {
        return false;
    }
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
///
/// **只判合法性，不产出可写库的形态**——写库请走 [`normalize_phone_update`]
/// （它在本函数之上多做两件事：抽出国内号码、按列宽拒收）。
pub fn validate_phone_by_region(
    phone: &Option<String>,
    country: &Option<String>,
) -> Result<(), ServiceError> {
    let Some(phone) = phone else {
        return Ok(());
    };
    let country = canonical_region(country.as_deref());
    if !is_valid_phone(phone, &country) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.phone_invalid"
        )));
    }
    Ok(())
}

// ==================== 账号手机号的**写库形态**（b430） ====================
//
// 问题不是"校验不严"，而是"校验通过 ≠ 能存":`sys_user.phonenumber` 是
// `varchar(11)`（列宽按**国内号码**定的），而校验接受国际写法
// （`+8613800138000` = 14 字）⇒ 真机 200 通过并完整落库；换严格方言
// （MySQL 1406 / PG 22001）就在 INSERT 上 500，且恰好炸在"填得最完整"的用户身上。
//
// 三份契约此前互不相认：schema 说 11 位、前端个人中心按 libphonenumber 收国际号、
// 后端校验器也收国际号。统一落法是**在写入边界归一化**：
// `phonenumber` 列只存**国内号码**（不含国家码），国家码存 `country_code` 列——
// 这也正是 `country_code` 列存在的理由。归一化后 7 个支持地区的国内号码长度
// 都 ≤ 11（CN 11 / HK 8 / US 10 / MO 8 / TW 9 / GB 10 / JP 10），能力零损失。

/// `sys_user.phonenumber` 的声明列宽（归一化后的国内号码上限）。
///
/// 与迁移 DDL 的一致性由 `tests::user_phone_column_width_matches_constant` 钉住
/// （改列宽必须同时改这里，否则归一化会写出超宽值）。
pub const USER_PHONE_MAX_CHARS: usize = 11;

/// 缺省地区：与前端 `REGION_OPTIONS` 首项、`country_code` 的 ISO 3166-1 alpha-2 口径一致。
pub const DEFAULT_PHONE_REGION: &str = "CN";

/// 地区码归一：ISO alpha-2 大写；兼容历史脏值（`86` 这类**国际拨号前缀**被误当地区码写入）。
///
/// 为什么必须兼容：租户初始化曾写死 `country_code = "86"`（b430 实测），
/// 而 `phonenumber::country::Id` 只认 alpha-2 ⇒ `"86".parse()` 失败 → 正则表也无此键
/// ⇒ 该租户管理员**此后带手机号保存必 400**。修写入点的同时让读侧能自愈，
/// 否则老数据永远修不回来（迁移兜底见 `m20261201_000001_user_phone_region_and_national`）。
pub fn canonical_region(country: Option<&str>) -> String {
    let raw = country.map(str::trim).unwrap_or("");
    if raw.is_empty() {
        return DEFAULT_PHONE_REGION.to_string();
    }
    let code = raw.to_ascii_uppercase();
    match code.as_str() {
        // 国际拨号前缀（历史脏值）
        "86" => "CN".to_string(),
        "852" => "HK".to_string(),
        "853" => "MO".to_string(),
        "886" => "TW".to_string(),
        "1" => "US".to_string(),
        "44" => "GB".to_string(),
        "81" => "JP".to_string(),
        _ => code,
    }
}

/// 地区 → 国际拨号前缀（只覆盖前端可选、正则分流表已列出的 7 个地区）。
///
/// 用途：crate 解析失败而正则兜底命中时，从"用户输入的整串"里剥掉国家码，
/// 抽出国内号码。不在表里的地区走 crate 路径（crate 能解析就不需要本表）。
const REGION_CALLING_CODES: [(&str, &str); 7] = [
    ("CN", "86"),
    ("HK", "852"),
    ("US", "1"),
    ("MO", "853"),
    ("TW", "886"),
    ("GB", "44"),
    ("JP", "81"),
];

/// 手机号写入的三态（**显式表达**，不靠 `Option` 折叠）。
///
/// 旧实现把 `Some("")`（用户清空输入框）和非法号码一样报 400
/// ⇒ 真机：`PUT /system/user/profile {"phonenumber": ""}` 返回
/// "手机号格式不正确"，**用户一旦填过手机号就再也删不掉**。
/// 三态把"没提交 / 显式清空 / 设值"分开，清空才可能真正落 NULL。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneUpdate {
    /// 请求里没有该字段（或编辑语义下的"不修改"）
    Absent,
    /// 显式清空（空串/纯空白）⇒ 落 NULL
    Clear,
    /// 设为规范形态：国内号码 + 地区码
    Set { national: String, region: String },
}

/// 把入参手机号归一成**可写库**的形态（`sys_user.phonenumber` 的唯一写入口径）。
///
/// - `None` ⇒ [`PhoneUpdate::Absent`]
/// - 空串/纯空白 ⇒ [`PhoneUpdate::Clear`]（**不再是格式错误**）
/// - 合法号码 ⇒ `Set { national, region }`，`national` 已剥掉国家码且
///   `chars().count() <= USER_PHONE_MAX_CHARS`
/// - 非法号码 ⇒ 400 `error.user.phone_invalid`
/// - 合法但国内号码超列宽 ⇒ 400 `error.user.phone_too_long`（点名上限与实长，
///   **不静默截断**：截断会得到一个能打通别人号码的错误值）
pub fn normalize_phone_update(
    phone: Option<&str>,
    country: Option<&str>,
) -> Result<PhoneUpdate, ServiceError> {
    let Some(raw) = phone else {
        return Ok(PhoneUpdate::Absent);
    };
    if raw.trim().is_empty() {
        return Ok(PhoneUpdate::Clear);
    }
    if !phone_chars_are_allowed(raw) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.phone_invalid"
        )));
    }
    let region = canonical_region(country);
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();
    if !is_valid_phone(&cleaned, &region) {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.phone_invalid"
        )));
    }
    let (national, region) = national_and_region(&cleaned, &region);
    ensure_national_fits(&national)?;
    Ok(PhoneUpdate::Set { national, region })
}

/// 国内号码必须能装进 `varchar(USER_PHONE_MAX_CHARS)`。
///
/// 这是**防御性**边界：前端可选的 7 个地区（CN/HK/US/MO/TW/GB/JP）国内号码都 ≤ 11 位，
/// 真正会撑破列宽的是「整串带国家码」（由 [`normalize_phone_update`] 剥掉）。但对
/// 其它 ISO 地区（后端接受任意地区码）国内号码可能更长——宁可 400 点名上限，
/// 也不能让一个能通过校验的值写破 schema。
fn ensure_national_fits(national: &str) -> Result<(), ServiceError> {
    let len = national.chars().count();
    if len == 0 || len > USER_PHONE_MAX_CHARS {
        return Err(ServiceError::bad_request(&crate::tr!(
            "error.user.phone_too_long",
            max = USER_PHONE_MAX_CHARS,
            len = len
        )));
    }
    Ok(())
}

/// 抽出「国内号码 + 真实地区」：crate 优先；crate 解析不了但正则兜底通过时按拨号前缀剥离。
///
/// **地区以号码里的 `+` 为准**：用户在下拉框选 CN 却输入 `+14155552671` 时，
/// libphonenumber 的语义是"显式国家码压过缺省地区"。若仍按下拉框记 `CN`，
/// 库里就会出现"US 的国内号码 + CN 的地区码"——两列各自合法却互不相认，
/// 下一次按 CN 重新校验必然失败（正是 b430 里 `country_code='86'` 那个陷阱的翻版）。
fn national_and_region(cleaned: &str, region: &str) -> (String, String) {
    if let Ok(id) = region.parse::<phonenumber::country::Id>()
        && let Ok(num) = phonenumber::parse(Some(id), cleaned)
    {
        let resolved = num
            .country()
            .id()
            .map(|c| c.as_ref().to_string())
            .unwrap_or_else(|| region.to_string());
        // `national()` 返回 `NationalNumber`，其 `Display` 会补回前导零
        // （TW/GB 等地区的国内号码以 0 开头，直接取 `value()` 会丢零）
        return (num.national().to_string(), resolved);
    }
    let digits: String = cleaned.chars().filter(char::is_ascii_digit).collect();
    if let Some((_, cc)) = REGION_CALLING_CODES.iter().find(|(r, _)| *r == region)
        && digits.len() > cc.len()
        && digits.starts_with(cc)
    {
        return (digits[cc.len()..].to_string(), region.to_string());
    }
    (digits, region.to_string())
}

/// 手机号输入允许的字符集：ASCII 数字、`+` 与常见分隔符/空白。
///
/// 不能先 `filter` 再判合法：那样 `abc13800138000` / `13800138000x` 会被静默清洗成
/// 合法 CN 号码并落库（用户写错的内容被吞掉），前端 `normalizePhoneNumber` 曾同形。
/// 非允许字符必须在清洗前 400，只容忍真实拨号格式里的分隔符。
fn phone_chars_are_allowed(phone: &str) -> bool {
    phone.chars().all(|c| {
        c.is_ascii_digit() || c.is_whitespace() || matches!(c, '+' | '-' | '(' | ')' | '.')
    })
}

/// 单区号码判定（crate 优先、表兜底）；`pub(crate)` 供回归锁直接钉表行为。
pub(crate) fn is_valid_phone(phone: &str, country: &str) -> bool {
    if !phone_chars_are_allowed(phone) {
        return false;
    }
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
        assert!(
            !is_valid_email("a@b@example.com"),
            "domain 残留第二个 @ 必须拒"
        );
        assert!(!is_valid_email("a@@example.com"), "连续 @@ 必须拒");
        assert!(!is_valid_email("a@example.com@evil.com"), "多段 @ 必须拒");
        // b525：控制字符不是空白字符，但同样不得进入账号/联系邮箱
        for bad in [
            "a\u{0}b@example.com",
            "a\u{7}b@example.com",
            "a\u{7f}b@example.com",
            "a@exa\u{1}mple.com",
        ] {
            assert!(!is_valid_email(bad), "控制字符邮箱必须拒：{bad:?}");
        }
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

    // ==================== b430：账号手机号的写库形态 ====================

    /// 三态语义：**没提交 / 显式清空 / 设值** 必须是三个不同结论。
    ///
    /// 旧实现把空串当非法号码（400 "手机号格式不正确"）——真机可复现：
    /// `PUT /system/user/profile {"phonenumber": ""}` 400，**用户填过一次就删不掉**。
    #[test]
    fn phone_update_is_explicitly_three_state() {
        assert_eq!(
            normalize_phone_update(None, Some("CN")).expect("None 不是错误"),
            PhoneUpdate::Absent
        );
        assert_eq!(
            normalize_phone_update(Some(""), Some("CN")).expect("清空不是错误"),
            PhoneUpdate::Clear
        );
        assert_eq!(
            normalize_phone_update(Some("   "), None).expect("纯空白等同清空"),
            PhoneUpdate::Clear
        );
    }

    /// 归一：国际写法 ⇒ **国内号码**（写进 varchar(11) 的唯一形态）。
    #[test]
    fn phone_update_strips_country_code_into_national() {
        assert_eq!(
            normalize_phone_update(Some("+8613800138000"), Some("CN")).unwrap(),
            PhoneUpdate::Set {
                national: "13800138000".to_string(),
                region: "CN".to_string()
            }
        );
        // 分隔符与 `+` 都要吃掉；`"86"` 这类**拨号前缀脏值**也要能识别成 CN
        assert_eq!(
            normalize_phone_update(Some("+86 138-0013 8000"), Some("86")).unwrap(),
            PhoneUpdate::Set {
                national: "13800138000".to_string(),
                region: "CN".to_string()
            },
            "租户初始化曾把 country_code 写成 \"86\"，读侧必须自愈"
        );
        // 纯国内号原样（幂等）
        assert_eq!(
            normalize_phone_update(Some("13800138000"), Some("CN")).unwrap(),
            PhoneUpdate::Set {
                national: "13800138000".to_string(),
                region: "CN".to_string()
            }
        );
        // 香港：8 位国内号
        assert_eq!(
            normalize_phone_update(Some("+852 6123 4567"), Some("HK")).unwrap(),
            PhoneUpdate::Set {
                national: "61234567".to_string(),
                region: "HK".to_string()
            }
        );
        // 美国：10 位国内号（`+1` 只剥一位，不能把 `4155…` 的 `4` 当成前缀）
        assert_eq!(
            normalize_phone_update(Some("+14155552671"), Some("US")).unwrap(),
            PhoneUpdate::Set {
                national: "4155552671".to_string(),
                region: "US".to_string()
            }
        );
    }

    /// 地区以号码里的 `+` 为准（显式国家码压过下拉框选择）。
    ///
    /// 反例就是"b430 第一次修完会引入的新陷阱"：用户在 CN 下拉下粘贴
    /// `+14155552671`，若仍记 region=CN，库里会有"US 国内号码 + CN 地区码"，
    /// 下一次按 CN 重新校验必然 400——与 `country_code='86'` 是同一形状。
    #[test]
    fn explicit_country_code_wins_over_selected_region() {
        assert_eq!(
            normalize_phone_update(Some("+14155552671"), Some("CN")).unwrap(),
            PhoneUpdate::Set {
                national: "4155552671".to_string(),
                region: "US".to_string()
            },
            "显式 +1 必须覆盖下拉框的 CN"
        );
    }

    /// 合法但国内号码超列宽 ⇒ 400 点名上限与实长，**不截断**。
    ///
    /// 用 `ensure_national_fits` 直接钉边界：真实世界里 7 个可选地区的国内号码都 ≤ 11 位，
    /// 找一个"crate 认合法且国内号 12 位"的真号来做用例会把判据绑在 crate 元数据版本上
    /// （元数据一变就假红）。判据要表达的是**边界本身**，不是某个具体号码。
    #[test]
    fn phone_update_rejects_rather_than_truncates() {
        assert!(ensure_national_fits(&"1".repeat(USER_PHONE_MAX_CHARS)).is_ok());
        let e = ensure_national_fits(&"1".repeat(USER_PHONE_MAX_CHARS + 1))
            .expect_err("超列宽必须报错");
        assert!(
            e.message.contains(&USER_PHONE_MAX_CHARS.to_string())
                && e.message.contains(&(USER_PHONE_MAX_CHARS + 1).to_string()),
            "错误文案要点名上限与实长（用户据此改输入）: {}",
            e.message
        );
        assert!(
            ensure_national_fits("").is_err(),
            "空国内号码是内部错误，必须拒"
        );
    }

    /// 非法号码仍然是 400（归一化不得把"校验"这一步吞掉）。
    #[test]
    fn phone_update_keeps_shape_validation() {
        assert!(normalize_phone_update(Some("not-a-phone"), Some("CN")).is_err());
        assert!(normalize_phone_update(Some("123456789012345"), Some("CN")).is_err());
        // b528：字母/非法分隔符不得被清洗吞掉后放行（曾把 `abc13800138000` 归一成合法号码落库）
        for bad in [
            "abc13800138000",
            "13800138000x",
            "138/0013/8000",
            "13800138000#1",
            "١١٣٨٠٠١٣٨٠٠٠",
        ] {
            let err = normalize_phone_update(Some(bad), Some("CN"))
                .expect_err("含字母或非法字符的手机号必须 400");
            assert_eq!(err.code, 400, "{bad:?} 应 400，实际 {err:?}");
            assert!(!is_valid_phone(bad, "CN"), "{bad:?} 不得通过底层判据");
        }
        // 真实拨号格式里的分隔符仍须可用（不把合法输入误杀）
        assert_eq!(
            normalize_phone_update(Some(" +86 (138) 0013-8000 "), Some("CN")).unwrap(),
            PhoneUpdate::Set {
                national: "13800138000".to_string(),
                region: "CN".to_string()
            }
        );
    }

    /// 区码归一：alpha-2 大写 + 拨号前缀映射；认不出的保持原样（不瞎改）。
    #[test]
    fn canonical_region_maps_prefixes_and_preserves_unknown() {
        assert_eq!(canonical_region(None), "CN");
        assert_eq!(canonical_region(Some("")), "CN");
        assert_eq!(canonical_region(Some("cn")), "CN");
        for (input, want) in [
            ("86", "CN"),
            ("852", "HK"),
            ("853", "MO"),
            ("886", "TW"),
            ("1", "US"),
            ("44", "GB"),
            ("81", "JP"),
        ] {
            assert_eq!(canonical_region(Some(input)), want, "拨号前缀 {input}");
        }
        assert_eq!(canonical_region(Some("ZZ")), "ZZ", "认不出就原样保留");
    }
}
