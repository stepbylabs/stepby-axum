// stepby-axum/src/utils/text_norm.rs
//! 身份字段的首尾归一化（b370）
//!
//! # 立案
//!
//! `user_name` / `nick_name` 只有长度约束（`length(chars, min = 2, max = 30)`），
//! **没有字符集约束**，且写入与登录两侧都未做首尾空白归一化。这不是"洁癖"，
//! 三条后果都能被用户直接感知：
//!
//! 1. `"  "`（两个空格）长度 = 2，通过 `min = 2` ⇒ 建出**列表里看不见**的账号。
//!    管理员在用户列表看到一个空行，点进去才知道`登录名称`是两个空格。
//! 2. `"admin "` 与 `"admin"` 是两个不同账号（`uk_sys_user_name` 按字节判等），
//!    而列表里并排渲染时**肉眼不可分**——仿冒面：攻击者注册 `"admin "` 后，
//!    截图/工单里写"admin"，管理员按肉眼核对会认为就是既有账号。
//! 3. 从网页、聊天、工单里复制用户名时极易带上尾随空格或零宽字符（U+200B/U+FEFF，
//!    复制富文本时的常见残留），登录会得到"用户名或密码错误"——用户看不出差别，
//!    客服也查不出原因（库里确实没有这个字符串）。
//!
//! # 为什么放在 utils 而不是各服务里
//!
//! 这是同一判据的**第二个实现形态**（第一个是 garde 属性）。b368 修 garde 的计数口径、
//! b369 修手写长度校验，都证明"同一判据散落多处"是本仓最反复的缺陷形态。所以：
//! 归一化只有一份实现，写入入口与登录入口都调它，`handler/identity_trim_guard.rs`
//! 按调用次数钉住每个入口（新增入口不接 ⇒ 判红）。
//!
//! # 边界（刻意不做的事）
//!
//! - **不 trim 中间空白**：`"张 三"` 是合法姓名，只有首尾才是噪声。
//! - **不 trim 密码**：口令里的首尾空格可能是用户刻意输入的熵；静默去掉它会让
//!   同一串口令在不同入口（登录 / 改密 / API 调用）算出不同哈希。
//! - **不改变 `Option` 的 `Some`/`None` 语义**：编辑接口里 `Some("")` 表达的是
//!   "用户想把它改成空"（应被 garde 拒绝并给红字），`None` 表达的是"不修改"。
//!   若把 `Some("")` 归一成 `None`，用户会看到"保存成功"而值其实没变（伪装成功）。

/// 需要从首尾剥离的**不可见**字符。
///
/// `char::is_whitespace` 已覆盖 Unicode 空白（含全角空格 U+3000、NBSP U+00A0、
/// 换行/制表），但下面这些是 `White_Space=No` 的"零宽/软连字符"，从富文本里
/// 复制时最常残留，必须单独列出：
///
/// - U+200B ZERO WIDTH SPACE
/// - U+200C ZERO WIDTH NON-JOINER
/// - U+200D ZERO WIDTH JOINER
/// - U+2060 WORD JOINER
/// - U+FEFF ZERO WIDTH NO-BREAK SPACE（BOM，粘贴时常被带出）
/// - U+00AD SOFT HYPHEN（浏览器不可见，但会让字符串比较失败）
const INVISIBLE: [char; 6] = [
    '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}',
];

/// 首尾归一化判据：Unicode 空白 **或** 不可见零宽字符
fn is_noise(c: char) -> bool {
    c.is_whitespace() || INVISIBLE.contains(&c)
}

/// 去首尾噪声（空白 + 不可见字符），返回借用切片。
///
/// 先剥"噪声"再剥"空白"会漏（`" \u{200B} "` 中间的 BOM 只在第一轮之后才暴露），
/// 所以用 `trim_matches` 的复合判据——它本身就循环到不再变化。
///
/// # 示例
/// ```
/// use stepby_axum::utils::text_norm::trim_identity;
/// assert_eq!(trim_identity("  admin\t"), "admin");
/// assert_eq!(trim_identity("\u{3000}张三\u{200B}"), "张三");
/// // 中间空白保留（合法姓名）
/// assert_eq!(trim_identity(" 张 三 "), "张 三");
/// // 纯噪声归一化为空串，交由调用方的长度校验拒绝
/// assert_eq!(trim_identity("  \u{200B} "), "");
/// ```
pub fn trim_identity(raw: &str) -> &str {
    raw.trim_matches(is_noise)
}

/// 就地归一化必填身份串（`user_name` / `nick_name` / `username`）。
pub fn trim_in_place(v: &mut String) {
    let trimmed = trim_identity(v);
    if trimmed.len() != v.len() {
        *v = trimmed.to_string();
    }
}

/// 就地归一化可选身份串（邮箱 / 手机号）。
///
/// **保留 `Some`/`None`**（见模块文档"边界"）：`Some("  ")` → `Some("")`，
/// 让下游的 `email` / 手机号格式校验继续报错，而不是被静默当成"不修改"。
pub fn trim_opt_in_place(v: &mut Option<String>) {
    if let Some(s) = v {
        trim_in_place(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_whitespace_is_stripped_both_ends() {
        assert_eq!(trim_identity("  admin \t\r\n"), "admin");
        assert_eq!(trim_identity("admin"), "admin");
        assert_eq!(trim_identity(""), "");
    }

    #[test]
    fn full_width_space_and_nbsp_are_stripped() {
        // U+3000 全角空格、U+00A0 不换行空格：中文输入法与网页复制的高频残留
        assert_eq!(trim_identity("\u{3000}张三\u{3000}"), "张三");
        assert_eq!(trim_identity("\u{00A0}李四\u{00A0}"), "李四");
    }

    #[test]
    fn invisible_zero_width_chars_are_stripped() {
        // 组合形态：空白 + 零宽 + 空白，验证"复合判据循环到不变"而不是只剥一轮
        assert_eq!(trim_identity(" \u{200B}\u{FEFF}admin\u{00AD} "), "admin");
        for c in INVISIBLE {
            let raw = format!("{c}name{c}");
            assert_eq!(trim_identity(&raw), "name", "U+{:04X} 必须被剥离", c as u32);
        }
    }

    #[test]
    fn inner_whitespace_is_preserved() {
        // 中间空白是合法内容（"张 三"、"New York"），只处理首尾
        assert_eq!(trim_identity(" 张 三 "), "张 三");
        assert_eq!(trim_identity("  New York  "), "New York");
    }

    #[test]
    fn noise_only_input_becomes_empty() {
        // 关键用例：`"  "` 修前以 min = 2 通过长度校验，建出列表里看不见的账号
        assert_eq!(trim_identity("  "), "");
        assert_eq!(trim_identity("\u{200B}\u{200B}"), "");
        assert_eq!(trim_identity("\u{3000}"), "");
    }

    #[test]
    fn in_place_helpers_keep_option_semantics() {
        let mut name = " admin ".to_string();
        trim_in_place(&mut name);
        assert_eq!(name, "admin");

        let mut email = Some(" a@b.com ".to_string());
        trim_opt_in_place(&mut email);
        assert_eq!(email.as_deref(), Some("a@b.com"));

        // `Some(空白)` 必须变成 `Some("")` 而不是 `None`：编辑接口里 None = 不修改，
        // 折成 None 会让"想清空邮箱"的请求变成"保存成功但值没变"（伪装成功）。
        let mut blank = Some("   ".to_string());
        trim_opt_in_place(&mut blank);
        assert_eq!(blank.as_deref(), Some(""));

        let mut none: Option<String> = None;
        trim_opt_in_place(&mut none);
        assert!(none.is_none());
    }

    #[test]
    fn trim_in_place_is_idempotent_and_noop_when_clean() {
        let mut v = "  x  ".to_string();
        trim_in_place(&mut v);
        let once = v.clone();
        trim_in_place(&mut v);
        assert_eq!(v, once, "二次归一化必须无变化（幂等）");
        assert_eq!(v, "x");
    }
}
